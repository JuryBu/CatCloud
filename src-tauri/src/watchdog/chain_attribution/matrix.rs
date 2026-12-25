use std::collections::{HashMap, HashSet};
use std::time::Instant;

use catcloud_core::core_adapter::config_compiler::CompiledRoutingTopology;
use catcloud_core::models::{PreAccelRelay, ProxyNode, is_ipv6_only_node};
use catcloud_core::preaccel::generator::{
    DEFAULT_DOMESTIC_204_FALLBACK, DEFAULT_DOMESTIC_204_PRIMARY,
};
use catcloud_core::preaccel::normalize_relay_host_key;

use crate::commands::AppState;
use crate::watchdog::chain_probe::{PathObservation, ProbePath};
use crate::watchdog::policy::snapshot_node_in_cooldown;
use crate::watchdog::{WATCHDOG_PROBE_PRIMARY_URL, WATCHDOG_PROBE_SECONDARY_URL};

use super::controller::Check;
use super::evidence::{CloudTrial, Evidence, FrontTrial, observations};
use super::routes::{Route, Routes, distinct_endpoint, distinct_normalized_host};
use super::{ProbeSample, SegmentStatus};

const DOMESTIC: [&str; 2] = [DEFAULT_DOMESTIC_204_PRIMARY, DEFAULT_DOMESTIC_204_FALLBACK];
const OVERSEAS: [&str; 2] = [WATCHDOG_PROBE_PRIMARY_URL, WATCHDOG_PROBE_SECONDARY_URL];
const MAX_CLOUDS: usize = 3;
const MAX_FRONTS: usize = 2;
const MAX_REFERENCES: usize = 2;
const MAX_PATHS: usize = 16;

pub(super) fn filter_candidates(st: &AppState, routes: &mut Routes) {
    let now = Instant::now();
    let unavailable_subs = &routes.unavailable_subs;
    if let Some(current) = &routes.current.front {
        let recent = routes
            .current
            .front_group
            .as_deref()
            .map(|group| st.active_recently_switched_out_for_group(group, now))
            .unwrap_or_default();
        let mut selected = Vec::new();
        for route in routes.fronts.drain(..) {
            let Some(front) = &route.front else { continue };
            if unavailable_subs.contains_key(&front.sub_id)
                || !distinct_endpoint(front, current)
                || !distinct_endpoint(front, &routes.current.landing)
                || route
                    .cloud()
                    .is_some_and(|cloud| !cloud_supports_node(&cloud.relay, front))
                || recent.contains(&front.id)
                || snapshot_node_in_cooldown(st, &front.id, now)
                || st
                    .chain_runtime
                    .pair_cooling(&front.id, &routes.current.landing.id)
                || selected.iter().any(|other: &Route| {
                    other
                        .front
                        .as_ref()
                        .is_some_and(|other| !distinct_endpoint(front, other))
                })
            {
                continue;
            }
            selected.push(route);
        }
        selected.sort_by_key(|route| {
            route
                .front
                .as_ref()
                .is_some_and(|front| front.sub_id == current.sub_id)
        });
        routes.fronts = selected;
    }
    let recent = routes
        .business_group
        .as_deref()
        .map(|group| st.active_recently_switched_out_for_group(group, now))
        .unwrap_or_default();
    let eligible_refs: Vec<(usize, Route)> = routes
        .references
        .drain(..)
        .enumerate()
        .filter(|(_, route)| {
            if unavailable_subs.contains_key(&route.landing.sub_id)
                || snapshot_node_in_cooldown(st, &route.landing.id, now)
                || recent.contains(&route.landing.id)
            {
                return false;
            }
            if let Some(front) = &route.front {
                if unavailable_subs.contains_key(&front.sub_id)
                    || !distinct_endpoint(front, &routes.current.landing)
                    || snapshot_node_in_cooldown(st, &front.id, now)
                    || st.chain_runtime.pair_cooling(&front.id, &route.landing.id)
                    || route.front_group.as_deref().is_some_and(|fg| {
                        st.active_recently_switched_out_for_group(fg, now)
                            .contains(&front.id)
                    })
                {
                    return false;
                }
            }
            let head = route.front.as_ref().unwrap_or(&route.landing);
            route
                .cloud()
                .is_none_or(|cloud| cloud_supports_node(&cloud.relay, head))
        })
        .collect();
    routes.references = select_ranked_references(&routes.current, eligible_refs);
}

fn known_cross_sub(left: &ProxyNode, right: &ProxyNode) -> bool {
    !left.sub_id.is_empty() && !right.sub_id.is_empty() && left.sub_id != right.sub_id
}

fn shares_any_known_path_sub(current: &Route, candidate: &Route) -> bool {
    let cur_subs = [
        Some(current.landing.sub_id.as_str()),
        current.front.as_ref().map(|f| f.sub_id.as_str()),
    ];
    let cand_subs = [
        Some(candidate.landing.sub_id.as_str()),
        candidate.front.as_ref().map(|f| f.sub_id.as_str()),
    ];
    for c in cur_subs.into_iter().flatten().filter(|s| !s.is_empty()) {
        if cand_subs
            .into_iter()
            .flatten()
            .any(|s| !s.is_empty() && s == c)
        {
            return true;
        }
    }
    false
}

fn is_udp_only_proxy_protocol(protocol: &str) -> bool {
    matches!(
        protocol.trim().to_ascii_lowercase().as_str(),
        "hysteria" | "hysteria2" | "hy2" | "tuic" | "wireguard"
    )
}

fn is_direct_cloud_witness_candidate(current: &Route, candidate: &Route) -> bool {
    if current.front.is_some() || candidate.front.is_some() {
        return false;
    }
    reference_matches_entry(current, candidate)
        && distinct_normalized_host(&current.landing, &candidate.landing)
        && is_ipv6_only_node(&current.landing) == is_ipv6_only_node(&candidate.landing)
        && is_udp_only_proxy_protocol(&current.landing.protocol)
            == is_udp_only_proxy_protocol(&candidate.landing.protocol)
}

fn reference_business_rank(
    current: &Route,
    candidate: &Route,
    orig_idx: usize,
) -> (bool, bool, bool, bool, usize, String) {
    let cur_head = current.front.as_ref().unwrap_or(&current.landing);
    let cand_head = candidate.front.as_ref().unwrap_or(&candidate.landing);
    (
        !reference_matches_entry(current, candidate),
        !known_cross_sub(&current.landing, &candidate.landing),
        !distinct_normalized_host(cur_head, cand_head),
        shares_any_known_path_sub(current, candidate),
        orig_idx,
        candidate.landing.id.clone(),
    )
}

fn select_ranked_references(current: &Route, mut pool: Vec<(usize, Route)>) -> Vec<Route> {
    if pool.is_empty() {
        return Vec::new();
    }
    pool.sort_by_key(|(orig_idx, route)| reference_business_rank(current, route, *orig_idx));

    // Two-hop (direct landing) with active cloud: select seats so cloud witness coverage is never
    // starved by chained/same-host candidates while preserving cross-sub & cross-host diversity.
    if current.front.is_none()
        && let Some(entry) = current.entry.as_ref().filter(|e| e.current.is_some())
    {
        let mut required_clouds: Vec<&PreAccelRelay> = Vec::new();
        if let Some(cur_cloud) = current.cloud() {
            required_clouds.push(&cur_cloud.relay);
        }
        for alt in entry
            .alternatives
            .iter()
            .filter(|c| cloud_supports_node(&c.relay, &current.landing))
            .take(MAX_CLOUDS)
        {
            required_clouds.push(&alt.relay);
        }

        let coverage_mask = |route: &Route| -> u32 {
            if !is_direct_cloud_witness_candidate(current, route) {
                return 0;
            }
            let mut mask = 0u32;
            for (idx, cloud) in required_clouds.iter().enumerate() {
                if cloud_supports_node(cloud, &route.landing) {
                    mask |= 1u32 << idx;
                }
            }
            mask
        };

        let mut chosen_indices: Vec<usize> = Vec::with_capacity(MAX_REFERENCES);
        if let Some((best_pos, _)) = pool
            .iter()
            .enumerate()
            .filter(|(_, (_, r))| coverage_mask(r) != 0)
            .min_by_key(|(_, (orig_idx, r))| {
                (
                    std::cmp::Reverse(coverage_mask(r).count_ones()),
                    reference_business_rank(current, r, *orig_idx),
                )
            })
        {
            chosen_indices.push(best_pos);
        } else {
            chosen_indices.push(0);
        }

        if pool.len() > 1 {
            let seat0_idx = chosen_indices[0];
            let seat0 = &pool[seat0_idx].1;
            let seat0_mask = coverage_mask(seat0);

            let distinct_second_witness = pool
                .iter()
                .enumerate()
                .filter(|(idx, (_, r))| {
                    *idx != seat0_idx
                        && distinct_endpoint(&r.landing, &seat0.landing)
                        && coverage_mask(r) != 0
                        && distinct_normalized_host(&r.landing, &seat0.landing)
                })
                .min_by_key(|(_, (orig_idx, r))| {
                    let mask = coverage_mask(r);
                    let new_rows = (mask & !seat0_mask).count_ones();
                    let cross_seat0_sub = known_cross_sub(&seat0.landing, &r.landing);
                    (
                        std::cmp::Reverse(new_rows),
                        std::cmp::Reverse(mask.count_ones()),
                        !known_cross_sub(&current.landing, &r.landing),
                        !cross_seat0_sub,
                        reference_business_rank(current, r, *orig_idx),
                    )
                })
                .map(|(idx, _)| idx);

            if let Some(pos) = distinct_second_witness {
                chosen_indices.push(pos);
            } else if let Some((pos, _)) = pool
                .iter()
                .enumerate()
                .find(|(idx, (_, r))| *idx != seat0_idx && distinct_endpoint(&r.landing, &seat0.landing))
            {
                chosen_indices.push(pos);
            }
        }

        let mut selected: Vec<Route> = Vec::with_capacity(chosen_indices.len());
        let mut pool_opts: Vec<Option<Route>> = pool.into_iter().map(|(_, r)| Some(r)).collect();
        for idx in chosen_indices {
            if let Some(route) = pool_opts[idx].take() {
                selected.push(route);
            }
        }
        return selected;
    }

    // Three-hop (or direct-without-cloud): deduplicate by endpoint and keep at most 2 seats; when
    // chained (`current.front.is_some()`), ensure a same-entry reference is not evicted by cross-sub
    // sorting so front-hop isolation evidence stays intact.
    let mut deduped: Vec<Route> = Vec::new();
    for (_, route) in pool {
        if deduped
            .iter()
            .any(|other| !distinct_endpoint(&other.landing, &route.landing))
        {
            continue;
        }
        deduped.push(route);
    }
    if current.front.is_some()
        && deduped.len() > MAX_REFERENCES
        && !deduped[..MAX_REFERENCES]
            .iter()
            .any(|r| reference_matches_entry(current, r))
        && let Some(same_entry_pos) = deduped[MAX_REFERENCES..]
            .iter()
            .position(|r| reference_matches_entry(current, r))
    {
        let same_entry_route = deduped.remove(MAX_REFERENCES + same_entry_pos);
        deduped[MAX_REFERENCES - 1] = same_entry_route;
    }
    deduped.truncate(MAX_REFERENCES);
    deduped
}

pub(super) fn local_only_fast_check() -> Vec<Check> {
    vec![Check {
        key: "local".into(),
        proxy: "DIRECT".into(),
        urls: DOMESTIC,
    }]
}

pub(super) fn fast_checks(routes: &Routes, topology: &CompiledRoutingTopology) -> Vec<Check> {
    let mut plan = vec![Check {
        key: "local".into(),
        proxy: "DIRECT".into(),
        urls: DOMESTIC,
    }];
    if let Some(cur) = routes.current.cloud() {
        plan.push(Check {
            key: "cloud".into(),
            proxy: cur.name.clone(),
            urls: DOMESTIC,
        });
    }
    if let Some(entry) = &routes.current.entry {
        for cloud in entry.alternatives.iter().take(MAX_CLOUDS) {
            plan.push(Check {
                key: format!("relay_{}", cloud.relay.id),
                proxy: cloud.name.clone(),
                urls: DOMESTIC,
            });
        }
    }
    for candidate in std::iter::once(&routes.current).chain(routes.fronts.iter().take(MAX_FRONTS)) {
        if let Some(front) = &candidate.front {
            if let Some(proxy) = topology.node_names.get(&front.id) {
                plan.push(Check {
                    key: format!("front_{}", front.id),
                    proxy: proxy.clone(),
                    urls: OVERSEAS,
                });
            }
        }
    }
    plan
}

pub(super) struct Matrix {
    pub paths: Vec<ProbePath>,
    pub observed_groups: HashSet<String>,
    references: Vec<(String, bool)>,
    front_trials: Vec<(String, bool, Option<usize>)>,
    current_cloud_witness_keys: Vec<String>,
    cloud_trials: Vec<(String, Vec<String>)>,
    cloud_trials_exhaustive: bool,
}

fn physical_path_signature(path: &ProbePath) -> (Option<String>, Option<String>, String) {
    let cloud_sig = path.cloud.as_ref().map(|r| {
        format!(
            "{}|{}",
            r.id,
            crate::commands::preaccel_relay_endpoint_fingerprint(r)
        )
    });
    let front_sig = path.front.as_ref().map(|n| {
        format!(
            "{}|{}:{}|{}",
            n.id,
            normalize_relay_host_key(&n.server),
            n.port,
            n.protocol
        )
    });
    let landing_sig = format!(
        "{}|{}:{}|{}",
        path.landing.id,
        normalize_relay_host_key(&path.landing.server),
        path.landing.port,
        path.landing.protocol
    );
    (cloud_sig, front_sig, landing_sig)
}

fn fold_witness_samples(samples: &HashMap<String, ProbeSample>, keys: &[String]) -> ProbeSample {
    if keys.is_empty() {
        return ProbeSample::default();
    }
    let mut all_failed = true;
    let mut saw_incomplete = false;
    let mut saw_unverified = false;
    for key in keys {
        let s = sample(samples, key);
        if s.is_healthy() {
            return s;
        }
        if !s.is_failed() {
            all_failed = false;
        }
        match s.status {
            SegmentStatus::Incomplete => saw_incomplete = true,
            SegmentStatus::UnverifiedRoute => saw_unverified = true,
            _ => {}
        }
    }
    if all_failed {
        ProbeSample::failed()
    } else if saw_incomplete {
        ProbeSample {
            status: SegmentStatus::Incomplete,
            ..ProbeSample::default()
        }
    } else if saw_unverified {
        ProbeSample {
            status: SegmentStatus::UnverifiedRoute,
            ..ProbeSample::default()
        }
    } else {
        ProbeSample::default()
    }
}

impl Matrix {
    pub(super) fn new(routes: &mut Routes, fast: &HashMap<String, ProbeSample>) -> Self {
        let current = &routes.current;
        let mut matrix = Self {
            paths: Vec::new(),
            observed_groups: current.observed_groups.clone(),
            references: Vec::new(),
            front_trials: Vec::new(),
            current_cloud_witness_keys: Vec::new(),
            cloud_trials: Vec::new(),
            cloud_trials_exhaustive: true,
        };
        let mut phys_to_key: HashMap<(Option<String>, Option<String>, String), String> =
            HashMap::new();
        fn push_registered_path(
            paths: &mut Vec<ProbePath>,
            phys_to_key: &mut HashMap<(Option<String>, Option<String>, String), String>,
            path: ProbePath,
        ) {
            let sig = physical_path_signature(&path);
            phys_to_key.entry(sig).or_insert_with(|| path.key.clone());
            paths.push(path);
        }

        push_registered_path(&mut matrix.paths, &mut phys_to_key, current.path("control".into()));
        if let Some(health) = current.first_hop_path("current_front".into()) {
            push_registered_path(&mut matrix.paths, &mut phys_to_key, health);
        }
        if let Some(group) = &routes.business_group_name {
            matrix.observed_groups.insert(group.clone());
        }
        for (index, reference) in routes.references.iter().enumerate() {
            push_registered_path(
                &mut matrix.paths,
                &mut phys_to_key,
                reference.path(format!("reference_{index}")),
            );
            matrix
                .observed_groups
                .extend(reference.observed_groups.iter().cloned());
            matrix.references.push((
                reference.landing.id.clone(),
                reference_matches_entry(current, reference),
            ));
        }
        routes.fronts.truncate(MAX_FRONTS);
        routes.fronts.sort_by_key(|route| {
            !route
                .front
                .as_ref()
                .is_some_and(|front| sample(fast, &format!("front_{}", front.id)).is_healthy())
        });
        for (index, route) in routes.fronts.iter().enumerate() {
            if let (Some(front), Some(health)) = (
                &route.front,
                route.first_hop_path(format!("front_health_{index}")),
            ) {
                push_registered_path(&mut matrix.paths, &mut phys_to_key, health);
                push_registered_path(
                    &mut matrix.paths,
                    &mut phys_to_key,
                    route.path(format!("front_path_{index}")),
                );
                matrix
                    .observed_groups
                    .extend(route.observed_groups.iter().cloned());
                matrix
                    .front_trials
                    .push((front.id.clone(), same_entry(current, route), None));
            }
        }
        if let Some(entry) = current
            .entry
            .as_ref()
            .filter(|entry| entry.current.is_some())
        {
            let head = current.front.as_ref().unwrap_or(&current.landing);
            let alternatives: Vec<_> = entry
                .alternatives
                .iter()
                .filter(|cloud| cloud_supports_node(&cloud.relay, head))
                .collect();
            matrix.cloud_trials_exhaustive = alternatives.len() <= MAX_CLOUDS
                && current
                    .cloud()
                    .is_some_and(|cloud| cloud_supports_node(&cloud.relay, head));

            // Collect up to 2 direct cloud witnesses with mutually distinct physical hosts.
            let mut direct_witnesses: Vec<&Route> = Vec::new();
            if current.front.is_none() {
                for route in &routes.references {
                    if !is_direct_cloud_witness_candidate(current, route) {
                        continue;
                    }
                    if direct_witnesses
                        .iter()
                        .any(|w| !distinct_normalized_host(&w.landing, &route.landing))
                    {
                        continue;
                    }
                    direct_witnesses.push(route);
                    if direct_witnesses.len() >= MAX_REFERENCES {
                        break;
                    }
                }
            }
            let mut alternatives: Vec<_> = alternatives.into_iter().take(MAX_CLOUDS).collect();
            alternatives.sort_by_key(|cloud| {
                !sample(fast, &format!("relay_{}", cloud.relay.id)).is_healthy()
            });

            // Compute exact legacy physical path budget so secondary witnesses never exceed
            // `min(MAX_PATHS, legacy_count)` (recycling slots freed by exact physical-path dedup).
            let legacy_primary_witness = direct_witnesses.first().copied();
            let mut legacy_count = matrix.paths.len() + alternatives.len();
            if let (Some(w0), Some(cur_cloud)) = (legacy_primary_witness, current.cloud())
                && cloud_supports_node(&cur_cloud.relay, &w0.landing)
            {
                legacy_count += 1;
            }
            for alt in &alternatives {
                if let Some(w0) = legacy_primary_witness
                    && cloud_supports_node(&alt.relay, &w0.landing)
                {
                    legacy_count += 1;
                }
            }
            let physical_budget_cap = MAX_PATHS.min(legacy_count);

            // Push all mandatory alternate-cloud full paths first.
            for (index, cloud) in alternatives.iter().enumerate() {
                if matrix.paths.len() >= MAX_PATHS {
                    matrix.cloud_trials_exhaustive = false;
                    break;
                }
                let mut path = current.path(format!("cloud_path_{index}"));
                path.cloud = Some(cloud.relay.clone());
                push_registered_path(&mut matrix.paths, &mut phys_to_key, path);
                matrix.cloud_trials.push((cloud.relay.id.clone(), Vec::new()));
            }

            let mut attach_witness =
                |cloud: &PreAccelRelay,
                 reference: &Route,
                 proposed_key: String,
                 target_keys: &mut Vec<String>,
                 cap: usize| {
                    if !cloud_supports_node(cloud, &reference.landing) {
                        return;
                    }
                    let mut path = reference.path(proposed_key);
                    path.cloud = Some(cloud.clone());
                    let sig = physical_path_signature(&path);
                    if let Some(existing_key) = phys_to_key.get(&sig) {
                        if !target_keys.contains(existing_key) {
                            target_keys.push(existing_key.clone());
                        }
                        return;
                    }
                    if matrix.paths.len() < cap {
                        let key = path.key.clone();
                        push_registered_path(&mut matrix.paths, &mut phys_to_key, path);
                        target_keys.push(key);
                    }
                };

            // Pass 1: primary compatible witness for current cloud and every alternate cloud row.
            if let Some(cur_cloud) = current.cloud() {
                if let Some(w) = direct_witnesses
                    .iter()
                    .copied()
                    .find(|r| cloud_supports_node(&cur_cloud.relay, &r.landing))
                {
                    attach_witness(
                        &cur_cloud.relay,
                        w,
                        "current_cloud_witness".into(),
                        &mut matrix.current_cloud_witness_keys,
                        physical_budget_cap,
                    );
                }
            }
            for (index, cloud) in alternatives.iter().enumerate() {
                if let Some(w) = direct_witnesses
                    .iter()
                    .copied()
                    .find(|r| cloud_supports_node(&cloud.relay, &r.landing))
                {
                    attach_witness(
                        &cloud.relay,
                        w,
                        format!("cloud_witness_{index}"),
                        &mut matrix.cloud_trials[index].1,
                        physical_budget_cap,
                    );
                }
            }

            // Pass 2: secondary witness for alternate cloud rows (prioritizing rows with only 1
            // witness) and current cloud, strictly bounded by `physical_budget_cap`.
            for (index, cloud) in alternatives.iter().enumerate() {
                let compat: Vec<&Route> = direct_witnesses
                    .iter()
                    .copied()
                    .filter(|r| cloud_supports_node(&cloud.relay, &r.landing))
                    .collect();
                if let Some(w2) = compat.get(1).copied() {
                    attach_witness(
                        &cloud.relay,
                        w2,
                        format!("cloud_witness_{index}_alt"),
                        &mut matrix.cloud_trials[index].1,
                        physical_budget_cap,
                    );
                }
            }
            if let Some(cur_cloud) = current.cloud() {
                let compat: Vec<&Route> = direct_witnesses
                    .iter()
                    .copied()
                    .filter(|r| cloud_supports_node(&cur_cloud.relay, &r.landing))
                    .collect();
                if let Some(w2) = compat.get(1).copied() {
                    attach_witness(
                        &cur_cloud.relay,
                        w2,
                        "current_cloud_witness_alt".into(),
                        &mut matrix.current_cloud_witness_keys,
                        physical_budget_cap,
                    );
                }
            }
        }
        if let Some(landings) = &routes.shared_landings {
            for (index, (front, trial)) in routes
                .fronts
                .iter()
                .zip(&mut matrix.front_trials)
                .enumerate()
            {
                if matrix.paths.len() + landings.len() > MAX_PATHS {
                    break;
                }
                for (landing_index, landing) in landings.iter().enumerate() {
                    let mut path = front.path(format!("protected_{index}_{landing_index}"));
                    path.landing = landing.clone();
                    matrix.paths.push(path);
                }
                trial.2 = Some(landings.len());
            }
        }
        matrix
    }

    pub(super) fn evidence(
        &self,
        raw: Vec<PathObservation>,
        fast: &HashMap<String, ProbeSample>,
        route: &Route,
    ) -> (Evidence, Option<String>) {
        let samples = observations(raw);
        let mut evidence = Evidence {
            control: sample(&samples, "control"),
            local: sample(fast, "local"),
            cloud: sample(fast, "cloud"),
            front: sample(&samples, "current_front"),
            cloud_trials_exhaustive: self.cloud_trials_exhaustive,
            reference_on_current_entry: fold_witness_samples(
                &samples,
                &self.current_cloud_witness_keys,
            )
            .is_healthy(),
            ..Evidence::default()
        };
        if fast.values().any(|sample| sample.is_healthy()) {
            evidence.local.network_unreachable = false;
        }
        let mut backup = None;
        for (index, (id, same_entry)) in self.references.iter().enumerate() {
            let result = sample(&samples, &format!("reference_{index}"));
            evidence.reference_on_current_entry |= *same_entry && result.is_healthy();
            if result.is_healthy() && backup.is_none() {
                backup = Some(id.clone());
                evidence.reference = result;
            } else if evidence.reference.status == SegmentStatus::NotProbed {
                evidence.reference = result;
            }
        }
        for (index, (id, witness_keys)) in self.cloud_trials.iter().enumerate() {
            evidence.cloud_trials.push(CloudTrial {
                id: id.clone(),
                full_path: sample(&samples, &format!("cloud_path_{index}")),
                witness: fold_witness_samples(&samples, witness_keys),
            });
        }
        for (index, (id, same_entry, protected)) in self.front_trials.iter().enumerate() {
            evidence.front_trials.push(FrontTrial {
                id: id.clone(),
                full_path: sample(&samples, &format!("front_path_{index}")),
                first_hop: sample(&samples, &format!("front_health_{index}")),
                same_entry: *same_entry,
                shared_landings_verified: protected.is_some_and(|count| {
                    (0..count).all(|landing_index| {
                        sample(&samples, &format!("protected_{index}_{landing_index}")).is_healthy()
                    })
                }),
            });
        }
        if let Some(front) = &route.front {
            if evidence.front.status == SegmentStatus::NotProbed && !evidence.control.is_failed() {
                evidence.front = sample(fast, &format!("front_{}", front.id));
            }
        }
        (evidence, backup)
    }
}

fn sample(samples: &HashMap<String, ProbeSample>, key: &str) -> ProbeSample {
    samples.get(key).copied().unwrap_or_default()
}

pub(super) fn cloud_supports_node(cloud: &PreAccelRelay, node: &ProxyNode) -> bool {
    !is_ipv6_only_node(node) || cloud.supports_ipv6
}

fn same_entry(left: &Route, right: &Route) -> bool {
    left.cloud().map(|cloud| &cloud.relay.id) == right.cloud().map(|cloud| &cloud.relay.id)
}

fn reference_matches_entry(current: &Route, reference: &Route) -> bool {
    let reference_head = reference.front.as_ref().unwrap_or(&reference.landing);
    let current_head = current.front.as_ref().unwrap_or(&current.landing);
    same_entry(current, reference)
        && distinct_normalized_host(current_head, reference_head)
        && (!is_ipv6_only_node(current_head) || is_ipv6_only_node(reference_head))
}
