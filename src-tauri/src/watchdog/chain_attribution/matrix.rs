use std::collections::{HashMap, HashSet};
use std::time::Instant;

use catcloud_core::core_adapter::config_compiler::CompiledRoutingTopology;
use catcloud_core::models::{
    PreAccelRelay, ProxyNode, collect_unavailable_subscription_ids, is_ipv6_only_node,
};
use catcloud_core::preaccel::generator::{
    DEFAULT_DOMESTIC_204_FALLBACK, DEFAULT_DOMESTIC_204_PRIMARY,
};

use crate::commands::AppState;
use crate::watchdog::chain_probe::{PathObservation, ProbePath};
use crate::watchdog::policy::snapshot_node_in_cooldown;
use crate::watchdog::{WATCHDOG_PROBE_PRIMARY_URL, WATCHDOG_PROBE_SECONDARY_URL};

use super::controller::Check;
use super::evidence::{CloudTrial, Evidence, FrontTrial, observations};
use super::routes::{Route, Routes, distinct_endpoint};
use super::{ProbeSample, SegmentStatus};

const DOMESTIC: [&str; 2] = [DEFAULT_DOMESTIC_204_PRIMARY, DEFAULT_DOMESTIC_204_FALLBACK];
const OVERSEAS: [&str; 2] = [WATCHDOG_PROBE_PRIMARY_URL, WATCHDOG_PROBE_SECONDARY_URL];
const MAX_CLOUDS: usize = 3;
const MAX_FRONTS: usize = 2;
const MAX_REFERENCES: usize = 2;
const MAX_PATHS: usize = 16;

pub(super) fn filter_candidates(st: &AppState, routes: &mut Routes) {
    let now = Instant::now();
    let unavailable_subs = st
        .storage
        .lock()
        .ok()
        .and_then(|db| db.list_subscriptions().ok())
        .map(|subs| collect_unavailable_subscription_ids(&subs, chrono::Utc::now()))
        .unwrap_or_default();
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
    routes.references.retain(|route| {
        !snapshot_node_in_cooldown(st, &route.landing.id, now)
            && !recent.contains(&route.landing.id)
            && route
                .front
                .as_ref()
                .is_none_or(|front| distinct_endpoint(front, &routes.current.landing))
    });
    routes
        .references
        .sort_by_key(|route| !reference_matches_entry(&routes.current, route));
    routes.references.truncate(MAX_REFERENCES);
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
    cloud_trials: Vec<String>,
    cloud_trials_exhaustive: bool,
}

impl Matrix {
    pub(super) fn new(routes: &mut Routes, fast: &HashMap<String, ProbeSample>) -> Self {
        let current = &routes.current;
        let mut matrix = Self {
            paths: vec![current.path("control".into())],
            observed_groups: current.observed_groups.clone(),
            references: Vec::new(),
            front_trials: Vec::new(),
            cloud_trials: Vec::new(),
            cloud_trials_exhaustive: true,
        };
        if let Some(health) = current.first_hop_path("current_front".into()) {
            matrix.paths.push(health);
        }
        if let Some(group) = &routes.business_group_name {
            matrix.observed_groups.insert(group.clone());
        }
        for (index, reference) in routes.references.iter().enumerate() {
            matrix
                .paths
                .push(reference.path(format!("reference_{index}")));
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
                matrix.paths.push(health);
                matrix.paths.push(route.path(format!("front_path_{index}")));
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
            let witness = if current.front.is_none() {
                routes.references.iter().find(|route| {
                    route.front.is_none()
                        && (!is_ipv6_only_node(head) || is_ipv6_only_node(&route.landing))
                })
            } else {
                None
            };
            if let (Some(reference), Some(cloud)) = (witness, current.cloud()) {
                let mut path = reference.path("current_cloud_witness".into());
                path.cloud = Some(cloud.relay.clone());
                if cloud_supports_node(&cloud.relay, &path.landing) {
                    matrix.paths.push(path);
                }
            }
            let mut alternatives: Vec<_> = alternatives.into_iter().take(MAX_CLOUDS).collect();
            alternatives.sort_by_key(|cloud| {
                !sample(fast, &format!("relay_{}", cloud.relay.id)).is_healthy()
            });
            for (index, cloud) in alternatives.into_iter().enumerate() {
                let mut path = current.path(format!("cloud_path_{index}"));
                path.cloud = Some(cloud.relay.clone());
                matrix.paths.push(path);
                if let Some(reference) = witness {
                    let mut path = reference.path(format!("cloud_witness_{index}"));
                    path.cloud = Some(cloud.relay.clone());
                    if cloud_supports_node(&cloud.relay, &path.landing) {
                        matrix.paths.push(path);
                    }
                }
                matrix.cloud_trials.push(cloud.relay.id.clone());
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
            reference_on_current_entry: sample(&samples, "current_cloud_witness").is_healthy(),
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
        for (index, id) in self.cloud_trials.iter().enumerate() {
            evidence.cloud_trials.push(CloudTrial {
                id: id.clone(),
                full_path: sample(&samples, &format!("cloud_path_{index}")),
                witness: sample(&samples, &format!("cloud_witness_{index}")),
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
    same_entry(current, reference) && distinct_endpoint(current_head, reference_head)
}
