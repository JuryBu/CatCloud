use std::collections::{HashMap, HashSet};
use std::time::Duration;

use catcloud_core::core_adapter::config_compiler::{
    CompiledCoreConfig, CompiledDialerBinding, CompiledRoutingTopology, PREACCEL_SELECT_GROUP_NAME,
    is_preaccel_dialer_target,
};
use catcloud_core::models::ProxyMode;
use catcloud_core::preaccel::generator::PREACCEL_DEGRADED_DIRECT_TOKEN;
use chrono::{DateTime, Utc};

use super::AppState;

const RESET_EVIDENCE_WINDOW: Duration = Duration::from_secs(12);
const MAX_ROUTE_DEPTH: usize = 8;

#[derive(Default)]
pub(super) struct CompiledRelayPaths {
    groups: HashMap<String, Vec<String>>,
    proxies: HashSet<String>,
}

impl CompiledRelayPaths {
    pub(super) fn from_compiled(compiled: &CompiledCoreConfig) -> Self {
        let mut paths = Self::default();
        if let Some(proxies) = compiled
            .value
            .get("proxies")
            .and_then(|value| value.as_sequence())
        {
            paths.proxies.extend(proxies.iter().filter_map(|proxy| {
                proxy
                    .get("name")
                    .and_then(|name| name.as_str())
                    .map(str::to_owned)
            }));
        }
        if let Some(groups) = compiled
            .value
            .get("proxy-groups")
            .and_then(|value| value.as_sequence())
        {
            for group in groups {
                let Some(name) = group.get("name").and_then(|value| value.as_str()) else {
                    continue;
                };
                if group.get("use").is_some()
                    || [
                        "include-all",
                        "include-all-proxies",
                        "include-all-providers",
                    ]
                    .iter()
                    .any(|key| group.get(*key).and_then(|value| value.as_bool()) == Some(true))
                {
                    continue;
                }
                let Some(members) = group
                    .get("proxies")
                    .and_then(|value| value.as_sequence())
                    .and_then(|members| {
                        members
                            .iter()
                            .map(|member| member.as_str().map(str::to_owned))
                            .collect::<Option<Vec<_>>>()
                    })
                    .filter(|members| !members.is_empty())
                else {
                    continue;
                };
                paths.groups.insert(name.to_owned(), members);
            }
        }
        paths
    }

    fn group_candidate_pools<'a>(
        &self,
        topology: &'a CompiledRoutingTopology,
        group_id: &str,
        active_nodes_by_group: &HashMap<String, String>,
        depth: usize,
    ) -> Vec<&'a str> {
        if depth >= MAX_ROUTE_DEPTH {
            return Vec::new();
        }
        let Some(group_name) = topology.group_names.get(group_id) else {
            return Vec::new();
        };
        let Some(members) = topology.group_members.get(group_id) else {
            return Vec::new();
        };
        let Some(exact_members) = self.groups.get(group_name) else {
            return Vec::new();
        };
        if members.len() != exact_members.len()
            || members.iter().any(|id| {
                topology
                    .node_names
                    .get(id)
                    .is_none_or(|name| !exact_members.contains(name))
            })
        {
            return Vec::new();
        }

        // 1. Uniform-binding check: if every member resolves to the exact same single pool,
        //    return that pool without depending on DB active-node selection.
        let mut uniform_pool: Option<&'a str> = None;
        let mut all_uniform = !members.is_empty();
        for node_id in members {
            let member_pools =
                self.node_candidate_pools(topology, node_id, active_nodes_by_group, depth + 1);
            if member_pools.len() != 1 {
                all_uniform = false;
                break;
            }
            match uniform_pool {
                None => uniform_pool = Some(member_pools[0]),
                Some(p) if p == member_pools[0] => {}
                Some(_) => {
                    all_uniform = false;
                    break;
                }
            }
        }
        if all_uniform && let Some(pool) = uniform_pool {
            return vec![pool];
        }

        // 2. Mixed-binding `select` group (e.g. pre-accelerated exits + native-443 direct standbys):
        //    attribute to the active node's pool (falling back to Mihomo's implicit first member
        //    when DB `active_node_id` is unset), so relay failovers clear storms for affected exits
        //    without clearing unrelated direct-only active groups.
        if topology.select_group_ids.contains(group_id) {
            let selected_id = active_nodes_by_group
                .get(group_id)
                .map(String::as_str)
                .map(str::trim)
                .filter(|id| !id.is_empty() && members.iter().any(|m| m == id))
                .or_else(|| members.first().map(String::as_str));
            return match selected_id {
                Some(active_id) => {
                    self.node_candidate_pools(topology, active_id, active_nodes_by_group, depth + 1)
                }
                None => Vec::new(),
            };
        }

        // 3. Mixed-binding non-select group (LoadBalance / Fallback front pools): traffic can ride
        //    any active member, so collect the union of all member relay pools.
        let mut union: Vec<&'a str> = Vec::new();
        for node_id in members {
            for pool in
                self.node_candidate_pools(topology, node_id, active_nodes_by_group, depth + 1)
            {
                if !union.contains(&pool) {
                    union.push(pool);
                }
            }
        }
        union
    }

    fn node_candidate_pools<'a>(
        &self,
        topology: &'a CompiledRoutingTopology,
        node_id: &str,
        active_nodes_by_group: &HashMap<String, String>,
        depth: usize,
    ) -> Vec<&'a str> {
        if depth >= MAX_ROUTE_DEPTH {
            return Vec::new();
        }
        let Some(binding) = topology.bindings.get(node_id) else {
            return Vec::new();
        };
        match binding {
            CompiledDialerBinding::GlobalPreAccel => vec![PREACCEL_SELECT_GROUP_NAME],
            CompiledDialerBinding::AffinityPreAccel(group_name) => vec![group_name.as_str()],
            CompiledDialerBinding::ChainNode { node_id, .. } => {
                self.node_candidate_pools(topology, node_id, active_nodes_by_group, depth + 1)
            }
            CompiledDialerBinding::ChainGroup { group_id, .. } => {
                self.group_candidate_pools(topology, group_id, active_nodes_by_group, depth + 1)
            }
            CompiledDialerBinding::Direct | CompiledDialerBinding::Unresolved { .. } => Vec::new(),
        }
    }

    fn confirmed_relay_failure(
        &self,
        pool: &str,
        faulty_names: &HashSet<&str>,
        explicit_departed: &[&str],
        live_observed_egress: Option<&str>,
    ) -> bool {
        let global = pool == PREACCEL_SELECT_GROUP_NAME;
        if global {
            // 1. Check explicit caller-supplied departed egresses that actually belong to this
            //    pool (so an unrelated name never shadows `live_observed_egress`).
            let mut matched_explicit_in_pool = false;
            for &dep in explicit_departed {
                if self.pool_matches(pool, 0, false, &|member| member == dep) {
                    matched_explicit_in_pool = true;
                    if relay_matches(dep, faulty_names, true) {
                        return true;
                    }
                }
            }
            if matched_explicit_in_pool {
                return false;
            }
            // 2. Fall back to live observed egress when present in this pool.
            //    When `observed == "DIRECT"` (e.g. post-DegradeToDirect drain) and `DIRECT`
            //    itself is not marked faulty, do NOT short-circuit away from step 3's full-pool
            //    physical relay failure check; only short-circuit when a concrete healthy relay
            //    is actively carrying traffic.
            if let Some(observed) = live_observed_egress {
                if self.pool_matches(pool, 0, false, &|member| member == observed) {
                    if relay_matches(observed, faulty_names, true) {
                        return true;
                    }
                    if observed != "DIRECT" {
                        return false;
                    }
                }
            }
            // 3. When no active/departed hint matched (e.g. full-pool DegradeToDirect), confirm
            //    if every physical relay in the pool (ignoring trailing `DIRECT` safety net) is faulty.
            return self.all_physical_relays_match(pool, 0, &|member| faulty_names.contains(member));
        }
        // Per-host affinity pools include a trailing `DIRECT` fallback safety net in Mihomo;
        // confirm failure when all physical relay members in the affinity pool are faulty.
        self.all_physical_relays_match(pool, 0, &|member| faulty_names.contains(member))
    }

    fn all_physical_relays_match(
        &self,
        pool: &str,
        depth: usize,
        matches: &impl Fn(&str) -> bool,
    ) -> bool {
        let mut saw_physical = false;
        let all_ok = self.visit_physical_relays(pool, depth, matches, &mut saw_physical);
        saw_physical && all_ok
    }

    fn visit_physical_relays(
        &self,
        pool: &str,
        depth: usize,
        matches: &impl Fn(&str) -> bool,
        saw_physical: &mut bool,
    ) -> bool {
        if depth >= MAX_ROUTE_DEPTH || !is_preaccel_dialer_target(pool) {
            return false;
        }
        let Some(members) = self.groups.get(pool) else {
            return false;
        };
        for member in members {
            if member == "DIRECT" {
                continue;
            }
            if self.groups.contains_key(member) {
                if !self.visit_physical_relays(member, depth + 1, matches, saw_physical) {
                    return false;
                }
            } else if self.proxies.contains(member) {
                *saw_physical = true;
                if !matches(member) {
                    return false;
                }
            } else {
                return false;
            }
        }
        true
    }

    fn pool_matches(
        &self,
        pool: &str,
        depth: usize,
        all_members: bool,
        matches: &impl Fn(&str) -> bool,
    ) -> bool {
        if depth >= MAX_ROUTE_DEPTH || !is_preaccel_dialer_target(pool) {
            return false;
        }
        let Some(members) = self.groups.get(pool) else {
            return false;
        };
        let mut results = members.iter().map(|member| {
            if self.groups.contains_key(member) {
                self.pool_matches(member, depth + 1, all_members, matches)
            } else {
                (member == "DIRECT" || self.proxies.contains(member)) && matches(member)
            }
        });
        if all_members {
            results.all(|member_matches| member_matches)
        } else {
            results.any(|member_matches| member_matches)
        }
    }
}

fn relay_matches(egress: &str, faulty_names: &HashSet<&str>, global: bool) -> bool {
    if egress == "DIRECT" {
        global && faulty_names.contains(PREACCEL_DEGRADED_DIRECT_TOKEN)
    } else {
        faulty_names.contains(egress)
    }
}

fn affected_relay_groups<'a>(
    current: (&'a CompiledRoutingTopology, &CompiledRelayPaths),
    previous: Option<(&CompiledRoutingTopology, &CompiledRelayPaths)>,
    faulty_names: &HashSet<&str>,
    explicit_departed: &[&str],
    live_observed_egress: Option<&str>,
    active_nodes_by_group: &HashMap<String, String>,
) -> Vec<&'a str> {
    let (topology, paths) = current;
    topology
        .group_names
        .iter()
        .filter_map(|(group_id, group_name)| {
            let current_pools =
                paths.group_candidate_pools(topology, group_id, active_nodes_by_group, 0);
            if current_pools.is_empty() {
                return None;
            }
            let confirmed = current_pools.iter().any(|&pool| {
                paths.confirmed_relay_failure(
                    pool,
                    faulty_names,
                    explicit_departed,
                    live_observed_egress,
                ) || previous.is_some_and(|(previous_topology, previous_paths)| {
                    previous_topology.group_names.get(group_id) == Some(group_name)
                        && previous_paths
                            .group_candidate_pools(
                                previous_topology,
                                group_id,
                                active_nodes_by_group,
                                0,
                            )
                            .contains(&pool)
                        && previous_paths.confirmed_relay_failure(
                            pool,
                            faulty_names,
                            explicit_departed,
                            live_observed_egress,
                        )
                })
            });
            confirmed.then_some(group_name.as_str())
        })
        .collect()
}

fn affected_affinity_relay_groups<'a>(
    current: (&'a CompiledRoutingTopology, &CompiledRelayPaths),
    previous: Option<(&CompiledRoutingTopology, &CompiledRelayPaths)>,
    affinity_pool: &str,
    departed_relay: &str,
    active_nodes_by_group: &HashMap<String, String>,
) -> Vec<&'a str> {
    if affinity_pool == PREACCEL_SELECT_GROUP_NAME || !is_preaccel_dialer_target(affinity_pool) {
        return Vec::new();
    }
    let (topology, paths) = current;
    topology
        .group_names
        .iter()
        .filter_map(|(group_id, group_name)| {
            let current_pools =
                paths.group_candidate_pools(topology, group_id, active_nodes_by_group, 0);
            if !current_pools.contains(&affinity_pool) {
                return None;
            }
            let confirmed = paths.pool_matches(affinity_pool, 0, false, &|member| {
                member == departed_relay
            }) || previous.is_some_and(|(previous_topology, previous_paths)| {
                previous_topology.group_names.get(group_id) == Some(group_name)
                    && previous_paths
                        .group_candidate_pools(
                            previous_topology,
                            group_id,
                            active_nodes_by_group,
                            0,
                        )
                        .contains(&affinity_pool)
                    && previous_paths.pool_matches(affinity_pool, 0, false, &|member| {
                        member == departed_relay
                    })
            });
            confirmed.then_some(group_name.as_str())
        })
        .collect()
}

impl AppState {
    /// Reset session-storm buffers ONLY for business groups riding a specific per-host affinity
    /// fallback pool (`affinity_pool`, never `PREACCEL_SELECT_GROUP_NAME`) that just switched away
    /// from `departed_relay`, without falsely clearing unrelated global pre-acceleration groups.
    pub(crate) fn reset_affinity_group_path_storms(
        &self,
        affinity_pool: &str,
        departed_relay: &str,
    ) {
        let pool_trimmed = affinity_pool.trim();
        let departed_trimmed = departed_relay.trim();
        if pool_trimmed.is_empty()
            || pool_trimmed == PREACCEL_SELECT_GROUP_NAME
            || !is_preaccel_dialer_target(pool_trimmed)
            || departed_trimmed.is_empty()
            || departed_trimmed == "DIRECT"
            || self.snapshot_config().proxy_mode == ProxyMode::Direct
        {
            return;
        }
        // Snapshot active node IDs BEFORE acquiring `self.routing` read lock (strict lock order).
        let active_nodes_by_group: HashMap<String, String> = self
            .storage
            .lock()
            .ok()
            .and_then(|db| db.list_multi_groups().ok())
            .map(|groups| {
                groups
                    .into_iter()
                    .filter_map(|g| {
                        let active = g.active_node_id?.trim().to_string();
                        if active.is_empty() {
                            None
                        } else {
                            Some((g.id, active))
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        let (version, current, previous) = {
            let Ok(routing) = self.routing.read() else {
                return;
            };
            if routing.transitioning {
                return;
            }
            let Some(current) = &routing.current else {
                return;
            };
            let previous = routing
                .previous
                .as_ref()
                .filter(|(_, since)| since.elapsed() <= RESET_EVIDENCE_WINDOW)
                .map(|(previous, _)| previous.clone());
            (routing.version, current.clone(), previous)
        };
        for group_name in affected_affinity_relay_groups(
            (&current.topology, &current.relay_paths),
            previous
                .as_ref()
                .map(|previous| (previous.topology.as_ref(), &previous.relay_paths)),
            pool_trimmed,
            departed_trimmed,
            &active_nodes_by_group,
        ) {
            if !self.is_routing_version(version) {
                return;
            }
            self.reset_session_storm_for_group(group_name);
        }
    }

    pub(crate) fn reset_relay_path_storms_with_departed_list(
        &self,
        relay_names: &HashSet<String>,
        departed_global_egresses: &[&str],
    ) {
        let faulty_names: HashSet<&str> = relay_names
            .iter()
            .map(|name| name.trim())
            .filter(|name| !name.is_empty() && *name != "DIRECT")
            .collect();
        if faulty_names.is_empty() || self.snapshot_config().proxy_mode == ProxyMode::Direct {
            return;
        }
        // Snapshot active node IDs BEFORE acquiring `self.routing` read lock (strict lock order).
        let active_nodes_by_group: HashMap<String, String> = self
            .storage
            .lock()
            .ok()
            .and_then(|db| db.list_multi_groups().ok())
            .map(|groups| {
                groups
                    .into_iter()
                    .filter_map(|g| {
                        let active = g.active_node_id?.trim().to_string();
                        if active.is_empty() {
                            None
                        } else {
                            Some((g.id, active))
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        let (version, current, previous, session_started) = {
            let Ok(routing) = self.routing.read() else {
                return;
            };
            if routing.transitioning {
                return;
            }
            let Some(current) = &routing.current else {
                return;
            };
            let previous = routing
                .previous
                .as_ref()
                .filter(|(_, since)| since.elapsed() <= RESET_EVIDENCE_WINDOW)
                .map(|(previous, _)| previous.clone());
            (
                routing.version,
                current.clone(),
                previous,
                routing.session_started,
            )
        };
        let explicit_departed: Vec<&str> = departed_global_egresses
            .iter()
            .map(|name| name.trim())
            .filter(|name| !name.is_empty() && relay_matches(name, &faulty_names, true))
            .collect();
        let live_health = self.snapshot_preaccel_live_health();
        let live_observed_egress = live_health.as_ref().and_then(|health| {
            let at = DateTime::parse_from_rfc3339(health.get("sampled_at")?.as_str()?)
                .ok()?
                .with_timezone(&Utc);
            let age = Utc::now().signed_duration_since(at).to_std().ok()?;
            if age > RESET_EVIDENCE_WINDOW || session_started.is_none_or(|start| start > at) {
                return None;
            }
            match health.get("active_relay").and_then(|value| value.as_str()) {
                Some(relay_name) => Some(relay_name),
                None if health
                    .get("degraded_direct")
                    .and_then(|value| value.as_bool())
                    == Some(true) =>
                {
                    Some("DIRECT")
                }
                None => None,
            }
        });
        for group_name in affected_relay_groups(
            (&current.topology, &current.relay_paths),
            previous
                .as_ref()
                .map(|previous| (previous.topology.as_ref(), &previous.relay_paths)),
            &faulty_names,
            &explicit_departed,
            live_observed_egress,
            &active_nodes_by_group,
        ) {
            if !self.is_routing_version(version) {
                return;
            }
            self.reset_session_storm_for_group(group_name);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use catcloud_core::core_adapter::config_compiler::PREACCEL_AFFINITY_GROUP_PREFIX;

    fn fixture() -> (CompiledRoutingTopology, CompiledRelayPaths) {
        let affinity = format!("{PREACCEL_AFFINITY_GROUP_PREFIX}cloud-b");
        let mut topology = CompiledRoutingTopology::default();
        let mut paths = CompiledRelayPaths::default();
        for (group_id, compiled_group, is_select, bindings) in [
            (
                "affected",
                "compiled global",
                true,
                vec![CompiledDialerBinding::GlobalPreAccel],
            ),
            (
                "direct",
                "compiled direct",
                true,
                vec![CompiledDialerBinding::Direct],
            ),
            (
                "affinity",
                "compiled affinity",
                true,
                vec![CompiledDialerBinding::AffinityPreAccel(affinity.clone())],
            ),
            (
                "mixed",
                "compiled mixed",
                true,
                vec![
                    CompiledDialerBinding::GlobalPreAccel,
                    CompiledDialerBinding::Direct,
                ],
            ),
            (
                "mixed-lb",
                "compiled mixed-lb",
                false,
                vec![
                    CompiledDialerBinding::GlobalPreAccel,
                    CompiledDialerBinding::Direct,
                ],
            ),
            (
                "chain-front",
                "compiled chain-front",
                true,
                vec![
                    CompiledDialerBinding::GlobalPreAccel,
                    CompiledDialerBinding::Direct,
                ],
            ),
            (
                "chain-landing",
                "compiled chain-landing",
                true,
                vec![CompiledDialerBinding::ChainGroup {
                    group_id: "chain-front".to_owned(),
                    group_name: "compiled chain-front".to_owned(),
                    is_select_group: true,
                }],
            ),
        ] {
            let mut ids = Vec::new();
            let mut names = Vec::new();
            for (index, binding) in bindings.into_iter().enumerate() {
                let id = format!("{group_id}-{index}");
                let name = format!("compiled {id}");
                topology.node_names.insert(id.clone(), name.clone());
                topology.bindings.insert(id.clone(), binding);
                ids.push(id);
                names.push(name);
            }
            topology
                .group_names
                .insert(group_id.to_owned(), compiled_group.to_owned());
            topology.group_members.insert(group_id.to_owned(), ids);
            if is_select {
                topology.select_group_ids.insert(group_id.to_owned());
            }
            paths.groups.insert(compiled_group.to_owned(), names);
        }
        paths.proxies = HashSet::from(["cloud-a".to_owned(), "cloud-b".to_owned()]);
        paths.groups.insert(
            PREACCEL_SELECT_GROUP_NAME.to_owned(),
            vec![
                "cloud-a".to_owned(),
                "cloud-b".to_owned(),
                "DIRECT".to_owned(),
            ],
        );
        paths
            .groups
            .insert(affinity, vec!["cloud-b".to_owned(), "DIRECT".to_owned()]);
        (topology, paths)
    }

    #[test]
    fn reset_uses_confirmed_global_path_not_candidate_membership() {
        let (topology, paths) = fixture();
        let faulty = HashSet::from(["cloud-a"]);
        // Pin mixed groups onto their direct members so only pure global + mixed-lb are isolated.
        let active = HashMap::from([
            ("mixed".to_owned(), "mixed-1".to_owned()),
            ("chain-front".to_owned(), "chain-front-1".to_owned()),
        ]);
        assert!(
            affected_relay_groups((&topology, &paths), None, &faulty, &[], None, &active).is_empty()
        );
        assert!(
            affected_relay_groups(
                (&topology, &paths),
                None,
                &faulty,
                &[],
                Some("cloud-b"),
                &active
            )
            .is_empty()
        );
        let mut hit = affected_relay_groups(
            (&topology, &paths),
            None,
            &faulty,
            &[],
            Some("cloud-a"),
            &active,
        );
        hit.sort();
        assert_eq!(hit, vec!["compiled global", "compiled mixed-lb"]);
    }

    #[test]
    fn reset_accepts_previous_cloud_only_when_current_group_keeps_that_path() {
        let (previous_topology, previous_paths) = fixture();
        let (mut topology, mut paths) = fixture();
        let active = HashMap::from([
            ("mixed".to_owned(), "mixed-1".to_owned()),
            ("chain-front".to_owned(), "chain-front-1".to_owned()),
        ]);
        paths.groups.insert(
            PREACCEL_SELECT_GROUP_NAME.to_owned(),
            vec!["cloud-b".to_owned()],
        );
        let previous = Some((&previous_topology, &previous_paths));
        let faulty = HashSet::from(["cloud-a"]);
        let mut hit = affected_relay_groups(
            (&topology, &paths),
            previous,
            &faulty,
            &["cloud-a"],
            None,
            &active,
        );
        hit.sort();
        assert_eq!(hit, vec!["compiled global", "compiled mixed-lb"]);
        topology
            .bindings
            .insert("affected-0".to_owned(), CompiledDialerBinding::Direct);
        topology
            .bindings
            .insert("mixed-lb-0".to_owned(), CompiledDialerBinding::Direct);
        assert!(
            affected_relay_groups(
                (&topology, &paths),
                previous,
                &faulty,
                &["cloud-a"],
                None,
                &active
            )
            .is_empty()
        );
    }

    #[test]
    fn reset_handles_mixed_select_implicit_first_chain_group_affinity_and_full_pool_outage() {
        let (topology, paths) = fixture();
        let faulty_a = HashSet::from(["cloud-a"]);

        // 1. Implicit first-member fallback for select groups when DB active_node_id is None,
        //    plus ChainGroup riding a mixed front pool -> all global-riding groups cleared.
        let empty = HashMap::new();
        let mut hit_implicit = affected_relay_groups(
            (&topology, &paths),
            None,
            &faulty_a,
            &["cloud-a"],
            None,
            &empty,
        );
        hit_implicit.sort();
        assert_eq!(
            hit_implicit,
            vec![
                "compiled chain-front",
                "compiled chain-landing",
                "compiled global",
                "compiled mixed",
                "compiled mixed-lb",
            ]
        );

        // 2. When mixed select & chain-front are pinned to their direct members, neither mixed nor
        //    chain-landing is falsely cleared.
        let active_direct = HashMap::from([
            ("mixed".to_owned(), "mixed-1".to_owned()),
            ("chain-front".to_owned(), "chain-front-1".to_owned()),
        ]);
        let mut hit_direct = affected_relay_groups(
            (&topology, &paths),
            None,
            &faulty_a,
            &["cloud-a"],
            None,
            &active_direct,
        );
        hit_direct.sort();
        assert_eq!(hit_direct, vec!["compiled global", "compiled mixed-lb"]);

        // 3. Unrelated explicit departed hint MUST NOT shadow `live_observed_egress`.
        let mut hit_fallback = affected_relay_groups(
            (&topology, &paths),
            None,
            &faulty_a,
            &["non-existent-relay"],
            Some("cloud-a"),
            &active_direct,
        );
        hit_fallback.sort();
        assert_eq!(hit_fallback, vec!["compiled global", "compiled mixed-lb"]);

        // 4. Per-host affinity pool with trailing `DIRECT` safety net MUST match when its physical
        //    relay (`cloud-b`) is faulty!
        let faulty_b = HashSet::from(["cloud-b"]);
        assert_eq!(
            affected_relay_groups(
                (&topology, &paths),
                None,
                &faulty_b,
                &[],
                None,
                &active_direct
            ),
            vec!["compiled affinity"]
        );

        // 5. Full-pool global outage (`cloud-a` + `cloud-b`, with trailing `DIRECT`) MUST match
        //    even when both explicit departed and live observed egress are unavailable, AND even
        //    after `update_relay_selection` has moved `live_observed_egress` to `Some("DIRECT")`!
        let faulty_all = HashSet::from(["cloud-a", "cloud-b"]);
        for live_obs in [None, Some("DIRECT")] {
            let mut hit_all = affected_relay_groups(
                (&topology, &paths),
                None,
                &faulty_all,
                &[],
                live_obs,
                &active_direct,
            );
            hit_all.sort();
            assert_eq!(
                hit_all,
                vec!["compiled affinity", "compiled global", "compiled mixed-lb"],
                "full-pool outage must still match under live_observed={live_obs:?}"
            );
        }

        // 6. Multi-relay affinity pool (`["cloud-a", "cloud-b", "DIRECT"]`) switching away from
        //    `cloud-a` to healthy `cloud-b` MUST clear the affinity-bound group ONLY and NEVER
        //    falsely clear unrelated global preaccel groups.
        let (_, mut multi_paths) = fixture();
        let affinity_name = format!("{PREACCEL_AFFINITY_GROUP_PREFIX}cloud-b");
        multi_paths.groups.insert(
            affinity_name.clone(),
            vec![
                "cloud-a".to_owned(),
                "cloud-b".to_owned(),
                "DIRECT".to_owned(),
            ],
        );
        assert_eq!(
            affected_affinity_relay_groups(
                (&topology, &multi_paths),
                None,
                &affinity_name,
                "cloud-a",
                &active_direct,
            ),
            vec!["compiled affinity"]
        );
        // Never touches global selector even if caller mistakenly passed it.
        assert!(
            affected_affinity_relay_groups(
                (&topology, &multi_paths),
                None,
                PREACCEL_SELECT_GROUP_NAME,
                "cloud-a",
                &active_direct,
            )
            .is_empty()
        );
    }
}
