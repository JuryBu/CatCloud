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

    fn group_pool<'a>(
        &self,
        topology: &'a CompiledRoutingTopology,
        group_id: &str,
        depth: usize,
    ) -> Option<&'a str> {
        let group_name = topology.group_names.get(group_id)?;
        let members = topology.group_members.get(group_id)?;
        let exact_members = self.groups.get(group_name)?;
        if members.len() != exact_members.len()
            || members.iter().any(|id| {
                topology
                    .node_names
                    .get(id)
                    .is_none_or(|name| !exact_members.contains(name))
            })
        {
            return None;
        }
        let mut pools = members
            .iter()
            .map(|node_id| self.node_pool(topology, node_id, depth));
        let pool = pools.next().flatten()?;
        pools
            .all(|member_pool| member_pool == Some(pool))
            .then_some(pool)
    }

    fn node_pool<'a>(
        &self,
        topology: &'a CompiledRoutingTopology,
        node_id: &str,
        depth: usize,
    ) -> Option<&'a str> {
        if depth >= MAX_ROUTE_DEPTH {
            return None;
        }
        match topology.bindings.get(node_id)? {
            CompiledDialerBinding::GlobalPreAccel => Some(PREACCEL_SELECT_GROUP_NAME),
            CompiledDialerBinding::AffinityPreAccel(group_name) => Some(group_name),
            CompiledDialerBinding::ChainNode { node_id, .. } => {
                self.node_pool(topology, node_id, depth + 1)
            }
            CompiledDialerBinding::ChainGroup { group_id, .. } => {
                self.group_pool(topology, group_id, depth + 1)
            }
            CompiledDialerBinding::Direct | CompiledDialerBinding::Unresolved { .. } => None,
        }
    }

    fn confirmed_relay_failure(
        &self,
        pool: &str,
        faulty_names: &HashSet<&str>,
        observed_global_egress: Option<&str>,
    ) -> bool {
        let global = pool == PREACCEL_SELECT_GROUP_NAME;
        if global {
            if let Some(observed) = observed_global_egress {
                return relay_matches(observed, faulty_names, true)
                    && self.pool_matches(pool, 0, false, &|member| member == observed);
            }
        }
        self.pool_matches(pool, 0, true, &|member| {
            relay_matches(member, faulty_names, global)
        })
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
    observed_global_egress: Option<&str>,
) -> Vec<&'a str> {
    let (topology, paths) = current;
    topology
        .group_names
        .iter()
        .filter_map(|(group_id, group_name)| {
            let pool = paths.group_pool(topology, group_id, 0)?;
            let confirmed =
                paths.confirmed_relay_failure(pool, faulty_names, observed_global_egress)
                    || previous.is_some_and(|(previous_topology, previous_paths)| {
                        previous_topology.group_names.get(group_id) == Some(group_name)
                            && previous_paths.group_pool(previous_topology, group_id, 0)
                                == Some(pool)
                            && previous_paths.confirmed_relay_failure(
                                pool,
                                faulty_names,
                                observed_global_egress,
                            )
                    });
            confirmed.then_some(group_name.as_str())
        })
        .collect()
}

impl AppState {
    pub(crate) fn reset_relay_path_storms(&self, relay_names: &HashSet<String>) {
        let faulty_names: HashSet<&str> = relay_names
            .iter()
            .map(|name| name.trim())
            .filter(|name| !name.is_empty() && *name != "DIRECT")
            .collect();
        if faulty_names.is_empty() || self.snapshot_config().proxy_mode == ProxyMode::Direct {
            return;
        }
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
        let live_health = self.snapshot_preaccel_live_health();
        let observed_global_egress = live_health.as_ref().and_then(|health| {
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
            observed_global_egress,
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
        for (group_id, compiled_group, bindings) in [
            (
                "affected",
                "compiled global",
                vec![CompiledDialerBinding::GlobalPreAccel],
            ),
            (
                "direct",
                "compiled direct",
                vec![CompiledDialerBinding::Direct],
            ),
            (
                "affinity",
                "compiled affinity",
                vec![CompiledDialerBinding::AffinityPreAccel(affinity.clone())],
            ),
            (
                "mixed",
                "compiled mixed",
                vec![
                    CompiledDialerBinding::GlobalPreAccel,
                    CompiledDialerBinding::Direct,
                ],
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
        assert!(affected_relay_groups((&topology, &paths), None, &faulty, None).is_empty());
        assert!(
            affected_relay_groups((&topology, &paths), None, &faulty, Some("cloud-b")).is_empty()
        );
        assert_eq!(
            affected_relay_groups((&topology, &paths), None, &faulty, Some("cloud-a")),
            vec!["compiled global"]
        );
    }

    #[test]
    fn reset_accepts_previous_cloud_only_when_current_group_keeps_that_path() {
        let (previous_topology, previous_paths) = fixture();
        let (mut topology, mut paths) = fixture();
        paths.groups.insert(
            PREACCEL_SELECT_GROUP_NAME.to_owned(),
            vec!["cloud-b".to_owned()],
        );
        let previous = Some((&previous_topology, &previous_paths));
        let faulty = HashSet::from(["cloud-a"]);
        assert_eq!(
            affected_relay_groups((&topology, &paths), previous, &faulty, Some("cloud-a")),
            vec!["compiled global"]
        );
        topology
            .bindings
            .insert("affected-0".to_owned(), CompiledDialerBinding::Direct);
        assert!(
            affected_relay_groups((&topology, &paths), previous, &faulty, Some("cloud-a"))
                .is_empty()
        );
    }
}
