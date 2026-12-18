use std::collections::{HashMap, HashSet};

use catcloud_core::core_adapter::config_compiler::{
    CompiledDialerBinding, CompiledRoutingTopology,
};
use catcloud_core::models::{
    AppConfig, MAX_EXPLICIT_CHAIN_DIALER_HOPS, MultiGroup, ProxyNode, RouteTargetMode,
    is_ipv6_only_node,
};

use crate::commands::AppState;

pub(super) struct Reference {
    pub node: ProxyNode,
    pub compiled: String,
    pub group_selections: Vec<(String, String)>,
    /// True ONLY when `node` is the actual physical `GlobalPreAccel` entry of a currently active
    /// primary or independent-routing business path (either direct or reached via explicit
    /// `ChainNode` / single-select `ChainGroup` resolution). False for diagnostic peer fallbacks.
    pub is_active_route_entry: bool,
}

/// Strictly bound wave-review reference proving `(group_id, node_id)` is an active single-select
/// business group's current direct `GlobalPreAccel` exit with zero fallback to unrelated peers or
/// chained fronts.
pub(super) struct WaveReference {
    pub reference: Reference,
    pub group_id: String,
    pub node_id: String,
}

/// Transient error when reading SQLite state for `select_for_wave` (must map to retryable `Busy`,
/// never terminal `Untested`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WaveReferenceError {
    SnapshotUnavailable,
}

/// Strict selector for exact domestic-relay wave attribution:
/// - `group_id` MUST be an active primary or `independent_routing` single-select business group
///   present in the compiled topology (never `chain_only`, never LB/url-test);
/// - The group's resolved compiled active member MUST equal `node_id`;
/// - `node_id` MUST be an enabled non-chained direct `GlobalPreAccel` node matching the live
///   compiled probe fingerprint and IPv6/transport requirements;
/// - NEVER falls back to unrelated peers or chained fronts;
/// - Returns `Err(WaveReferenceError::SnapshotUnavailable)` on transient DB lock contention so
///   callers preserve bounded `Busy` retry semantics instead of terminating the wave as `Untested`.
pub(super) fn select_for_wave(
    st: &AppState,
    cfg: &AppConfig,
    group_id: &str,
    node_id: &str,
    supports_ipv6: bool,
) -> Result<Option<WaveReference>, WaveReferenceError> {
    if cfg.route_mode != RouteTargetMode::Group {
        return Ok(None);
    }
    let (_, topology) = st.routing_snapshot();
    if topology.chain_only_group_ids.contains(group_id)
        || !topology.select_group_ids.contains(group_id)
    {
        return Ok(None);
    }
    let Some(group_name) = topology.group_names.get(group_id) else {
        return Ok(None);
    };
    let Some(members) = topology.group_members.get(group_id) else {
        return Ok(None);
    };
    let (nodes, groups) = {
        let db = st
            .storage
            .try_lock()
            .map_err(|_| WaveReferenceError::SnapshotUnavailable)?;
        let nodes = db
            .list_nodes()
            .map_err(|_| WaveReferenceError::SnapshotUnavailable)?;
        let groups = db
            .list_multi_groups()
            .map_err(|_| WaveReferenceError::SnapshotUnavailable)?;
        (nodes, groups)
    };
    let active_primary_gid = cfg
        .active_group_id
        .as_deref()
        .and_then(|gid| groups.iter().find(|g| g.id == gid))
        .filter(|g| {
            !topology.chain_only_group_ids.contains(&g.id)
                && topology.group_names.contains_key(&g.id)
        })
        .or_else(|| {
            groups.iter().find(|g| {
                !topology.chain_only_group_ids.contains(&g.id)
                    && topology.group_names.contains_key(&g.id)
            })
        })
        .map(|g| g.id.as_str());
    let Some(group) = groups.iter().find(|g| g.id == group_id) else {
        return Ok(None);
    };
    let is_active_scope = active_primary_gid == Some(group_id) || group.independent_routing;
    if !is_active_scope {
        return Ok(None);
    }
    let Some(resolved_member_id) = group
        .active_node_id
        .as_deref()
        .and_then(|aid| members.iter().find(|m| m.as_str() == aid))
        .or_else(|| members.first())
        .map(String::as_str)
    else {
        return Ok(None);
    };
    if resolved_member_id != node_id {
        return Ok(None);
    }
    let Some(node) = nodes.iter().find(|n| n.enabled && n.id == node_id) else {
        return Ok(None);
    };
    if node.has_effective_chain_dialer()
        || node.is_udp_only_transport()
        || (!supports_ipv6 && is_ipv6_only_node(node))
        || !topology.matches_probe_node(node)
        || !matches!(
            topology.bindings.get(&node.id),
            Some(CompiledDialerBinding::GlobalPreAccel)
        )
    {
        return Ok(None);
    }
    let Some(compiled) = topology.node_names.get(&node.id).cloned() else {
        return Ok(None);
    };
    Ok(Some(WaveReference {
        reference: Reference {
            node: node.clone(),
            compiled: compiled.clone(),
            group_selections: vec![(group_name.clone(), compiled)],
            is_active_route_entry: true,
        },
        group_id: group_id.to_string(),
        node_id: node_id.to_string(),
    }))
}

pub(super) fn select(
    st: &AppState,
    cfg: &AppConfig,
    supports_ipv6: bool,
    active_scope_only: bool,
    requested: Option<&str>,
) -> Option<Reference> {
    select_with_error(st, cfg, supports_ipv6, active_scope_only, requested)
        .ok()
        .flatten()
}

pub(super) fn select_with_error(
    st: &AppState,
    cfg: &AppConfig,
    supports_ipv6: bool,
    active_scope_only: bool,
    requested: Option<&str>,
) -> Result<Option<Reference>, WaveReferenceError> {
    let (_, topology) = st.routing_snapshot();
    let (nodes, groups, snapshots) = {
        let db = st
            .storage
            .try_lock()
            .map_err(|_| WaveReferenceError::SnapshotUnavailable)?;
        let nodes = db
            .list_nodes()
            .map_err(|_| WaveReferenceError::SnapshotUnavailable)?;
        let groups = db
            .list_multi_groups()
            .map_err(|_| WaveReferenceError::SnapshotUnavailable)?;
        let snapshots = if active_scope_only {
            HashMap::new()
        } else {
            let ids: Vec<_> = nodes.iter().map(|node| node.id.clone()).collect();
            db.get_probe_snapshots_batch(&ids, None).unwrap_or_default()
        };
        (nodes, groups, snapshots)
    };
    let eligible = |node: &ProxyNode| {
        node.enabled
            && !node.has_effective_chain_dialer()
            && !node.is_udp_only_transport()
            && (supports_ipv6 || !is_ipv6_only_node(node))
            && topology.node_names.contains_key(&node.id)
            && topology.matches_probe_node(node)
            && matches!(
                topology.bindings.get(&node.id),
                Some(CompiledDialerBinding::GlobalPreAccel)
            )
    };
    let active_group = cfg
        .active_group_id
        .as_deref()
        .and_then(|group_id| groups.iter().find(|group| group.id == group_id))
        .filter(|g| {
            !topology.chain_only_group_ids.contains(&g.id)
                && topology.group_names.contains_key(&g.id)
        })
        .or_else(|| {
            groups.iter().find(|g| {
                !topology.chain_only_group_ids.contains(&g.id)
                    && topology.group_names.contains_key(&g.id)
            })
        });

    // Resolve an active business group's proven single-select member and attach its top-level
    // `(group_name, compiled_member_name)` selection anchor so `confirms_reference` verifies both
    // outer business group selection and inner chain-front group selections against the live core.
    // Ghost `active_node_id` pointers (no longer in `topology.group_members`) are rejected and fall
    // back to the first compiled member; non-select (LB/url-test) business groups cannot prove a
    // single active member and are skipped for `is_active_route_entry = true`.
    let resolve_select_group_active = |group: &MultiGroup| -> Option<(&str, Option<(String, String)>)> {
        if !topology.select_group_ids.contains(&group.id) {
            return None;
        }
        let group_name = topology.group_names.get(&group.id)?;
        let members = topology.group_members.get(&group.id)?;
        let member_id = group
            .active_node_id
            .as_deref()
            .and_then(|aid| members.iter().find(|m| m.as_str() == aid))
            .or_else(|| members.first())?
            .as_str();
        let compiled_member = topology.node_names.get(member_id)?;
        Some((member_id, Some((group_name.clone(), compiled_member.clone()))))
    };

    let mut active_entries: Vec<(&ProxyNode, Vec<(String, String)>)> = Vec::new();
    match cfg.route_mode {
        RouteTargetMode::Single => {
            if let Some(id) = cfg
                .active_single_node_id
                .as_deref()
                .filter(|id| requested.is_none_or(|expected| expected == *id))
                && let Some(node) = nodes.iter().find(|node| node.enabled && node.id == id)
            {
                active_entries.push((node, Vec::new()));
            }
        }
        RouteTargetMode::Group => {
            if let Some(group) = active_group
                && let Some((member_id, anchor)) = resolve_select_group_active(group)
                && requested.is_none_or(|expected| expected == member_id)
                && let Some(node) = nodes
                    .iter()
                    .find(|node| node.enabled && node.id == member_id)
            {
                active_entries.push((node, anchor.into_iter().collect()));
            }
        }
    }
    for group in &groups {
        if group.independent_routing
            && topology.group_names.contains_key(&group.id)
            && let Some((member_id, anchor)) = resolve_select_group_active(group)
            && requested.is_none_or(|expected| expected == member_id)
            && let Some(node) = nodes
                .iter()
                .find(|node| node.enabled && node.id == member_id)
        {
            active_entries.push((node, anchor.into_iter().collect()));
        }
    }

    let direct = |node: &ProxyNode,
                  group_selections: Vec<(String, String)>,
                  is_active_route_entry: bool|
     -> Option<Reference> {
        Some(Reference {
            node: node.clone(),
            compiled: topology.node_names.get(&node.id)?.clone(),
            group_selections,
            is_active_route_entry,
        })
    };
    let best_peer = |members: Option<&[String]>| {
        nodes
            .iter()
            .filter(|node| eligible(node) && members.is_none_or(|ids| ids.contains(&node.id)))
            .min_by(|left, right| {
                let left = (left, snapshots.get(&left.id));
                let right = (right, snapshots.get(&right.id));
                right
                    .1
                    .is_some_and(|sample| sample.ok)
                    .cmp(&left.1.is_some_and(|sample| sample.ok))
                    .then_with(|| {
                        right
                            .1
                            .and_then(|sample| sample.up_mbps)
                            .unwrap_or(0.0)
                            .total_cmp(&left.1.and_then(|sample| sample.up_mbps).unwrap_or(0.0))
                    })
                    .then_with(|| left.0.id.cmp(&right.0.id))
            })
    };
    if let Some((node, anchors)) = active_entries.iter().find(|(node, _)| eligible(node)) {
        return Ok(direct(node, anchors.clone(), true));
    }
    // Always resolve active chained routes to their real physical entry BEFORE falling back to an
    // unrelated non-active peer in the group, so ordinary A/B probes test the live business path
    // and never misattribute a peer's failure/health to the active exit.
    for (landing, outer_anchors) in active_entries {
        if let Some((node, mut chain_selections)) =
            resolve_entry(landing, &nodes, &groups, &topology)
            && eligible(node)
        {
            let mut selections = outer_anchors;
            selections.append(&mut chain_selections);
            let Some(compiled) = topology.node_names.get(&node.id).cloned() else {
                continue;
            };
            return Ok(Some(Reference {
                node: node.clone(),
                compiled,
                group_selections: selections,
                is_active_route_entry: true,
            }));
        }
    }
    if !active_scope_only
        && let Some(node) = active_group.and_then(|group| best_peer(Some(&group.member_node_ids)))
    {
        return Ok(direct(node, Vec::new(), false));
    }
    if active_scope_only {
        Ok(None)
    } else {
        Ok(best_peer(None).and_then(|node| direct(node, Vec::new(), false)))
    }
}

fn resolve_entry<'a>(
    landing: &'a ProxyNode,
    nodes: &'a [ProxyNode],
    groups: &[MultiGroup],
    topology: &CompiledRoutingTopology,
) -> Option<(&'a ProxyNode, Vec<(String, String)>)> {
    let mut node = landing;
    let mut visited = HashSet::from([landing.id.as_str()]);
    let mut selections = Vec::new();
    for _ in 0..MAX_EXPLICIT_CHAIN_DIALER_HOPS {
        let next_id = match topology.bindings.get(&node.id)? {
            CompiledDialerBinding::ChainNode { node_id, .. } => node_id.as_str(),
            CompiledDialerBinding::ChainGroup {
                group_id,
                group_name,
                is_select_group: true,
            } => {
                let group = groups.iter().find(|group| group.id == *group_id)?;
                let active = group.active_node_id.as_deref()?;
                if !topology
                    .group_members
                    .get(group_id)?
                    .iter()
                    .any(|member| member == active)
                {
                    return None;
                }
                selections.push((group_name.clone(), topology.node_names.get(active)?.clone()));
                active
            }
            _ => return None,
        };
        if !visited.insert(next_id) || !topology.node_names.contains_key(next_id) {
            return None;
        }
        node = nodes
            .iter()
            .find(|node| node.enabled && node.id == next_id)?;
        if matches!(
            topology.bindings.get(&node.id),
            Some(CompiledDialerBinding::GlobalPreAccel)
        ) {
            return Some((node, selections));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn follows_compiled_selected_upstream_without_guessing_empty_or_balanced_groups() {
        let landing = ProxyNode {
            id: "landing".into(),
            ..ProxyNode::default()
        };
        let nodes = [ProxyNode {
            id: "front".into(),
            enabled: true,
            ..ProxyNode::default()
        }];
        let binding = |is_select_group| CompiledDialerBinding::ChainGroup {
            group_id: "fronts".into(),
            group_name: "front group".into(),
            is_select_group,
        };
        let mut compiled = CompiledRoutingTopology {
            node_names: HashMap::from([("front".into(), "front proxy".into())]),
            group_members: HashMap::from([("fronts".into(), vec!["front".into()])]),
            bindings: HashMap::from([
                ("landing".into(), binding(true)),
                ("front".into(), CompiledDialerBinding::GlobalPreAccel),
            ]),
            ..CompiledRoutingTopology::default()
        };
        let mut group = MultiGroup {
            id: "fronts".into(),
            ..MultiGroup::default()
        };
        assert!(resolve_entry(&landing, &nodes, &[group.clone()], &compiled).is_none());
        group.active_node_id = Some("front".into());
        let groups = [group.clone()];
        let (node, selections) = resolve_entry(&landing, &nodes, &groups, &compiled).unwrap();
        assert_eq!(node.id, "front");
        assert_eq!(
            selections,
            vec![("front group".into(), "front proxy".into())]
        );
        compiled.bindings.insert("landing".into(), binding(false));
        assert!(resolve_entry(&landing, &nodes, &[group], &compiled).is_none());
    }

    #[test]
    fn select_prefers_active_chained_entry_over_unrelated_peer_and_marks_provenance() {
        use sha2::{Digest, Sha256};

        let make_node = |id: &str, name: &str, server: &str, port: u16| -> ProxyNode {
            let mut node = ProxyNode::default();
            node.id = id.into();
            node.sub_id = "sub-test".into();
            node.name = name.into();
            node.enabled = true;
            node.protocol = "ss".into();
            node.server = server.into();
            node.port = port;
            node.raw_config = serde_json::json!({
                "type": "ss",
                "server": server,
                "port": port,
                "cipher": "aes-128-gcm",
                "password": "test-password",
            });
            node
        };
        let node_fp = |node: &ProxyNode, compiled_name: &str| -> String {
            let mut mapping =
                catcloud_core::core_adapter::config_compiler::build_node_proxy_mapping(
                    node,
                    compiled_name,
                )
                .expect("build mapping");
            mapping.shift_remove("dialer-proxy");
            mapping.shift_remove("name");
            let bytes = serde_json::to_vec(&mapping).expect("serialize mapping");
            format!("{:x}", Sha256::digest(&bytes))
        };

        let tmp_dir = std::env::temp_dir().join(format!(
            "catcloud-ref-select-test-{}",
            uuid::Uuid::new_v4()
        ));
        let paths = catcloud_core::paths::AppPaths::from_data_dir(tmp_dir.clone(), false)
            .expect("init paths");
        let storage = catcloud_core::storage::Storage::open_in_memory().expect("open mem db");

        let mut landing = make_node("tw-hinet", "TW HiNet", "tw.example.com", 443);
        landing.chain_dialer = Some(catcloud_core::models::ChainDialerTarget::Node {
            node_id: "hk-front".into(),
        });
        let hk_front = make_node("hk-front", "HK Front", "hk-front.example.com", 14000);
        let peer_y = make_node("tw-peer-y", "TW Peer Y", "peer-y.example.com", 22509);

        let sub = catcloud_core::models::SubscriptionRecord {
            id: "sub-test".into(),
            name: "Test Sub".into(),
            enabled: true,
            ..Default::default()
        };
        storage.upsert_subscription(&sub).unwrap();
        storage.upsert_node(&landing).unwrap();
        storage.upsert_node(&hk_front).unwrap();
        storage.upsert_node(&peer_y).unwrap();
        let mut grp = MultiGroup::default();
        grp.id = "grp-tw".into();
        grp.name = "TW".into();
        grp.active_node_id = Some("tw-hinet".into());
        grp.member_node_ids = vec!["tw-hinet".into(), "tw-peer-y".into()];
        storage.upsert_multi_group(&grp).unwrap();

        let mut cfg = AppConfig::default();
        cfg.route_mode = RouteTargetMode::Group;
        cfg.active_group_id = Some("grp-tw".into());
        let job_guard =
            std::sync::Arc::new(catcloud_core::process_guard::JobGuard::new().expect("job guard"));
        let state = AppState::new(paths, cfg.clone(), storage, job_guard);

        let mut topology = CompiledRoutingTopology::default();
        topology.group_names.insert("grp-tw".into(), "TW".into());
        topology.select_group_ids.insert("grp-tw".into());
        topology.group_members.insert(
            "grp-tw".into(),
            vec!["tw-hinet".into(), "tw-peer-y".into()],
        );
        topology
            .node_names
            .insert("tw-hinet".into(), "TW HiNet".into());
        topology
            .node_names
            .insert("hk-front".into(), "HK Front".into());
        topology
            .node_names
            .insert("tw-peer-y".into(), "TW Peer Y".into());
        topology
            .proxy_fingerprints
            .insert("TW HiNet".into(), node_fp(&landing, "TW HiNet"));
        topology
            .proxy_fingerprints
            .insert("HK Front".into(), node_fp(&hk_front, "HK Front"));
        topology
            .proxy_fingerprints
            .insert("TW Peer Y".into(), node_fp(&peer_y, "TW Peer Y"));
        topology.bindings.insert(
            "tw-hinet".into(),
            CompiledDialerBinding::ChainNode {
                node_id: "hk-front".into(),
                proxy_name: "HK Front".into(),
            },
        );
        topology
            .bindings
            .insert("hk-front".into(), CompiledDialerBinding::GlobalPreAccel);
        topology
            .bindings
            .insert("tw-peer-y".into(), CompiledDialerBinding::GlobalPreAccel);
        state.publish_test_topology(topology.clone());

        // Even with `active_scope_only = false`, must select the active chained entry `hk-front`
        // (with `is_active_route_entry = true` AND outer business-group anchor `("TW", "TW HiNet")`),
        // NOT the unrelated direct peer `tw-peer-y`!
        let picked = select(&state, &cfg, false, false, None).expect("must select reference");
        assert_eq!(picked.node.id, "hk-front");
        assert!(picked.is_active_route_entry);
        assert_eq!(
            picked.group_selections,
            vec![("TW".to_string(), "TW HiNet".to_string())]
        );

        // Ghost `active_node_id`: if `tw-hinet` is removed from `topology.group_members["grp-tw"]`,
        // must NOT claim `hk-front` as active — falls back to actual compiled member `tw-peer-y`!
        let mut ghost_topology = topology.clone();
        ghost_topology
            .group_members
            .insert("grp-tw".into(), vec!["tw-peer-y".into()]);
        state.publish_test_topology(ghost_topology);
        let ghost_picked = select(&state, &cfg, false, false, None).expect("resolved member");
        assert_eq!(ghost_picked.node.id, "tw-peer-y");
        assert!(ghost_picked.is_active_route_entry);
        assert_eq!(
            ghost_picked.group_selections,
            vec![("TW".to_string(), "TW Peer Y".to_string())]
        );

        // Non-select (LB) business group cannot prove a single active member -> diagnostic only!
        let mut lb_topology = topology.clone();
        lb_topology.select_group_ids.remove("grp-tw");
        state.publish_test_topology(lb_topology);
        let lb_picked = select(&state, &cfg, false, false, None).expect("lb diagnostic fallback");
        assert!(!lb_picked.is_active_route_entry);

        // If the active route does NOT use GlobalPreAccel (e.g., `hk-front` is Direct), fallback
        // peer `tw-peer-y` may still be selected for global diagnostics, but `is_active_route_entry`
        // MUST be `false` so its failure is never written into the active exit's inhibit table.
        topology
            .bindings
            .insert("hk-front".into(), CompiledDialerBinding::Direct);
        state.publish_test_topology(topology);
        let fallback = select(&state, &cfg, false, false, None).expect("fallback diagnostic peer");
        assert_eq!(fallback.node.id, "tw-peer-y");
        assert!(!fallback.is_active_route_entry);

        // `select_for_wave` strictness checks:
        // - Chained active member (`tw-hinet`) MUST return Ok(None) (no front substitution / no peer fallback).
        assert!(matches!(
            select_for_wave(&state, &cfg, "grp-tw", "tw-hinet", false),
            Ok(None)
        ));
        // - Wrong node_id (`tw-peer-y` when active is `tw-hinet`) MUST return Ok(None).
        assert!(matches!(
            select_for_wave(&state, &cfg, "grp-tw", "tw-peer-y", false),
            Ok(None)
        ));
        // - Direct GlobalPreAccel active member in the exact matching group MUST succeed!
        let mut direct_group = grp.clone();
        direct_group.active_node_id = Some("tw-peer-y".into());
        {
            let db = state.storage.lock().unwrap();
            db.upsert_multi_group(&direct_group).unwrap();
        }
        let wave_ref = select_for_wave(&state, &cfg, "grp-tw", "tw-peer-y", false)
            .expect("DB unlocked")
            .expect("exact active direct GlobalPreAccel member must pass select_for_wave");
        assert_eq!(wave_ref.group_id, "grp-tw");
        assert_eq!(wave_ref.node_id, "tw-peer-y");
        assert_eq!(wave_ref.reference.node.id, "tw-peer-y");
        // - Wrong group_id MUST still return Ok(None) even though `tw-peer-y` is eligible!
        assert!(matches!(
            select_for_wave(&state, &cfg, "grp-other", "tw-peer-y", false),
            Ok(None)
        ));
        // - Transient SQLite lock contention MUST surface `Err(SnapshotUnavailable)` (maps to Busy,
        //   never terminal Untested).
        {
            let _held = state.storage.lock().unwrap();
            assert!(matches!(
                select_for_wave(&state, &cfg, "grp-tw", "tw-peer-y", false),
                Err(WaveReferenceError::SnapshotUnavailable)
            ));
        }

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
