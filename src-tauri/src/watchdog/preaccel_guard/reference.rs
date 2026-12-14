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
}

pub(super) fn select(
    st: &AppState,
    cfg: &AppConfig,
    supports_ipv6: bool,
    active_scope_only: bool,
    requested: Option<&str>,
) -> Option<Reference> {
    let (_, topology) = st.routing_snapshot();
    let (nodes, groups, snapshots) = {
        let db = st.storage.try_lock().ok()?;
        let nodes = db.list_nodes().ok()?;
        let groups = db.list_multi_groups().ok()?;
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
        .and_then(|group_id| groups.iter().find(|group| group.id == group_id));
    let primary_id = match cfg.route_mode {
        RouteTargetMode::Single => cfg.active_single_node_id.as_deref(),
        RouteTargetMode::Group => active_group.and_then(|group| group.active_node_id.as_deref()),
    };
    let active_ids = primary_id.into_iter().chain(
        groups
            .iter()
            .filter(|group| {
                group.independent_routing && topology.group_names.contains_key(&group.id)
            })
            .filter_map(|group| group.active_node_id.as_deref()),
    );
    let active_nodes: Vec<_> = active_ids
        .filter(|id| requested.is_none_or(|expected| expected == *id))
        .filter_map(|id| nodes.iter().find(|node| node.enabled && node.id == id))
        .collect();
    let direct = |node: &ProxyNode| -> Option<Reference> {
        Some(Reference {
            node: node.clone(),
            compiled: topology.node_names.get(&node.id)?.clone(),
            group_selections: Vec::new(),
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
    if let Some(node) = active_nodes.iter().copied().find(|node| eligible(node)) {
        return direct(node);
    }
    if !active_scope_only
        && let Some(node) = active_group.and_then(|group| best_peer(Some(&group.member_node_ids)))
    {
        return direct(node);
    }
    for landing in active_nodes {
        if let Some((node, group_selections)) = resolve_entry(landing, &nodes, &groups, &topology)
            && eligible(node)
        {
            return Some(Reference {
                node: node.clone(),
                compiled: topology.node_names.get(&node.id)?.clone(),
                group_selections,
            });
        }
    }
    if active_scope_only {
        None
    } else {
        best_peer(None).and_then(direct)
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
}
