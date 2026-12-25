use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use catcloud_core::core_adapter::config_compiler::{
    CompiledDialerBinding, CompiledRoutingTopology, SINGLE_NODE_GROUP_NAME,
};
use catcloud_core::core_adapter::mihomo::{ChainLandingEndpoint, ChainRelayTeardownScope};
use catcloud_core::models::{
    AppConfig, ChainDialerTarget, MultiGroup, MultiGroupMode, MultiGroupState, OverrideMode,
    ProxyNode, RouteTargetMode, validate_group_chain_safety,
};
use tauri::{AppHandle, Manager};

use crate::commands::{AppState, TopologyVersion};

use super::{emit_groups_updated, normalize_endpoint_host, sync_tray_and_window_side_effects};

#[derive(Clone)]
struct PendingChainSelection {
    version: TopologyVersion,
    previous: String,
    requested: String,
    db_previous: Option<String>,
}

impl PendingChainSelection {
    fn belongs_to(&self, current: TopologyVersion) -> bool {
        self.version.core_session_id == current.core_session_id
            && self.version.topology_gen == current.topology_gen
    }
}

#[derive(Default)]
struct PendingChainSelections(Mutex<HashMap<String, PendingChainSelection>>);

struct InvalidateSelectionOnExit<'a>(&'a AppState);

impl Drop for InvalidateSelectionOnExit<'_> {
    fn drop(&mut self) {
        self.0.bump_route_selection();
    }
}

struct ChainSwitchPlan {
    pending: PendingChainSelection,
    landings: Vec<ChainLandingEndpoint>,
    exclusive_old: Option<(String, u16)>,
    affected_groups: Vec<(Option<String>, String)>,
}

pub(super) fn has_effective_member(
    topology: &CompiledRoutingTopology,
    group_id: &str,
    node_id: &str,
) -> bool {
    topology
        .group_members
        .get(group_id)
        .is_some_and(|members| members.iter().any(|id| id == node_id))
        && topology.node_names.contains_key(node_id)
        && topology
            .bindings
            .get(node_id)
            .is_some_and(|binding| !matches!(binding, CompiledDialerBinding::Unresolved { .. }))
}

pub(super) fn has_live_dependents(topology: &CompiledRoutingTopology, group_id: &str) -> bool {
    topology
        .chain_group_dependents
        .get(group_id)
        .is_some_and(|ids| !ids.is_empty())
}

fn downstream_checks(
    topology: &CompiledRoutingTopology,
    cfg: &AppConfig,
    groups: &[MultiGroup],
    group_id: &str,
) -> Option<Vec<(String, String)>> {
    if cfg.route_mode != RouteTargetMode::Group || topology.chain_only_group_ids.contains(group_id)
    {
        return None;
    }
    let primary =
        crate::commands::resolve_verified_primary_group_id(cfg, groups, &[], Some(topology));
    let dependents = topology.chain_group_dependents.get(group_id)?;
    let mut checks = Vec::new();
    let mut is_business = false;
    for group in groups
        .iter()
        .filter(|group| group.independent_routing || primary.as_deref() == Some(group.id.as_str()))
    {
        is_business |= group.id == group_id;
        let Some(members) = topology.group_members.get(&group.id) else {
            continue;
        };
        if !members.iter().any(|id| dependents.contains(id)) {
            continue;
        }
        if !topology.select_group_ids.contains(&group.id) {
            return None;
        }
        let Some(active) = group
            .active_node_id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty() && members.iter().any(|m| m == *id))
            .or_else(|| members.first().map(String::as_str))
        else {
            continue;
        };
        if dependents.iter().any(|dep| dep == active) {
            return None;
        }
        checks.push((
            topology.group_names.get(&group.id)?.clone(),
            topology.node_names.get(active)?.clone(),
        ));
    }
    is_business.then_some(checks)
}

pub(super) async fn confirm_no_active_downstream(
    state: &AppState,
    topology: &CompiledRoutingTopology,
    cfg: &AppConfig,
    group_id: &str,
) -> Result<(), String> {
    let groups = state
        .storage
        .lock()
        .map_err(|_| "读取业务组失败")?
        .list_multi_groups()
        .map_err(|_| "读取分组失败")?;
    let checks = downstream_checks(topology, cfg, &groups, group_id)
        .ok_or("前置仍在承载其它出口，本次不按普通业务组切换")?;
    for (group, expected) in checks {
        if !matches!(
            state
                .adapter
                .verify_group_selection(&group, &expected)
                .await,
            Ok(true)
        ) {
            return Err("下游业务组选择未确认，暂缓切换".into());
        }
    }
    Ok(())
}

fn is_select_mode(group: &MultiGroup) -> bool {
    matches!(
        group.mode,
        MultiGroupMode::StickyBest | MultiGroupMode::ConditionalPool | MultiGroupMode::Manual
    ) && group.state != MultiGroupState::CircuitOpen
}

pub(super) fn is_chain_node_target(
    nodes: &[ProxyNode],
    topology: &CompiledRoutingTopology,
    node_id: &str,
) -> bool {
    let target_id = node_id.trim();
    if topology.bindings.values().any(|binding| {
        matches!(binding, CompiledDialerBinding::ChainNode { node_id: target, .. } if target == target_id)
    }) {
        return true;
    }
    let index = catcloud_core::models::ChainResolutionIndex::new(nodes, &[]);
    nodes.iter().any(|node| {
        node.enabled
            && matches!(
                index.resolve_effective_target(node),
                Some(ChainDialerTarget::Node { node_id: target }) if target.trim() == target_id
            )
    })
}

fn exclusive_old_endpoint(
    topology: &CompiledRoutingTopology,
    nodes: &[ProxyNode],
    config: &AppConfig,
    group_id: &str,
    old: &ProxyNode,
) -> Option<(String, u16)> {
    let host = normalize_endpoint_host(&old.server);
    if host.is_empty()
        || old.port == 0
        || !matches!(
            topology.bindings.get(&old.id),
            Some(
                CompiledDialerBinding::GlobalPreAccel | CompiledDialerBinding::AffinityPreAccel(_)
            )
        )
        || is_chain_node_target(nodes, topology, &old.id)
        || (config.route_mode == RouteTargetMode::Single
            && config.active_single_node_id.as_deref() == Some(old.id.as_str()))
        || topology
            .group_members
            .iter()
            .any(|(id, members)| id != group_id && members.iter().any(|member| member == &old.id))
        || nodes.iter().any(|node| {
            node.id != old.id
                && topology.node_names.contains_key(&node.id)
                && node.port == old.port
                && normalize_endpoint_host(&node.server) == host
        })
    {
        return None;
    }
    Some((old.server.trim().to_owned(), old.port))
}

fn affected_groups(
    config: &AppConfig,
    topology: &CompiledRoutingTopology,
    groups: &[MultiGroup],
    group_id: &str,
    affected: &HashSet<&str>,
    reset_front: bool,
) -> Vec<(Option<String>, String)> {
    let mut resets = Vec::new();
    if config.route_mode == RouteTargetMode::Single
        && config
            .active_single_node_id
            .as_deref()
            .is_some_and(|id| affected.contains(id))
    {
        resets.push((None, SINGLE_NODE_GROUP_NAME.to_owned()));
    }
    for group in groups {
        let id = group.id.trim();
        let Some(name) = topology.group_names.get(id) else {
            continue;
        };
        let Some(members) = topology.group_members.get(id) else {
            continue;
        };
        let affected_group = if id == group_id {
            reset_front
        } else if topology.select_group_ids.contains(id) {
            group
                .active_node_id
                .as_deref()
                .map(str::trim)
                .filter(|active| !active.is_empty() && members.iter().any(|member| member == *active))
                .or_else(|| members.first().map(String::as_str))
                .is_some_and(|active| affected.contains(active))
        } else {
            !members.is_empty()
                && members
                    .iter()
                    .any(|member| affected.contains(member.as_str()))
        };
        if affected_group {
            resets.push((Some(group.id.clone()), name.clone()));
        }
    }
    resets
}

fn plan_chain_switch(
    state: &AppState,
    topology: &CompiledRoutingTopology,
    version: TopologyVersion,
    group_id: &str,
    old_id: &str,
    new_id: &str,
    scope: Option<&ChainRelayTeardownScope>,
) -> Result<ChainSwitchPlan, String> {
    let config = state.snapshot_config();
    let rules = &config.rules_override;
    let endpoints_reliable = !rules
        .inline_override_yaml
        .as_deref()
        .is_some_and(|yaml| !yaml.trim().is_empty())
        && !(matches!(
            rules.override_mode,
            OverrideMode::MergePatch | OverrideMode::Both
        ) && rules
            .override_merge_path
            .as_deref()
            .is_some_and(|path| !path.trim().is_empty()));
    let db = state
        .storage
        .lock()
        .map_err(|_| "读取前置分组失败".to_string())?;
    let group = db
        .get_multi_group(group_id)
        .map_err(|_| "读取前置分组失败".to_string())?
        .filter(is_select_mode)
        .ok_or_else(|| "前置分组不是可热切的选择组".to_string())?;
    let groups = db
        .list_multi_groups()
        .map_err(|_| "读取下游分组失败".to_string())?;
    let nodes = db
        .list_nodes()
        .map_err(|_| "读取前置与落地节点失败".to_string())?;
    let find_enabled = |id: &str| nodes.iter().find(|node| node.id == id && node.enabled);
    let old_node = find_enabled(old_id).ok_or_else(|| "原前置节点已失效".to_string())?;
    let new_node = find_enabled(new_id).ok_or_else(|| "目标前置节点已失效".to_string())?;
    if !topology.matches_probe_node(old_node) || !topology.matches_probe_node(new_node) {
        return Err("前置节点配置已变化，需等核心配置生效后再切换".to_string());
    }
    if group
        .active_node_id
        .as_deref()
        .is_some_and(|active| active != old_id && has_effective_member(topology, group_id, active))
    {
        return Err("ACTIVE_NODE_CHANGED: 前置分组记录与当前核心选择不一致".to_string());
    }
    let mut candidate_group = group.clone();
    candidate_group.active_node_id = Some(new_id.to_owned());
    if let Err(err) = validate_group_chain_safety(&nodes, &groups, &candidate_group) {
        tracing::warn!(
            group_id = %group_id,
            requested_node_id = %new_id,
            error = %err,
            "前置选择未通过链式安全校验，已中止热切"
        );
        return Err(format!("前置选择未通过链式安全校验：{err}"));
    }

    let dependent_ids = topology
        .chain_group_dependents
        .get(group_id)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let targeted = match scope {
        Some(ChainRelayTeardownScope::TargetedLandings(ids)) => Some(ids),
        _ => None,
    };
    if targeted
        .is_some_and(|ids| ids.is_empty() || ids.iter().any(|id| !dependent_ids.contains(id)))
    {
        return Err("定向清理对象不属于当前前置分组".to_string());
    }
    let mut landings = Vec::new();
    if scope.is_some() {
        for node_id in dependent_ids {
            let endpoint = find_enabled(node_id).zip(topology.node_names.get(node_id));
            let (node, proxy_name) =
                endpoint.ok_or_else(|| "落地节点与生效拓扑不一致".to_string())?;
            if !topology.matches_probe_node(node) {
                return Err("落地节点配置已变化，暂缓切换与清理连接".to_string());
            }
            landings.push(ChainLandingEndpoint {
                node_id: node_id.clone(),
                proxy_name: proxy_name.clone(),
                host: if endpoints_reliable {
                    node.server.clone()
                } else {
                    String::new()
                },
                port: if endpoints_reliable { node.port } else { 0 },
            });
        }
    }
    let affected: HashSet<&str> = dependent_ids
        .iter()
        .filter(|id| scope.is_some() && targeted.is_none_or(|ids| ids.contains(*id)))
        .map(String::as_str)
        .collect();
    let exclusive_old = (endpoints_reliable
        && matches!(scope, Some(ChainRelayTeardownScope::AllDependents)))
    .then(|| exclusive_old_endpoint(topology, &nodes, &config, group_id, old_node))
    .flatten();
    Ok(ChainSwitchPlan {
        pending: PendingChainSelection {
            version,
            previous: old_id.to_owned(),
            requested: new_id.to_owned(),
            db_previous: group.active_node_id,
        },
        landings,
        exclusive_old,
        affected_groups: affected_groups(
            &config,
            topology,
            &groups,
            group_id,
            &affected,
            targeted.is_none(),
        ),
    })
}

fn persist_chain_selection(
    state: &AppState,
    group_id: &str,
    pending: &PendingChainSelection,
) -> Result<(), String> {
    let db = state
        .storage
        .lock()
        .map_err(|_| "无法保存已确认的前置选择".to_string())?;
    let group = db
        .get_multi_group(group_id)
        .map_err(|_| "无法保存已确认的前置选择".to_string())?
        .filter(is_select_mode)
        .ok_or_else(|| "前置分组已变更，需核对核心选择".to_string())?;
    if group.active_node_id.as_deref() == Some(pending.requested.as_str()) {
        return Ok(());
    }
    if group.active_node_id != pending.db_previous {
        return Err("前置分组已变更，需核对核心选择".to_string());
    }
    let saved = db
        .update_multi_group_runtime(
            group_id,
            Some(&pending.requested),
            &group.state,
            group.escalated_since.as_deref(),
        )
        .map_err(|err| {
            tracing::warn!(
                group_id = %group_id,
                requested_node_id = %pending.requested,
                error = %err,
                "保存已确认的前置选择未通过链式安全校验或写库失败"
            );
            format!("无法保存已确认的前置选择：{err}")
        })?;
    saved
        .then_some(())
        .ok_or_else(|| "前置分组已不存在".to_string())
}

async fn reconcile_pending_selection(
    app: &AppHandle,
    state: &AppState,
    topology: &CompiledRoutingTopology,
    version: TopologyVersion,
    group_id: &str,
    group_name: &str,
    pending: &PendingChainSelection,
) -> Result<(), String> {
    let selected = state
        .adapter
        .get_group_selected_proxy(group_name)
        .await
        .map_err(|_| "CHAIN_SELECTION_PENDING: 无法读回前置选择".to_string())?;
    if !state.is_routing_version(version) {
        return Err("CHAIN_SELECTION_PENDING: 路由已变更，稍后重新核对前置选择".to_string());
    }
    let matches = |id: &str| {
        has_effective_member(topology, group_id, id)
            && selected.as_ref() == topology.node_names.get(id)
    };
    let requested_is_live = matches(&pending.requested);
    if requested_is_live {
        persist_chain_selection(state, group_id, pending)
            .map_err(|error| format!("CHAIN_SELECTION_PENDING: {error}"))?;
    } else if !matches(&pending.previous) {
        return Err("CHAIN_SELECTION_PENDING: 读回既不是原前置也不是目标前置".to_string());
    }
    app.state::<PendingChainSelections>()
        .0
        .lock()
        .map_err(|_| "无法更新前置待对账状态".to_string())?
        .remove(group_id);
    state.bump_route_selection();
    if requested_is_live {
        let config = state.snapshot_config();
        sync_tray_and_window_side_effects(app, state, &config);
        emit_groups_updated(app);
    }
    Ok(())
}

pub(super) async fn switch_chain_group_locked(
    app: &AppHandle,
    state: &AppState,
    group_id: &str,
    new_id: &str,
    expected: Option<(&str, TopologyVersion)>,
    scope: Option<&ChainRelayTeardownScope>,
    allow_shared: bool,
) -> Result<usize, String> {
    let (version, topology) = state.routing_snapshot();
    if expected.is_some_and(|(_, expected_version)| expected_version != version) {
        return Err("ROUTING_VERSION_CHANGED: 路由已变更，已放弃切换前置".to_string());
    }
    if !state.adapter.has_live_controller().await || !state.is_routing_version(version) {
        return Err("当前核心或拓扑已变更，不能热切前置".to_string());
    }
    let Some(group_name) = topology.group_names.get(group_id) else {
        return Err("前置分组未在当前核心生效".to_string());
    };
    if !topology.select_group_ids.contains(group_id)
        || !has_live_dependents(&topology, group_id)
        || !has_effective_member(&topology, group_id, new_id)
    {
        return Err("目标不是当前前置选择组的有效成员".to_string());
    }

    if app.try_state::<PendingChainSelections>().is_none() {
        app.manage(PendingChainSelections::default());
    }
    let pending_state = app.state::<PendingChainSelections>();
    let pending = {
        let mut selections = pending_state
            .0
            .lock()
            .map_err(|_| "无法读取前置待对账状态")?;
        selections.retain(|_, selection| selection.belongs_to(version));
        selections.get(group_id).cloned()
    };
    if let Some(pending) = pending {
        reconcile_pending_selection(
            app, state, &topology, version, group_id, group_name, &pending,
        )
        .await?;
        return Err(
            "CHAIN_SELECTION_RECONCILED: 已核对当前前置，本次未重切或清连，请重新取样".to_string(),
        );
    }

    let current = state
        .adapter
        .get_group_selected_proxy(group_name)
        .await
        .map_err(|_| "无法读回当前前置选择".to_string())?
        .ok_or_else(|| "核心未返回当前前置选择".to_string())?;
    let old_id = topology.group_members[group_id]
        .iter()
        .find(|id| topology.node_names.get(*id) == Some(&current))
        .filter(|id| has_effective_member(&topology, group_id, id))
        .ok_or_else(|| "核心当前选择不是生效的前置成员".to_string())?;
    if expected.is_some_and(|(expected_id, _)| old_id.as_str() != expected_id) {
        return Err("ACTIVE_NODE_CHANGED: 核心当前前置与探测不一致".to_string());
    }
    if !state.is_routing_version(version) {
        return Err("ROUTING_VERSION_CHANGED: 路由已变更，已放弃切换前置".to_string());
    }
    let plan = plan_chain_switch(state, &topology, version, group_id, old_id, new_id, scope)?;
    if old_id == new_id {
        persist_chain_selection(state, group_id, &plan.pending)?;
        return Ok(0);
    }
    if !allow_shared && topology.chain_group_dependents[group_id].len() > 1 {
        return Err("共享前置分组需先验证其它落地的新路径，已暂缓自动切换".to_string());
    }
    let new_proxy = &topology.node_names[new_id];
    let frozen = if let Some(scope) = scope {
        let exclusive = plan
            .exclusive_old
            .as_ref()
            .map(|(host, port)| (host.as_str(), *port));
        Some(
            state
                .adapter
                .freeze_chain_connections(
                    group_name,
                    &current,
                    new_proxy,
                    &plan.landings,
                    scope,
                    exclusive,
                )
                .await
                .map_err(|_| "无法冻结旧前置连接，本次未切换".to_string())?,
        )
    } else {
        None
    };
    if !state.is_routing_version(version) {
        return Err("ROUTING_VERSION_CHANGED: 冻结旧连接期间路由已变更".to_string());
    }
    pending_state
        .0
        .lock()
        .map_err(|_| "无法登记前置待对账状态")?
        .insert(group_id.to_owned(), plan.pending.clone());
    let invalidate = InvalidateSelectionOnExit(state);
    let put = state
        .adapter
        .select_group_proxy(group_name, new_proxy)
        .await;
    let confirmed = put.is_ok()
        && state.is_routing_version(version)
        && matches!(
            state
                .adapter
                .verify_group_selection(group_name, new_proxy)
                .await,
            Ok(true)
        )
        && state.is_routing_version(version);
    drop(invalidate);
    if !confirmed {
        return Err("CHAIN_SELECTION_PENDING: 未确认核心前置选择，未清理连接".to_string());
    }
    persist_chain_selection(state, group_id, &plan.pending)
        .map_err(|error| format!("CHAIN_SELECTION_PENDING: {error}，未清理连接"))?;
    pending_state
        .0
        .lock()
        .map_err(|_| "CHAIN_SELECTION_PENDING: 无法结束前置待对账，未清理连接")?
        .remove(group_id);

    for (id, name) in plan.affected_groups {
        if let Some(id) = id {
            state.set_group_backoff_until(&id, None);
        }
        state.reset_session_storm_for_group(&name);
    }
    let Some(frozen) = frozen else {
        return Ok(0);
    };
    state.suppress_planned_closes();
    match state.adapter.close_frozen_chain_connections(frozen).await {
        Ok(closed) => Ok(closed),
        Err(_) => {
            state.log_app_event(
                "warning",
                "前置切换",
                "前置切换已确认，部分冻结旧连接未能关闭",
            );
            Ok(0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn group(id: &str, active: &str) -> MultiGroup {
        MultiGroup {
            id: id.to_owned(),
            active_node_id: Some(active.to_owned()),
            ..Default::default()
        }
    }

    #[test]
    fn dual_role_switch_needs_live_checks_for_inactive_downstream_and_excludes_balancers() {
        let mut topology = CompiledRoutingTopology::default();
        topology
            .chain_group_dependents
            .insert("front".into(), vec!["landing".into()]);
        topology
            .group_members
            .insert("front".into(), vec!["relay".into()]);
        topology
            .group_members
            .insert("business".into(), vec!["landing".into(), "other".into()]);
        topology.select_group_ids.insert("business".into());
        topology
            .group_names
            .insert("business".into(), "Main".into());
        topology.node_names.insert("other".into(), "Other".into());
        let config = AppConfig {
            active_group_id: Some("business".into()),
            ..Default::default()
        };
        let mut groups = [group("front", "relay"), group("business", "other")];
        assert!(downstream_checks(&topology, &config, &groups, "front").is_none());
        groups[0].independent_routing = true;
        assert_eq!(
            downstream_checks(&topology, &config, &groups, "front"),
            Some(vec![("Main".into(), "Other".into())])
        );
        groups[1].active_node_id = Some("landing".into());
        assert!(downstream_checks(&topology, &config, &groups, "front").is_none());
        groups[1].active_node_id = Some("other".into());
        topology.select_group_ids.clear();
        assert!(downstream_checks(&topology, &config, &groups, "front").is_none());
    }

    #[test]
    fn targeted_switch_resets_only_the_groups_actually_using_the_affected_landing() {
        let mut topology = CompiledRoutingTopology::default();
        for (id, members) in [
            ("front", vec!["relay"]),
            ("affected", vec!["landing-one", "landing-two"]),
            ("healthy", vec!["landing-one", "landing-two"]),
            ("balancer", vec!["landing-one", "landing-two"]),
            ("balancer-other", vec!["landing-two", "direct-three"]),
        ] {
            topology.group_names.insert(id.to_owned(), id.to_owned());
            topology.group_members.insert(
                id.to_owned(),
                members.into_iter().map(str::to_owned).collect(),
            );
        }
        topology.select_group_ids = ["front", "affected", "healthy"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        let groups = [
            group("front", "relay"),
            group("affected", "landing-one"),
            group("healthy", "landing-two"),
            group("balancer", "landing-one"),
            group("balancer-other", "landing-two"),
        ];
        let scoped = affected_groups(
            &AppConfig::default(),
            &topology,
            &groups,
            "front",
            &HashSet::from(["landing-one"]),
            false,
        );
        assert_eq!(
            scoped,
            vec![
                (Some("affected".to_owned()), "affected".to_owned()),
                (Some("balancer".to_owned()), "balancer".to_owned()),
            ]
        );
    }

    #[test]
    fn chain_switch_handles_implicit_first_select_member_empty_groups_and_mixed_balancer_any() {
        let mut topology = CompiledRoutingTopology::default();
        topology
            .chain_group_dependents
            .insert("front".into(), vec!["landing-dep".into()]);
        topology
            .group_members
            .insert("front".into(), vec!["relay".into()]);
        topology
            .group_members
            .insert("implicit-safe".into(), vec!["direct-first".into(), "landing-dep".into()]);
        topology
            .group_members
            .insert("implicit-dep".into(), vec!["landing-dep".into(), "direct-second".into()]);
        topology
            .group_members
            .insert("mixed-lb".into(), vec!["landing-dep".into(), "direct-backup".into()]);
        for id in ["front", "implicit-safe", "implicit-dep", "mixed-lb"] {
            topology.group_names.insert(id.into(), id.into());
        }
        topology.node_names.insert("direct-first".into(), "DirectFirst".into());
        topology.select_group_ids = ["front", "implicit-safe", "implicit-dep"]
            .into_iter()
            .map(str::to_owned)
            .collect();

        let config = AppConfig {
            active_group_id: Some("implicit-safe".into()),
            ..Default::default()
        };

        let mut front_grp = group("front", "relay");
        front_grp.independent_routing = true;
        let empty_indep = MultiGroup {
            id: "empty-indep".into(),
            independent_routing: true,
            active_node_id: None,
            ..Default::default()
        };
        let implicit_safe = MultiGroup {
            id: "implicit-safe".into(),
            active_node_id: None,
            ..Default::default()
        };
        let implicit_dep = MultiGroup {
            id: "implicit-dep".into(),
            independent_routing: true,
            active_node_id: None,
            ..Default::default()
        };
        let mixed_lb = MultiGroup {
            id: "mixed-lb".into(),
            independent_routing: true,
            active_node_id: None,
            ..Default::default()
        };

        // 1. Empty independent group without compiled members is skipped (doesn't abort with None),
        //    while `implicit-safe` (active_node_id == None) falls back to `members[0]` = `direct-first`.
        let safe_groups = [front_grp.clone(), empty_indep.clone(), implicit_safe.clone()];
        assert_eq!(
            downstream_checks(&topology, &config, &safe_groups, "front"),
            Some(vec![("implicit-safe".into(), "DirectFirst".into())])
        );

        // 2. When a downstream select group has `active_node_id == None` and its implicit `members[0]`
        //    is `landing-dep`, `downstream_checks` MUST block normal business switch (returns None).
        let blocked_groups = [front_grp.clone(), implicit_safe.clone(), implicit_dep.clone()];
        assert!(downstream_checks(&topology, &config, &blocked_groups, "front").is_none());

        // 3. `affected_groups` includes both `implicit-dep` (via implicit first member) and `mixed-lb`
        //    (via `.any()` even though `direct-backup` is unaffected), while excluding `implicit-safe`.
        let all_groups = [front_grp, implicit_safe, implicit_dep, mixed_lb];
        let resets = affected_groups(
            &config,
            &topology,
            &all_groups,
            "front",
            &HashSet::from(["landing-dep"]),
            true,
        );
        assert_eq!(
            resets,
            vec![
                (Some("front".into()), "front".into()),
                (Some("implicit-dep".into()), "implicit-dep".into()),
                (Some("mixed-lb".into()), "mixed-lb".into()),
            ]
        );
    }

    #[test]
    fn real_group_member_with_unresolved_dialer_is_not_a_hot_switch_candidate() {
        let mut topology = CompiledRoutingTopology::default();
        topology
            .group_members
            .insert("front".to_owned(), vec!["relay".to_owned()]);
        topology
            .node_names
            .insert("relay".to_owned(), "Relay".to_owned());
        topology.bindings.insert(
            "relay".to_owned(),
            CompiledDialerBinding::Unresolved {
                reason: "disabled target".to_owned(),
            },
        );
        assert!(!has_effective_member(&topology, "front", "relay"));
        topology
            .bindings
            .insert("relay".to_owned(), CompiledDialerBinding::Direct);
        assert!(has_effective_member(&topology, "front", "relay"));
    }

    #[test]
    fn downstream_checks_never_promotes_first_db_group_when_primary_unverified() {
        let mut topology = CompiledRoutingTopology::default();
        topology
            .chain_group_dependents
            .insert("front".into(), vec!["landing".into()]);
        topology
            .group_members
            .insert("front".into(), vec!["relay".into()]);
        topology
            .group_members
            .insert("non-indep-first".into(), vec!["landing".into(), "other".into()]);
        topology.select_group_ids.insert("front".into());
        topology.select_group_ids.insert("non-indep-first".into());
        topology.group_names.insert("front".into(), "Front".into());
        topology
            .group_names
            .insert("non-indep-first".into(), "FirstDB".into());
        topology.node_names.insert("other".into(), "Other".into());

        // `front` is NOT independent; `active_group_id` is deleted/unset -> MUST NOT promote
        // `front` or `non-indep-first` from DB order as primary!
        let mut deleted_cfg = AppConfig::default();
        deleted_cfg.route_mode = RouteTargetMode::Group;
        deleted_cfg.active_group_id = Some("grp-deleted".into());

        let groups_fwd = [
            group("front", "relay"),
            group("non-indep-first", "other"),
        ];
        let groups_rev = [
            group("non-indep-first", "other"),
            group("front", "relay"),
        ];
        assert!(downstream_checks(&topology, &deleted_cfg, &groups_fwd, "front").is_none());
        assert!(downstream_checks(&topology, &deleted_cfg, &groups_rev, "front").is_none());

        // Explicitly pinned independent `front` is still honored as business even with no other primary.
        let mut indep_front = group("front", "relay");
        indep_front.independent_routing = true;
        let groups_indep = [indep_front.clone(), group("non-indep-first", "landing")];
        // Since `non-indep-first` is NOT verified primary and NOT independent, its inactive state
        // must not fabricate a primary check, while `front` itself is independent business.
        assert_eq!(
            downstream_checks(&topology, &deleted_cfg, &groups_indep, "front"),
            Some(Vec::new())
        );

        // Once `non-indep-first` IS explicitly verified as active_group_id and selects `landing`,
        // `downstream_checks` blocks normal business switch as expected.
        let mut verified_cfg = AppConfig::default();
        verified_cfg.route_mode = RouteTargetMode::Group;
        verified_cfg.active_group_id = Some("non-indep-first".into());
        assert!(downstream_checks(&topology, &verified_cfg, &groups_indep, "front").is_none());
    }
}
