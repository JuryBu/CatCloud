use std::collections::HashMap;
use std::collections::HashSet;
use std::time::Instant;
use catcloud_core::core_adapter::SINGLE_NODE_GROUP_NAME;
use catcloud_core::core_adapter::config_compiler::CompiledRoutingTopology;
use catcloud_core::core_adapter::mihomo::ChainRelayTeardownScope;
use catcloud_core::models::AppConfig;
use catcloud_core::models::ChainDialerTarget;
use catcloud_core::models::ChainFrontResilienceIndex;
use catcloud_core::models::MultiGroup;
use catcloud_core::models::MultiGroupMode;
use catcloud_core::models::ProbeSnapshot;
use catcloud_core::models::ProxyNode;
use catcloud_core::models::RouteTargetMode;
use catcloud_core::models::SubscriptionRecord;
use catcloud_core::models::SwitchMode;
#[cfg(test)]
use catcloud_core::models::node_instability_tier;
use catcloud_core::models::validate_group_chain_safety;
use catcloud_core::storage::ChainDialerRollbackSnapshot;
use catcloud_core::strategy::evaluator::evaluate_group_candidates_with_runtime_and_subs_and_groups;
use catcloud_core::strategy::health_pool::NodeHealthPool;
use catcloud_core::strategy::health_pool::RuntimeDualHealth;
use chrono::{DateTime, Utc};
use tauri::AppHandle;
use tauri::Emitter;
use tauri::State;

use crate::commands::core_lifecycle::trigger_reload_if_running;
use crate::commands::core_lifecycle::trigger_reload_if_running_with_options;
use crate::commands::state::AppState;
use crate::commands::state::CoreRuntimeInfoDto;
use crate::commands::state::EVENT_STRATEGY_SWITCH;
use crate::commands::state::SwitchResultDto;
use crate::commands::state::resolve_node_latency_ms_with_pool;
use crate::commands::TopologyVersion;
use crate::commands::strategy_rank::fallback_and_purity_passes;
use crate::commands::strategy_rank::google_purity_tier;
use crate::commands::strategy_rank::group_has_effective_fallback_split_for_nodes;
use crate::commands::strategy_rank::group_uses_all_enabled_nodes_when_members_empty;
use crate::commands::strategy_rank::is_explicitly_google_or_gemini_restricted;
use crate::commands::strategy_rank::is_softly_google_or_gemini_restricted;
use crate::commands::strategy_rank::is_valid_group_member;
use crate::commands::strategy_rank::reconcile_group_best_node_in_memory_with_runtime_and_subs_and_groups;
use crate::commands::strategy_rank::effective_nodes_for_group_selection;
use crate::commands::strategy_rank::effective_nodes_for_single_selection;
use crate::commands::strategy_rank::sanitize_group_active_node_with_runtime_and_subs_and_groups;
use crate::commands::strategy_rank::validate_group_hard_gates;
use crate::commands::tray_runtime::SwitchingActiveGuard;
use crate::commands::tray_runtime::build_runtime_info_dto;
use crate::commands::tray_runtime::emit_config_updated;
use crate::commands::tray_runtime::emit_groups_updated;
use crate::commands::tray_runtime::emit_nodes_updated;
use crate::commands::tray_runtime::format_mihomo_error_for_user;
use crate::commands::tray_runtime::sync_tray_and_window_side_effects;

mod chain_switch;

/// Auto-create or refill a default "默认路线" multi-group when enabled nodes exist and either no
/// group exists yet or there are no dynamic groups and all existing static groups have 0 valid
/// enabled members (delegating to `Storage::ensure_default_group_with_route_context_and_backfill_scope`,
/// strictly preserving dynamic groups, independent-routing groups, custom groups with non-blank
/// `match_rules`, and unselected legacy nodes).
/// Returns `true` when a default group was created or refilled and persisted as active.
pub(in crate::commands) fn ensure_default_group_if_empty(state: &AppState) -> bool {
    let empty_scope = HashSet::new();
    ensure_default_group_if_empty_with_backfill_scope(state, Some(&empty_scope))
}

/// Scoped variant of [`ensure_default_group_if_empty`] that restricts legacy
/// `raw_config["dialer-proxy"]` backfill strictly to `backfill_scope` (typically the authoritative
/// written local node IDs of an import batch, or an empty set for zero backfill).
pub(in crate::commands) fn ensure_default_group_if_empty_with_backfill_scope(
    state: &AppState,
    backfill_scope: Option<&HashSet<String>>,
) -> bool {
    let mut cfg = state.clone_config();
    let (_, topology) = state.routing_snapshot();
    let target_group_id = {
        let Ok(db) = state.storage.lock() else {
            return false;
        };
        match db.ensure_default_group_with_route_context_and_backfill_scope(
            Some(&cfg),
            &topology.chain_only_group_ids,
            backfill_scope,
        ) {
            Ok(Some(id)) => id,
            _ => return false,
        }
    };

    cfg.active_group_id = Some(target_group_id);
    let _ = state.persist_non_preaccel_config(&cfg);
    true
}

fn group_is_chain_only(
    group: &MultiGroup,
    topology: &CompiledRoutingTopology,
    stored_chain_only: &HashSet<String>,
) -> bool {
    let id = group.id.trim();
    !group.independent_routing
        && (topology.chain_only_group_ids.contains(id)
            || (!chain_switch::has_live_dependents(topology, id) && stored_chain_only.contains(id)))
}


/// Decide whether "switch to next best node" on `group` should activate it as the global primary
/// route (`cfg.route_mode = Group`, `cfg.active_group_id = Some(group.id)`).
/// Non-primary `independent_routing` groups and `chain_only` groups MUST switch strictly in place
/// so clicking "next fastest" inside an auxiliary independent group never hijacks the main route.
#[cfg_attr(not(test), allow(dead_code))]
pub(in crate::commands) fn resolve_switch_next_best_activate_group(
    group: &MultiGroup,
    chain_only: bool,
    current_route_mode: RouteTargetMode,
    current_primary_group_id: Option<&str>,
) -> bool {
    if chain_only {
        return false;
    }
    let is_current_primary = current_route_mode == RouteTargetMode::Group
        && current_primary_group_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            == Some(group.id.as_str());
    if group.independent_routing && !is_current_primary {
        return false;
    }
    true
}

/// Switch a multi-group (or active single node) to the next best healthy node without polluting SQLite.
pub async fn switch_next_best_internal(
    app: &AppHandle,
    state: &AppState,
    group_id: String,
) -> Result<SwitchResultDto, String> {
    let _switching_guard = SwitchingActiveGuard::enter(app, state);
    let cfg = state.snapshot_config();
    let (_, topology) = state.routing_snapshot();
    let requested_id = group_id.trim();
    if cfg.route_mode == RouteTargetMode::Single
        && (requested_id.is_empty()
            || requested_id == "default"
            || requested_id == "single"
            || requested_id == "__single__"
            || requested_id == SINGLE_NODE_GROUP_NAME)
    {
        let (nodes, snaps) = {
            let db = state.storage.lock().map_err(|e| e.to_string())?;
            let raw_nodes = db.list_nodes().map_err(|e| e.to_string())?;
            if raw_nodes.is_empty() {
                return Err("暂无可用节点，请先导入订阅".to_string());
            }
            let subs = db.list_subscriptions().unwrap_or_default();
            let groups = db.list_multi_groups().unwrap_or_default();
            let nodes = effective_nodes_for_single_selection(
                &raw_nodes,
                &subs,
                &groups,
                chrono::Utc::now(),
            );
            let ids: Vec<String> = raw_nodes.iter().map(|n| n.id.clone()).collect();
            let snaps = db
                .get_probe_snapshots_batch(&ids, None)
                .map_err(|e| e.to_string())?;
            (nodes, snaps)
        };

        let prev_id = cfg.active_single_node_id.clone();
        let (next_id, next_name, next_region, latency_ms, up_mbps) = {
            let health_pool = state.snapshot_node_health_pool();
            let now = Instant::now();
            let enabled_nodes =
                rank_switch_next_single_candidates(&nodes, &snaps, &health_pool, now);
            if enabled_nodes.is_empty() {
                return Err("暂无已启用的可用节点".to_string());
            }

            let next = match prev_id
                .as_deref()
                .and_then(|id| enabled_nodes.iter().position(|n| n.id == id))
            {
                Some(idx) => enabled_nodes[(idx + 1) % enabled_nodes.len()],
                None => enabled_nodes[0],
            };
            let next_snap = snaps.get(&next.id);
            (
                next.id.clone(),
                next.name.clone(),
                next.region_code.clone(),
                state.resolve_node_latency_ms(&next.id, next_snap),
                next_snap.and_then(|s| s.up_mbps),
            )
        };

        let (_dto, closed_connections) =
            select_single_node_with_closed(app, state, next_id.clone(), false).await?;
        return Ok(SwitchResultDto {
            group_id: SINGLE_NODE_GROUP_NAME.to_string(),
            previous_node_id: prev_id,
            active_node_id: next_id,
            active_node_name: next_name,
            active_node_region: next_region,
            latency_ms,
            up_mbps,
            closed_connections,
        });
    }

    let (group, nodes, all_nodes, all_groups, subs, snaps, chain_only, primary_group_id) = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        let mut nodes = db.list_nodes().map_err(|e| e.to_string())?;
        if nodes.is_empty() {
            return Err("暂无可用节点，请先导入订阅".to_string());
        }
        let groups = db.list_multi_groups().map_err(|e| e.to_string())?;
        let subs = db.list_subscriptions().unwrap_or_default();
        let stored_chain_only =
            catcloud_core::storage::Storage::chain_only_group_ids(&groups, &nodes, Some(&cfg));
        let business_group = |group: &&MultiGroup| {
            !group_is_chain_only(group, &topology, &stored_chain_only)
        };
        let primary_group_id = crate::commands::resolve_verified_primary_group_id(
            &cfg,
            &groups,
            &nodes,
            Some(&topology),
        );
        let requested_group = (!requested_id.is_empty() && requested_id != "default")
            .then(|| groups.iter().find(|group| group.id == requested_id))
            .flatten();
        let group = requested_group
            .or_else(|| {
                primary_group_id
                    .as_deref()
                    .and_then(|id| groups.iter().find(|group| group.id == id).filter(business_group))
            })
            .or_else(|| groups.iter().filter(business_group).find(|group| group.id == "default"));
        let Some(group) = group else {
            return Err("暂无可切换的路线分组，请先创建分组".to_string());
        };
        let chain_only = group_is_chain_only(group, &topology, &stored_chain_only);
        let all_nodes = nodes.clone();
        // Filter exhausted/expired/broken-chain nodes on the FULL node list BEFORE retaining group members.
        let (mut effective_nodes, _) = effective_nodes_for_group_selection(
            group,
            &nodes,
            &subs,
            &groups,
            chrono::Utc::now(),
        );
        if topology.group_members.contains_key(group.id.trim()) {
            nodes.retain(|node| chain_switch::has_effective_member(&topology, group.id.trim(), &node.id));
            effective_nodes
                .retain(|node| chain_switch::has_effective_member(&topology, group.id.trim(), &node.id));
        } else if chain_only {
            nodes.retain(|node| group.member_node_ids.contains(&node.id));
            effective_nodes.retain(|node| group.member_node_ids.contains(&node.id));
        }
        let ids: Vec<String> = nodes.iter().map(|n| n.id.clone()).collect();
        let snaps = db
            .get_probe_snapshots_batch(&ids, group.primary_probe_id.as_deref())
            .map_err(|e| e.to_string())?;
        (
            group.clone(),
            effective_nodes,
            all_nodes,
            groups,
            subs,
            snaps,
            chain_only,
            primary_group_id,
        )
    };

    if group.member_node_ids.is_empty()
        && (chain_only && nodes.is_empty() || !group_uses_all_enabled_nodes_when_members_empty(&group))
    {
        return Err(format!(
            "分组「{}」暂无成员节点，请先在「智能多选组」中添加节点后再切换",
            group.name
        ));
    }

    let prev_id = group.active_node_id.clone();
    let prev_node_name = prev_id
        .as_deref()
        .and_then(|id| nodes.iter().find(|n| n.id == id))
        .map(|n| n.name.clone());

    // Rank candidates using the real strategy formula evaluator fused with runtime health pool;
    // within each Google/AI purity tier, healthy gate-passing non-UDP-only nodes strictly precede
    // UDP-only (unaccelerated) nodes so "switch next best" never jumps blindly onto bare UDP.
    let health_pool = state.snapshot_node_health_pool();
    let ordered_candidates = rank_switch_next_group_candidates_with_subs_and_groups(
        &group,
        &nodes,
        &snaps,
        Some(&health_pool),
        Instant::now(),
        Some(&subs),
        Some(&all_nodes),
        Some(&all_groups),
        Utc::now(),
    );

    if ordered_candidates.is_empty() {
        return Err(
            "该分组下暂无符合 Google/Gemini 纯净度要求的可用候选节点".to_string(),
        );
    }

    let next = match prev_id
        .as_deref()
        .and_then(|id| ordered_candidates.iter().position(|n| n.id == id))
    {
        Some(idx) => ordered_candidates[(idx + 1) % ordered_candidates.len()],
        None => ordered_candidates[0],
    };

    let _ = primary_group_id;
    select_group_node_core(
        app,
        state,
        group.id.clone(),
        next.id.clone(),
        Some(matches!(group.switch_mode, SwitchMode::ForceCloseOld)),
        prev_node_name,
        None,
        None,
        false,
        SwitchOriginIntent::Manual,
    )
    .await
}

/// Rank enabled nodes for single-node "switch to next best node", distinguishing real probe
/// snapshots (`has_real_probe_data()`) from pure instability synthetic snapshots while keeping
/// `node_instability_tier(snap)` in the priority tuple so unprobed clean nodes strictly beat
/// unprobed storm nodes.
pub(crate) fn rank_switch_next_single_candidates<'a>(
    nodes: &'a [ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    health_pool: &NodeHealthPool,
    now: Instant,
) -> Vec<&'a ProxyNode> {
    let mut enabled_nodes: Vec<(usize, &ProxyNode)> = nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| n.enabled)
        .collect();
    enabled_nodes.sort_by(|(idx_a, a), (idx_b, b)| {
        let rank = |n: &ProxyNode| -> (u8, u8, u8, u8, u8, u8, f64, f64) {
            let snap = snaps.get(&n.id);
            let real_snap = snap.filter(|s| s.has_real_probe_data());
            let purity_tier = google_purity_tier(snap);
            let web_captcha_tier = u8::from(
                purity_tier == 0
                    && snap.is_some_and(ProbeSnapshot::is_gemini_web_sorry_captcha_any),
            );
            let udp_tier = u8::from(n.is_udp_only_transport());
            let instability_tier = super::strategy_rank::effective_node_instability_tier(
                snap,
                Some(health_pool),
                &n.id,
                now,
            );
            let chained_tier = u8::from(n.has_effective_chain_dialer());
            if let Some(rt) = health_pool.get(&n.id) {
                if rt.is_in_cooldown(now)
                    || rt.is_in_l1_stall_cooldown(now)
                    || rt.last_health == Some(RuntimeDualHealth::Failed)
                {
                    return (
                        2,
                        purity_tier,
                        web_captcha_tier,
                        udp_tier,
                        instability_tier,
                        chained_tier,
                        f64::INFINITY,
                        0.0,
                    );
                }
                if let Some(live_ms) = health_pool.live_latency_ms_at(&n.id, now) {
                    let up = real_snap
                        .and_then(|s| s.up_mbps)
                        .filter(|v| v.is_finite())
                        .unwrap_or(0.0);
                    return (
                        0,
                        purity_tier,
                        web_captcha_tier,
                        udp_tier,
                        instability_tier,
                        chained_tier,
                        live_ms + rt.effective_penalty_score(now),
                        -up,
                    );
                }
            }
            match real_snap {
                Some(s) if s.ok => (
                    0,
                    purity_tier,
                    web_captcha_tier,
                    udp_tier,
                    instability_tier,
                    chained_tier,
                    s.latency_ms.filter(|v| v.is_finite()).unwrap_or(f64::INFINITY),
                    -s.up_mbps.filter(|v| v.is_finite()).unwrap_or(0.0),
                ),
                None => (
                    1,
                    purity_tier,
                    web_captcha_tier,
                    udp_tier,
                    instability_tier,
                    chained_tier,
                    f64::INFINITY,
                    0.0,
                ),
                Some(_) => (
                    2,
                    purity_tier,
                    web_captcha_tier,
                    udp_tier,
                    instability_tier,
                    chained_tier,
                    f64::INFINITY,
                    0.0,
                ),
            }
        };
        let ra = rank(a);
        let rb = rank(b);
        ra.0.cmp(&rb.0)
            .then_with(|| ra.1.cmp(&rb.1))
            .then_with(|| ra.2.cmp(&rb.2))
            .then_with(|| ra.3.cmp(&rb.3))
            .then_with(|| ra.4.cmp(&rb.4))
            .then_with(|| ra.5.cmp(&rb.5))
            .then_with(|| ra.6.total_cmp(&rb.6))
            .then_with(|| ra.7.total_cmp(&rb.7))
            .then_with(|| idx_a.cmp(idx_b))
    });
    enabled_nodes.into_iter().map(|(_, n)| n).collect()
}

/// Rank group members for "switch to next best node" with outer-layer Google/AI purity
/// stratification (`Tier 0 > Tier 1 > Tier 2`), non-UDP-only transport priority, stable
/// `instability_tier == 0` priority ahead of recent-storm / multi-outage `Tier 1` nodes,
/// and direct/single-hop priority ahead of explicitly chained landings within each stability tier.
#[cfg_attr(not(test), allow(dead_code))]
pub(in crate::commands) fn rank_switch_next_group_candidates<'a>(
    group: &MultiGroup,
    nodes: &'a [ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    health_pool: Option<&NodeHealthPool>,
    now: Instant,
) -> Vec<&'a ProxyNode> {
    rank_switch_next_group_candidates_with_subs(
        group,
        nodes,
        snaps,
        health_pool,
        now,
        None,
        None,
        Utc::now(),
    )
}

#[allow(clippy::too_many_arguments)]
pub(in crate::commands) fn rank_switch_next_group_candidates_with_subs<'a>(
    group: &MultiGroup,
    nodes: &'a [ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    health_pool: Option<&NodeHealthPool>,
    now: Instant,
    subs: Option<&[SubscriptionRecord]>,
    all_nodes: Option<&[ProxyNode]>,
    now_utc: DateTime<Utc>,
) -> Vec<&'a ProxyNode> {
    rank_switch_next_group_candidates_with_subs_and_groups(
        group, nodes, snaps, health_pool, now, subs, all_nodes, None, now_utc,
    )
}

#[allow(clippy::too_many_arguments)]
pub(in crate::commands) fn rank_switch_next_group_candidates_with_subs_and_groups<'a>(
    group: &MultiGroup,
    nodes: &'a [ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    health_pool: Option<&NodeHealthPool>,
    now: Instant,
    subs: Option<&[SubscriptionRecord]>,
    all_nodes: Option<&[ProxyNode]>,
    all_groups: Option<&[MultiGroup]>,
    now_utc: DateTime<Utc>,
) -> Vec<&'a ProxyNode> {
    let node_by_id: HashMap<&str, &ProxyNode> = nodes
        .iter()
        .filter(|n| n.enabled)
        .map(|n| (n.id.as_str(), n))
        .collect();
    let is_udp_only = |id: &str| {
        node_by_id
            .get(id)
            .is_some_and(|n| n.is_udp_only_transport())
    };
    let chain_resilience = all_groups.map(|groups| {
        ChainFrontResilienceIndex::build(all_nodes.unwrap_or(nodes), groups, subs, now_utc)
    });
    let is_single_front_demoted = |id: &str| {
        node_by_id.get(id).is_some_and(|n| {
            chain_resilience
                .as_ref()
                .map_or_else(
                    || n.has_effective_chain_dialer(),
                    |idx| idx.is_single_front_demoted(n),
                )
        })
    };
    let effective_fallback_split = group_has_effective_fallback_split_for_nodes(group, nodes);
    let role_purity_passes = fallback_and_purity_passes(effective_fallback_split);

    let ranked_ids: Vec<String> = match evaluate_group_candidates_with_runtime_and_subs_and_groups(
        group,
        nodes,
        snaps,
        health_pool,
        now,
        subs,
        all_nodes,
        all_groups,
        now_utc,
    ) {
        Ok(report) => {
            let pick_ordered = |buckets: &[Vec<String>]| -> Vec<String> {
                let mut out = Vec::new();
                for &(want_fallback, target_tier) in role_purity_passes {
                    let captcha_passes: &[bool] =
                        if target_tier == 0 { &[false, true] } else { &[false] };
                    for &want_web_captcha in captcha_passes {
                        for want_udp_only in [false, true] {
                            for target_instability in [0u8, 1u8] {
                                for want_single_front_demoted in [false, true] {
                                    for ids in buckets {
                                        for id in ids {
                                            let snap = snaps.get(id);
                                            if is_explicitly_google_or_gemini_restricted(group, snap)
                                            {
                                                continue;
                                            }
                                            let cand_is_fallback = effective_fallback_split
                                                && group.is_fallback_member(id);
                                            if cand_is_fallback != want_fallback
                                                || google_purity_tier(snap) != target_tier
                                                || (target_tier == 0
                                                    && snap.is_some_and(
                                                        ProbeSnapshot::is_gemini_web_sorry_captcha_any,
                                                    ) != want_web_captcha)
                                                || is_udp_only(id) != want_udp_only
                                                || super::strategy_rank::effective_node_instability_tier(
                                                    snap,
                                                    health_pool,
                                                    id,
                                                    now,
                                                ) != target_instability
                                                || is_single_front_demoted(id)
                                                    != want_single_front_demoted
                                            {
                                                continue;
                                            }
                                            if target_tier < 2
                                                && is_softly_google_or_gemini_restricted(snap)
                                            {
                                                continue;
                                            }
                                            if !out.contains(id) {
                                                out.push(id.clone());
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                out
            };

            let healthy_ok: Vec<String> = report
                .healthy_candidates
                .iter()
                .filter(|c| c.ok)
                .map(|c| c.node_id.clone())
                .collect();
            let gate_passed_ok: Vec<String> = report
                .gate_passed
                .iter()
                .filter(|c| c.ok)
                .map(|c| c.node_id.clone())
                .collect();
            let reachable_gate_passed = pick_ordered(&[healthy_ok, gate_passed_ok]);
            if !reachable_gate_passed.is_empty() {
                reachable_gate_passed
            } else {
                let gate_passed_all: Vec<String> = report
                    .gate_passed
                    .iter()
                    .map(|c| c.node_id.clone())
                    .collect();
                let passed = pick_ordered(&[gate_passed_all]);
                if !passed.is_empty() {
                    passed
                } else {
                    let rejected_ok: Vec<String> = report
                        .gate_rejected
                        .iter()
                        .filter(|c| c.ok)
                        .map(|c| c.node_id.clone())
                        .collect();
                    pick_ordered(&[rejected_ok])
                }
            }
        }
        Err(_) => Vec::new(),
    };

    if !ranked_ids.is_empty() {
        return ranked_ids
            .iter()
            .filter_map(|id| node_by_id.get(id.as_str()).copied())
            .collect();
    }

    let base_pool: Vec<&ProxyNode> = if group.member_node_ids.is_empty() {
        if group_uses_all_enabled_nodes_when_members_empty(group) {
            nodes.iter().filter(|n| n.enabled).collect()
        } else {
            Vec::new()
        }
    } else {
        nodes
            .iter()
            .filter(|n| n.enabled && group.member_node_ids.contains(&n.id))
            .collect()
    };
    let mut out: Vec<&ProxyNode> = Vec::with_capacity(base_pool.len());
    for &(want_fallback, target_tier) in role_purity_passes {
        let captcha_passes: &[bool] = if target_tier == 0 { &[false, true] } else { &[false] };
        for &want_web_captcha in captcha_passes {
            for want_udp_only in [false, true] {
                for target_instability in [0u8, 1u8] {
                    for want_single_front_demoted in [false, true] {
                        for n in &base_pool {
                            let snap = snaps.get(&n.id);
                            if is_explicitly_google_or_gemini_restricted(group, snap) {
                                continue;
                            }
                            let cand_is_fallback =
                                effective_fallback_split && group.is_fallback_member(&n.id);
                            if cand_is_fallback != want_fallback
                                || google_purity_tier(snap) != target_tier
                                || (target_tier == 0
                                    && snap.is_some_and(
                                        ProbeSnapshot::is_gemini_web_sorry_captcha_any,
                                    ) != want_web_captcha)
                                || n.is_udp_only_transport() != want_udp_only
                                || super::strategy_rank::effective_node_instability_tier(
                                    snap,
                                    health_pool,
                                    &n.id,
                                    now,
                                ) != target_instability
                                || is_single_front_demoted(&n.id) != want_single_front_demoted
                            {
                                continue;
                            }
                            if target_tier < 2 && is_softly_google_or_gemini_restricted(snap) {
                                continue;
                            }
                            if !out.iter().any(|existing| existing.id == n.id) {
                                out.push(*n);
                            }
                        }
                    }
                }
            }
        }
    }
    out
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::commands) struct PrevMainRouteSnapshot {
    pub(in crate::commands) route_mode: RouteTargetMode,
    pub(in crate::commands) group_name: String,
    pub(in crate::commands) independent_routing: bool,
    pub(in crate::commands) active_node_id: Option<String>,
    pub(in crate::commands) active_proxy_name: Option<String>,
}

/// Determine which lingering connections on the previous main route must be closed when the
/// user switches the primary outbound route (Single <-> Group, Group A -> Group B, or Single A -> B).
/// Returns `Some((group_name, optional_node_name))` only when the effective exit node actually changes,
/// and never closes connections belonging to unrelated `independent_routing` groups.
pub(in crate::commands) fn resolve_prev_main_route_close_spec(
    prev: &PrevMainRouteSnapshot,
    next_mode: RouteTargetMode,
    next_group_name: &str,
    next_node_id: Option<&str>,
) -> Option<(String, Option<String>)> {
    let prev_group = prev.group_name.trim();
    if prev_group.is_empty() {
        return None;
    }
    let same_exit_node = match (prev.active_node_id.as_deref(), next_node_id) {
        (Some(a), Some(b)) if !a.trim().is_empty() && a.trim() == b.trim() => true,
        _ => false,
    };
    if same_exit_node {
        return None;
    }
    let same_route_bucket = prev.route_mode == next_mode
        && prev_group == next_group_name.trim();
    if prev.route_mode == RouteTargetMode::Single {
        // Switching away from single-node mode (or between single nodes): when leaving Single
        // mode altogether, drain all connections bound to SINGLE_NODE_GROUP_NAME; within Single
        // mode, close the previous single node (or all if previous name is unavailable).
        let node_filter = if same_route_bucket {
            prev.active_proxy_name.clone()
        } else {
            None
        };
        Some((prev_group.to_string(), node_filter))
    } else if prev.independent_routing {
        // Previous main group also carries its own independent routing rules: narrow closure to
        // its previous active proxy so unrelated healthy nodes stay untouched.
        Some((prev_group.to_string(), prev.active_proxy_name.clone()))
    } else if same_route_bucket {
        Some((prev_group.to_string(), prev.active_proxy_name.clone()))
    } else {
        // Leaving a non-independent primary multi-group (e.g. Group -> Single or Group A -> B):
        // close every connection still chained through the previous primary group so long-lived
        // HTTP/2 pools (such as AI IDEs) never stay pinned to a broken old node.
        Some((prev_group.to_string(), None))
    }
}

pub(in crate::commands) fn snapshot_prev_main_route(
    prev_cfg: &AppConfig,
    db: &catcloud_core::storage::Storage,
    topology: &CompiledRoutingTopology,
) -> Option<PrevMainRouteSnapshot> {
    if prev_cfg.route_mode == RouteTargetMode::Single {
        let prev_single_id = prev_cfg
            .active_single_node_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let prev_proxy_name = prev_single_id.as_deref().and_then(|pid| {
            let fallback = db
                .get_node(pid)
                .ok()
                .flatten()
                .map(|n| n.name)
                .unwrap_or_default();
            let resolved = topology.node_names.get(pid).cloned().unwrap_or_default();
            if !resolved.is_empty() {
                Some(resolved)
            } else if !fallback.is_empty() {
                Some(fallback)
            } else {
                None
            }
        });
        Some(PrevMainRouteSnapshot {
            route_mode: RouteTargetMode::Single,
            group_name: SINGLE_NODE_GROUP_NAME.to_string(),
            independent_routing: false,
            active_node_id: prev_single_id,
            active_proxy_name: prev_proxy_name,
        })
    } else {
        let groups = db.list_multi_groups().ok()?;
        let nodes = db.list_nodes().ok()?;
        let primary_gid = crate::commands::resolve_verified_primary_group_id(
            prev_cfg,
            &groups,
            &nodes,
            Some(topology),
        )?;
        let prev_group = groups.iter().find(|group| group.id == primary_gid)?;
        let gname = topology
            .group_names
            .get(prev_group.id.trim())
            .cloned()
            .unwrap_or_else(|| resolve_compiled_group_name(prev_group));
        let prev_active_id = prev_group
            .active_node_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let prev_proxy_name = prev_active_id.as_deref().and_then(|pid| {
            let fallback = db
                .get_node(pid)
                .ok()
                .flatten()
                .map(|n| n.name)
                .unwrap_or_default();
            let resolved = topology.node_names.get(pid).cloned().unwrap_or_default();
            if !resolved.is_empty() {
                Some(resolved)
            } else if !fallback.is_empty() {
                Some(fallback)
            } else {
                None
            }
        });
        Some(PrevMainRouteSnapshot {
            route_mode: RouteTargetMode::Group,
            group_name: gname,
            independent_routing: prev_group.independent_routing,
            active_node_id: prev_active_id,
            active_proxy_name: prev_proxy_name,
        })
    }
}

async fn select_single_node_with_closed(
    app: &AppHandle,
    state: &AppState,
    node_id: String,
    clear_runtime_cooldown: bool,
) -> Result<(CoreRuntimeInfoDto, usize), String> {
    let _switching_guard = SwitchingActiveGuard::enter(app, state);
    let trimmed = node_id.trim();
    if trimmed.is_empty() {
        return Err("节点标识不能为空".to_string());
    }
    let _cfg_guard = state.config_transition_lock.lock().await;

    let prev_cfg = state.snapshot_config();
    let (_, topology) = state.routing_snapshot();
    let was_single = prev_cfg.route_mode == RouteTargetMode::Single
        && prev_cfg
            .active_single_node_id
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());

    let (node, prev_main_route) = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        let node = db
            .get_node(trimmed)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("未找到指定节点（{trimmed}）"))?;
        let prev_route = snapshot_prev_main_route(&prev_cfg, &db, &topology);
        (node, prev_route)
    };
    if !node.enabled {
        return Err("该节点已停用，请先启用或选择其它节点".to_string());
    }

    let close_spec = prev_main_route.as_ref().and_then(|prev| {
        resolve_prev_main_route_close_spec(
            prev,
            RouteTargetMode::Single,
            SINGLE_NODE_GROUP_NAME,
            Some(node.id.as_str()),
        )
    });

    let mut cfg = (*prev_cfg).clone();
    cfg.route_mode = RouteTargetMode::Single;
    cfg.active_single_node_id = Some(node.id.clone());
    state
        .persist_non_preaccel_config(&cfg)
        .map_err(|e| e.to_string())?;

    let mut closed_connections = 0usize;
    if state.adapter.has_live_controller().await {
        let mut needs_reload = !was_single;
        if was_single {
            if let Some(proxy_name) = state.lookup_compiled_proxy_name(&node.id) {
                if state
                    .adapter
                    .select_group_proxy(SINGLE_NODE_GROUP_NAME, &proxy_name)
                    .await
                    .is_err()
                {
                    needs_reload = true;
                } else {
                    state.bump_route_selection();
                }
            } else {
                // Target node is not present in the currently compiled (possibly pruned) config:
                // force an L2 reload instead of falling back to raw `node.name`, which would either
                // trigger an avoidable HTTP 400 or silently switch to a same-named node from another sub.
                needs_reload = true;
            }
        }
        if needs_reload {
            if let Some(outcome) = trigger_reload_if_running(app, state, true).await {
                if outcome.rejected {
                    let _ = state.persist_non_preaccel_config(&prev_cfg);
                    sync_tray_and_window_side_effects(app, state, &prev_cfg);
                    let detail = outcome
                        .error
                        .as_deref()
                        .map(format_mihomo_error_for_user)
                        .unwrap_or_else(|| "未知原因".to_string());
                    return Err(format!(
                        "切换到单节点「{}」失败，核心配置重载未通过：{detail}",
                        node.name
                    ));
                }
            }
        }
        // Close lingering long-lived connections from the previous main route (whether Single or
        // Multi-Group) so AI IDEs / browsers immediately rebind to the newly selected single node.
        if let Some((ref old_group, ref old_node)) = close_spec {
            state.suppress_planned_closes();
            if let Ok(closed) = state
                .adapter
                .close_connections_for_group_or_node(Some(old_group.as_str()), old_node.as_deref())
                .await
            {
                closed_connections = closed;
            }
        }
    }

    if clear_runtime_cooldown {
        // Explicit user manual selection lifts in-memory storm/backoff cooldown for immediate
        // use without erasing persisted 24-hour SQLite instability history.
        if let Ok(mut pool) = state.node_health_pool.write() {
            pool.force_clear_node(&node.id);
        }
    }

    state.log_app_event(
        "info",
        "节点切换",
        &format!(
            "单节点直选切换至「{}」（地区 {}，断开旧连接 {} 条）",
            node.name, node.region_code, closed_connections
        ),
    );
    state.wake_account_guard();
    sync_tray_and_window_side_effects(app, state, &cfg);
    Ok((build_runtime_info_dto(state)?, closed_connections))
}


pub async fn select_single_node_internal(
    app: &AppHandle,
    state: &AppState,
    node_id: String,
) -> Result<CoreRuntimeInfoDto, String> {
    let (dto, _) = select_single_node_with_closed(app, state, node_id, true).await?;
    Ok(dto)
}


fn resolve_compiled_group_name(group: &MultiGroup) -> String {
    let trimmed = group.name.trim();
    if !trimmed.is_empty() {
        return trimmed.to_string();
    }
    let id_trimmed = group.id.trim();
    if !id_trimmed.is_empty() {
        return id_trimmed.to_string();
    }
    catcloud_core::core_adapter::config_compiler::DEFAULT_FALLBACK_GROUP_NAME.to_string()
}

fn normalize_endpoint_host(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

/// Explicit provenance & rapid-dud-timer intent applied atomically inside `config_transition_lock`
/// once a group node switch succeeds, eliminating post-unlock TOCTOU races against concurrent manual
/// user selections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SwitchOriginIntent {
    /// Explicit user / hotkey / clean-switch / manual reconcile selection: marks `Manual` and
    /// clears `group_last_auto_switch_into`.
    Manual,
    /// Automatic failover / risk eviction / subscription guard onto a fallback candidate: marks
    /// `AutoFailover` and arms `group_last_auto_switch_into` for 25s bad-backup escape.
    AutoFailover,
    /// Automatic background return (preaccel return / cheap-first return / slow-speed rescue onto
    /// a non-fallback node): marks `Manual` (disarms further preaccel return) while arming
    /// `group_last_auto_switch_into` for 25s bad-backup escape.
    AutoReturnManual,
}

/// Atomic pre-commit preconditions checked inside `config_transition_lock` against the freshest
/// SQLite `MultiGroup` and persisted selection provenance, eliminating TOCTOU races when a user
/// or external CLI mutates fallback roles, active provenance, or circuit state during async L2
/// probing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct GroupAutoSwitchGuard {
    pub require_non_circuit_open: bool,
    pub require_active_auto_failover: bool,
    pub expected_active_is_fallback: Option<bool>,
    pub expected_target_is_fallback: Option<bool>,
}

#[allow(clippy::too_many_arguments)]
async fn select_group_node_core(
    app: &AppHandle,
    state: &AppState,
    group_id: String,
    node_id: String,
    close_old: Option<bool>,
    prev_node_name_hint: Option<String>,
    activate_group: Option<bool>,
    expected_active_node_id: Option<Option<&str>>,
    clear_runtime_cooldown: bool,
    origin_intent: SwitchOriginIntent,
) -> Result<SwitchResultDto, String> {
    let _switching_guard = SwitchingActiveGuard::enter(app, state);
    let _cfg_guard = state.config_transition_lock.lock().await;
    select_group_node_locked(
        app,
        state,
        group_id,
        node_id,
        close_old,
        prev_node_name_hint,
        activate_group,
        expected_active_node_id,
        clear_runtime_cooldown,
        None,
        origin_intent,
        None,
    )
    .await
}

/// Reject any non-manual automatic switch targeting a `MultiGroupMode::Manual` group inside
/// `config_transition_lock` using the freshest SQLite group state, while always permitting
/// explicit user-initiated `SwitchOriginIntent::Manual` selections.
pub(crate) fn validate_group_switch_origin_mode(
    group_mode: &MultiGroupMode,
    origin_intent: SwitchOriginIntent,
) -> Result<(), String> {
    if !matches!(origin_intent, SwitchOriginIntent::Manual)
        && *group_mode == MultiGroupMode::Manual
    {
        return Err(
            "MANUAL_GROUP_NO_AUTO_SWITCH: 手动固定模式分组禁止自动切换节点".to_string(),
        );
    }
    Ok(())
}

/// Validate a candidate multi-group mutation (updated `active_node_id` and any auto-appended
/// static member) against the full live chain/fallback graph inside the same SQLite savepoint
/// before persisting it.
fn validate_and_persist_group_selection_in_storage(
    db: &catcloud_core::storage::Storage,
    group: &MultiGroup,
) -> Result<(), String> {
    db.upsert_multi_group_checked_with_backfill_scope(group, Some(&HashSet::new()))
        .map_err(|e| e.to_string())
}

#[allow(clippy::too_many_arguments)]
async fn select_group_node_locked(
    app: &AppHandle,
    state: &AppState,
    group_id: String,
    node_id: String,
    close_old: Option<bool>,
    prev_node_name_hint: Option<String>,
    activate_group: Option<bool>,
    expected_active_node_id: Option<Option<&str>>,
    clear_runtime_cooldown: bool,
    expected_version: Option<TopologyVersion>,
    origin_intent: SwitchOriginIntent,
    auto_switch_guard: Option<GroupAutoSwitchGuard>,
) -> Result<SwitchResultDto, String> {
    let prev_cfg = state.snapshot_config();
    let (version, topology) = state.routing_snapshot();
    if expected_version.is_some_and(|expected| expected != version) {
        return Err("ROUTING_VERSION_CHANGED: 路由已变更，已放弃自动切换".to_string());
    }
    let live = state.adapter.has_live_controller().await;
    let chain_live = live && chain_switch::has_live_dependents(&topology, &group_id);
    if expected_version.is_some()
        && (!live || !topology.select_group_ids.contains(&group_id))
    {
        return Err("当前业务分组无法按该版本热切".to_string());
    }
    let (
        mut group,
        prev_group,
        target_node,
        prev_id,
        prev_node_name,
        effective_activate_group,
        chain_only,
        prev_exclusive_endpoint,
        snap,
        prev_main_route,
    ) = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        let group = db
            .get_multi_group(&group_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("未找到指定路线分组（{group_id}）"))?;
        validate_group_switch_origin_mode(&group.mode, origin_intent)?;
        if let Some(expected_active) = expected_active_node_id {
            let current_active = group
                .active_node_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let expected_trimmed = expected_active.map(str::trim).filter(|s| !s.is_empty());
            if current_active != expected_trimmed {
                return Err("ACTIVE_NODE_CHANGED: 分组当前节点已变更，已放弃自动切换".to_string());
            }
        }
        if let Some(guard) = auto_switch_guard {
            if guard.require_non_circuit_open
                && group.state == catcloud_core::models::MultiGroupState::CircuitOpen
            {
                return Err("GROUP_CIRCUIT_OPEN: 分组已熔断，已放弃自动切换".to_string());
            }
            let current_active = group
                .active_node_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if let Some(exp_active_fb) = guard.expected_active_is_fallback {
                let actual_active_fb = current_active
                    .is_some_and(|aid| group.is_fallback_member(aid));
                if actual_active_fb != exp_active_fb {
                    return Err(
                        "FALLBACK_ROLE_CHANGED: 现役节点保底席角色已变更，已放弃自动切换"
                            .to_string(),
                    );
                }
            }
            if let Some(exp_target_fb) = guard.expected_target_is_fallback {
                if group.is_fallback_member(&node_id) != exp_target_fb {
                    return Err(
                        "FALLBACK_ROLE_CHANGED: 目标节点保底席角色已变更，已放弃自动切换"
                            .to_string(),
                    );
                }
            }
        }
        let prev_group = group.clone();
        let target_node = db
            .get_node(&node_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("未找到指定节点（{node_id}）"))?;
        if !target_node.enabled {
            return Err("目标节点已停用".to_string());
        }
        let prev_id = group.active_node_id.clone();
        let prev_node = prev_id
            .as_deref()
            .and_then(|id| db.get_node(id).ok().flatten());
        let prev_node_name =
            prev_node_name_hint.or_else(|| prev_node.as_ref().map(|n| n.name.clone()));
        let all_groups = db.list_multi_groups().map_err(|e| e.to_string())?;
        let all_nodes = db.list_nodes().map_err(|e| e.to_string())?;
        let stored_chain_only = catcloud_core::storage::Storage::chain_only_group_ids(
            &all_groups, &all_nodes, Some(&prev_cfg),
        );
        let chain_only = group_is_chain_only(&group, &topology, &stored_chain_only);
        let effective_activate_group = should_activate_group_on_node_select_with_role(
            chain_only,
            activate_group,
            group.independent_routing,
            &group.id,
            prev_cfg.route_mode,
            prev_cfg.active_group_id.as_deref(),
        );
        // Fail-closed exclusivity check before closing `Inner` tunnels for `prev_node`:
        // verify neither `target_node`, an active single-node main route, nor any other active
        // multi-group (including LB groups and implicit first-member groups) shares `(host, port)`.
        let prev_exclusive_endpoint = prev_node.as_ref().and_then(|prev| {
            let prev_host = normalize_endpoint_host(&prev.server);
            let target_host = normalize_endpoint_host(&target_node.server);
            if chain_live
                || prev.id == target_node.id
                || prev_host.is_empty()
                || prev.port == 0
                || (prev_host == target_host && prev.port == target_node.port)
            {
                return None;
            }
            let matches_prev = |n: &catcloud_core::models::ProxyNode| {
                n.port == prev.port && normalize_endpoint_host(&n.server) == prev_host
            };
            if all_nodes.iter().any(|node| {
                matches_prev(node) && chain_switch::is_chain_node_target(&all_nodes, &topology, &node.id)
            }) {
                return None;
            }
            // 1. Check active single-node primary route when this switch stays in-place.
            if !effective_activate_group && prev_cfg.route_mode == RouteTargetMode::Single {
                if let Some(single_id) = prev_cfg.active_single_node_id.as_deref() {
                    if all_nodes
                        .iter()
                        .any(|n| n.enabled && n.id == single_id && matches_prev(n))
                    {
                        return None;
                    }
                }
            }
            // 2. Check every other non-circuit-open multi-group (both LB pools & selector groups).
            for other_g in all_groups
                .iter()
                .filter(|g| g.id != group.id && g.state != catcloud_core::models::MultiGroupState::CircuitOpen)
            {
                let is_lb = matches!(
                    other_g.mode,
                    catcloud_core::models::MultiGroupMode::LoadBalanceConsistentHash
                        | catcloud_core::models::MultiGroupMode::LoadBalanceRoundRobin
                );
                if is_lb {
                    let lb_uses_prev = all_nodes.iter().any(|n| {
                        n.enabled
                            && matches_prev(n)
                            && is_valid_group_member(other_g, &n.id, &all_nodes)
                    });
                    if lb_uses_prev {
                        return None;
                    }
                } else if let Some(other_active) =
                    crate::commands::resolve_valid_group_active_node(other_g, &all_nodes)
                {
                    if matches_prev(&other_active) {
                        return None;
                    }
                }
            }
            Some((prev.server.trim().to_string(), prev.port))
        });
        let snap = db
            .get_probe_snapshot(&target_node.id, group.primary_probe_id.as_deref())
            .map_err(|e| e.to_string())?;
        let prev_route = (effective_activate_group
            && (prev_cfg.route_mode == RouteTargetMode::Single
                || prev_cfg.active_group_id.as_deref() != Some(group_id.as_str())))
            .then(|| snapshot_prev_main_route(&prev_cfg, &db, &topology))
            .flatten();
        (
            group,
            prev_group,
            target_node,
            prev_id,
            prev_node_name,
            effective_activate_group,
            chain_only,
            prev_exclusive_endpoint,
            snap,
            prev_route,
        )
    };

    if auto_switch_guard.is_some_and(|g| g.require_active_auto_failover) {
        let Some(cur_active) = prev_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
            return Err("ACTIVE_ORIGIN_CHANGED: 当前节点缺失，已放弃自动回切".to_string());
        };
        if !state.is_group_active_auto_failover(&group.id, cur_active) {
            return Err("ACTIVE_ORIGIN_CHANGED: 当前节点已改为手动选择，已放弃自动回切".to_string());
        }
    }

    let persist_only = chain_only && !chain_live;
    if persist_only && live && topology.group_names.contains_key(&group_id) {
        return Err("当前前置分组缺少可核对的落地依赖，本次未切换".to_string());
    }
    let mut members_changed = false;
    let is_dynamic_unpinned_pool = group.member_node_ids.is_empty()
        && !persist_only && group_uses_all_enabled_nodes_when_members_empty(&group);
    if !is_dynamic_unpinned_pool && !group.member_node_ids.iter().any(|id| id == &target_node.id) {
        if !clear_runtime_cooldown || chain_live || persist_only {
            return Err("目标不是当前分组成员，未自动增补成员".to_string());
        }
        group.member_node_ids.push(target_node.id.clone());
        members_changed = true;
    }
    if live && (!clear_runtime_cooldown || chain_live) && !persist_only
        && !chain_switch::has_effective_member(&topology, &group_id, &target_node.id)
    {
        return Err("目标不属于当前核心生效成员，本次未切换".to_string());
    }
    if expected_version.is_some() && prev_id.as_deref() == Some(target_node.id.as_str()) {
        return Err("目标已是当前业务节点，本次无需切换".to_string());
    }
    group.active_node_id = Some(target_node.id.clone());
    if group.state == catcloud_core::models::MultiGroupState::CircuitOpen {
        group.state = catcloud_core::models::MultiGroupState::Healthy;
    }
    let should_close =
        close_old.unwrap_or_else(|| matches!(group.switch_mode, SwitchMode::ForceCloseOld));
    let mut closed_connections = 0usize;
    if chain_live {
        {
            let db = state.storage.lock().map_err(|e| e.to_string())?;
            let all_nodes = db.list_nodes().map_err(|e| e.to_string())?;
            let all_groups = db.list_multi_groups().map_err(|e| e.to_string())?;
            validate_group_chain_safety(&all_nodes, &all_groups, &group)?;
        }
        let scope = (should_close && clear_runtime_cooldown)
            .then_some(ChainRelayTeardownScope::AllDependents);
        let expected = if let Some(version) = expected_version {
            if chain_only { return Err("纯前置组需先核对下游路径".into()); }
            chain_switch::confirm_no_active_downstream(state, &topology, &prev_cfg, &group_id).await?;
            Some((prev_id.as_deref().ok_or("前置组当前选择不明确")?, version))
        } else {
            None
        };
        closed_connections = chain_switch::switch_chain_group_locked(
            app, state, &group_id, &target_node.id, expected, scope.as_ref(),
            clear_runtime_cooldown || expected.is_some(),
        )
        .await?;
    } else {
        if expected_version.is_some_and(|expected| !state.is_routing_version(expected)) {
            return Err("ROUTING_VERSION_CHANGED: 路由已变更，已放弃自动切换".to_string());
        }
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        validate_and_persist_group_selection_in_storage(&db, &group)?;
    }

    let mut cfg = (*prev_cfg).clone();
    let was_single = cfg.route_mode == RouteTargetMode::Single;
    let active_group_changed = cfg.active_group_id.as_deref() != Some(group.id.as_str());
    let route_cfg_changed = effective_activate_group && (was_single || active_group_changed);
    if route_cfg_changed {
        cfg.route_mode = RouteTargetMode::Group;
        cfg.active_group_id = Some(group.id.clone());
        if let Err(error) = state.persist_non_preaccel_config(&cfg) {
            if !chain_live {
                if let Ok(db) = state.storage.lock() {
                    if let Err(rb_err) = db.upsert_multi_group_checked_with_backfill_scope(
                        &prev_group,
                        Some(&HashSet::new()),
                    ) {
                        tracing::warn!(
                            group_id = %prev_group.id,
                            error = %rb_err,
                            "持久化路由配置失败后补偿回滚分组快照未通过图安全校验，已保留较新合法配置"
                        );
                    }
                }
            }
            return Err(error.to_string());
        }
    }

    if live && !persist_only {
        if members_changed || route_cfg_changed {
            if let Some(outcome) = trigger_reload_if_running(
                app,
                state,
                (effective_activate_group && was_single) || members_changed,
            )
            .await
            {
                if outcome.rejected {
                    if !chain_live {
                        if let Ok(db) = state.storage.lock() {
                            if let Err(rb_err) = db.upsert_multi_group_checked_with_backfill_scope(
                                &prev_group,
                                Some(&HashSet::new()),
                            ) {
                                tracing::warn!(
                                    group_id = %prev_group.id,
                                    error = %rb_err,
                                    "核心重载被拒后补偿回滚分组快照未通过图安全校验，已保留较新合法配置"
                                );
                            }
                        }
                    }
                    if route_cfg_changed {
                        let _ = state.persist_non_preaccel_config(&prev_cfg);
                    }
                    sync_tray_and_window_side_effects(app, state, &prev_cfg);
                    let detail = outcome
                        .error
                        .as_deref()
                        .map(format_mihomo_error_for_user)
                        .unwrap_or_else(|| "未知原因".to_string());
                    return Err(format!(
                        "已将节点「{}」加入分组「{}」，但重载核心配置失败：{detail}",
                        target_node.name, group.name
                    ));
                }
            }
        }
        let (_, live_topology) = state.routing_snapshot();
        let compiled_group_name = live_topology.group_names.get(&group_id).cloned()
            .unwrap_or_else(|| resolve_compiled_group_name(&group));
        let target_proxy_name = if expected_version.is_some() {
            topology.node_names[&target_node.id].clone()
        } else {
            state.resolve_compiled_proxy_name(&target_node.id, &target_node.name)
        };
        if !chain_live {
            if expected_version.is_some_and(|expected| !state.is_routing_version(expected)) {
                if let Ok(db) = state.storage.lock() {
                    if let Err(rb_err) = db.upsert_multi_group_checked_with_backfill_scope(
                        &prev_group,
                        Some(&HashSet::new()),
                    ) {
                        tracing::warn!(
                            group_id = %prev_group.id,
                            error = %rb_err,
                            "路由版本变更后补偿回滚分组快照未通过图安全校验，已保留较新合法配置"
                        );
                    }
                }
                return Err("ROUTING_VERSION_CHANGED: 路由已变更，已放弃自动切换".to_string());
            }
            if let Err(e) = state
                .adapter
                .select_group_proxy(&compiled_group_name, &target_proxy_name)
                .await
            {
                if let Ok(db) = state.storage.lock() {
                    if let Err(rb_err) = db.upsert_multi_group_checked_with_backfill_scope(
                        &prev_group,
                        Some(&HashSet::new()),
                    ) {
                        tracing::warn!(
                            group_id = %prev_group.id,
                            error = %rb_err,
                            "核心切换节点失败后补偿回滚分组快照未通过图安全校验，已保留较新合法配置"
                        );
                    }
                }
                if route_cfg_changed {
                    let _ = state.persist_non_preaccel_config(&prev_cfg);
                    sync_tray_and_window_side_effects(app, state, &state.snapshot_config());
                }
                return Err(format!(
                    "切换核心节点「{}」失败，请确认该节点已启用且核心运行正常：{e}",
                    target_node.name
                ));
            }
            let version_still_current =
                expected_version.is_none_or(|expected| state.is_routing_version(expected));
            state.bump_route_selection();
            if !version_still_current {
                return Err("ROUTING_VERSION_CHANGED: 已提交业务节点切换，路由随后发生变化，未清连".to_string());
            }
        }
        if should_close && !chain_live {
            state.suppress_planned_closes();
            // Drain all lingering connections inside this group whose chain does NOT route
            // through `target_proxy_name` so stale HTTP/2 pools pinned to ANY prior node are
            // guaranteed to reconnect promptly, and log errors instead of silently swallowing them.
            match state
                .adapter
                .close_stale_group_connections_except(&compiled_group_name, &target_proxy_name)
                .await
            {
                Ok(closed) => {
                    closed_connections = closed;
                }
                Err(err) => {
                    state.log_app_event(
                        "warning",
                        "节点切换",
                        &format!(
                            "分组「{}」切换至 {} 后清理旧连接未完全成功：{err}",
                            group.name, target_node.name
                        ),
                    );
                }
            }
            // Also drain lingering `Inner` pre-acceleration tunnels targeting the exclusive old
            // exit node endpoint (e.g. dead AnyTLS/Trojan multiplexed sessions) without touching
            // `DIRECT` or any other active route sharing the same endpoint.
            if let Some((ref prev_srv, prev_port)) = prev_exclusive_endpoint {
                match state
                    .adapter
                    .close_orphan_inner_connections_for_endpoint(prev_srv, prev_port)
                    .await
                {
                    Ok(inner_closed) => {
                        closed_connections = closed_connections.saturating_add(inner_closed);
                    }
                    Err(err) => {
                        state.log_app_event(
                            "warning",
                            "节点切换",
                            &format!(
                                "分组「{}」切换至 {} 后清理旧节点预加速隧道未完全成功：{err}",
                                group.name, target_node.name
                            ),
                        );
                    }
                }
            }
        }
        if should_close && route_cfg_changed {
            state.suppress_planned_closes();
            // When switching primary route (e.g. Single -> Group or Group A -> Group B), also close
            // lingering connections on the previous primary route so clients don't stay pinned to it.
            {
                if let Some((ref old_group, ref old_node)) = prev_main_route.as_ref().and_then(|prev| {
                    resolve_prev_main_route_close_spec(
                        prev,
                        RouteTargetMode::Group,
                        &compiled_group_name,
                        Some(target_node.id.as_str()),
                    )
                }) {
                    if old_group != &compiled_group_name {
                        match state
                            .adapter
                            .close_connections_for_group_or_node(
                                Some(old_group.as_str()),
                                old_node.as_deref(),
                            )
                            .await
                        {
                            Ok(extra_closed) => {
                                closed_connections = closed_connections.saturating_add(extra_closed);
                            }
                            Err(err) => {
                                state.log_app_event(
                                    "warning",
                                    "节点切换",
                                    &format!("清理原主路由「{old_group}」旧连接异常：{err}"),
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    if !persist_only {
        if clear_runtime_cooldown {
            // Explicit user manual selection lifts in-memory storm/backoff cooldown for immediate
            // use without erasing persisted 24-hour SQLite instability history.
            if let Ok(mut pool) = state.node_health_pool.write() {
                pool.force_clear_node(&target_node.id);
            }
        }
        // Atomically apply provenance & rapid-dud state while still holding `config_transition_lock`,
        // preventing any TOCTOU overwrite against a concurrent manual selection right after unlock.
        match origin_intent {
            SwitchOriginIntent::Manual => {
                state.record_group_manual_selection(&group.id, &target_node.id);
                state.clear_group_auto_switch_into(&group.id);
                state.clear_recent_failover_departure_for_node(&group.id, &target_node.id);
            }
            SwitchOriginIntent::AutoFailover => {
                state.record_group_auto_failover_node(&group.id, &target_node.id);
                state.record_group_auto_switch_into(&group.id, &target_node.id);
            }
            SwitchOriginIntent::AutoReturnManual => {
                state.record_group_manual_selection(&group.id, &target_node.id);
                state.record_group_auto_switch_into(&group.id, &target_node.id);
            }
        }
    }

    let cfg = state.snapshot_config();
    if !chain_live && !persist_only {
        let (_, live_topology) = state.routing_snapshot();
        let name = live_topology.group_names.get(&group_id).cloned()
            .unwrap_or_else(|| resolve_compiled_group_name(&group));
        state.set_group_backoff_until(&group.id, None);
        state.reset_session_storm_for_group(&name);
    }
    let from_label = prev_node_name.as_deref().unwrap_or("未选");
    if effective_activate_group {
        state.log_app_event(
            "info",
            "节点切换",
            &format!(
                "分组「{}」切换节点：{} -> {}（断开旧连接 {} 条）",
                group.name, from_label, target_node.name, closed_connections
            ),
        );
    } else if group.independent_routing || chain_only {
        state.log_app_event(
            "info",
            "节点切换",
            &format!(
                "{}「{}」原地切换节点：{} -> {}（主兜底组保持不变，断开旧连接 {} 条）",
                if chain_only { "前置组" } else { "独立分流组" },
                group.name, from_label, target_node.name, closed_connections
            ),
        );
    }
    state.wake_account_guard();
    sync_tray_and_window_side_effects(app, state, &cfg);
    emit_groups_updated(app);

    let resolved_latency_ms = state.resolve_node_latency_ms(&target_node.id, snap.as_ref());
    Ok(SwitchResultDto {
        group_id: group.id,
        previous_node_id: prev_id,
        active_node_id: target_node.id,
        active_node_name: target_node.name,
        active_node_region: target_node.region_code,
        latency_ms: resolved_latency_ms,
        up_mbps: snap.as_ref().and_then(|s| s.up_mbps),
        closed_connections,
    })
}


pub async fn select_group_node_internal(
    app: &AppHandle,
    state: &AppState,
    group_id: String,
    node_id: String,
    close_old: Option<bool>,
    prev_node_name_hint: Option<String>,
) -> Result<SwitchResultDto, String> {
    select_group_node_core(
        app,
        state,
        group_id,
        node_id,
        close_old,
        prev_node_name_hint,
        None,
        None,
        true,
        SwitchOriginIntent::Manual,
    )
    .await
}


/// Switch a group's active node in Mihomo and SQLite WITHOUT changing `config.active_group_id`
/// (used by background watchdog failover for non-primary `independent_routing` groups).
pub async fn select_group_node_in_place_internal(
    app: &AppHandle,
    state: &AppState,
    group_id: String,
    node_id: String,
    close_old: Option<bool>,
    prev_node_name_hint: Option<String>,
) -> Result<SwitchResultDto, String> {
    select_group_node_core(
        app,
        state,
        group_id,
        node_id,
        close_old,
        prev_node_name_hint,
        Some(false),
        None,
        false,
        SwitchOriginIntent::Manual,
    )
    .await
}


/// Atomic compare-and-swap variant of `select_group_node_in_place_internal` with explicit
/// `origin_intent` applied inside `config_transition_lock`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn select_group_node_in_place_checked_with_origin_internal(
    app: &AppHandle,
    state: &AppState,
    group_id: String,
    node_id: String,
    close_old: Option<bool>,
    prev_node_name_hint: Option<String>,
    expected_active_node_id: Option<&str>,
    origin_intent: SwitchOriginIntent,
) -> Result<SwitchResultDto, String> {
    select_group_node_core(
        app,
        state,
        group_id,
        node_id,
        close_old,
        prev_node_name_hint,
        Some(false),
        Some(expected_active_node_id),
        false,
        origin_intent,
    )
    .await
}


/// Guarded atomic compare-and-swap variant used by background pool maintenance: in addition to
/// `expected_active_node_id` and `origin_intent`, verifies freshest fallback roles, non-circuit
/// state, and persisted `AutoFailover` provenance inside `config_transition_lock` before commit.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn select_group_node_in_place_checked_with_origin_and_guard_internal(
    app: &AppHandle,
    state: &AppState,
    group_id: String,
    node_id: String,
    close_old: Option<bool>,
    prev_node_name_hint: Option<String>,
    expected_active_node_id: Option<&str>,
    origin_intent: SwitchOriginIntent,
    guard: GroupAutoSwitchGuard,
) -> Result<SwitchResultDto, String> {
    let _switching_guard = SwitchingActiveGuard::enter(app, state);
    let _cfg_guard = state.config_transition_lock.lock().await;
    select_group_node_locked(
        app,
        state,
        group_id,
        node_id,
        close_old,
        prev_node_name_hint,
        Some(false),
        Some(expected_active_node_id),
        false,
        None,
        origin_intent,
        Some(guard),
    )
    .await
}


#[allow(clippy::too_many_arguments)]
pub(crate) async fn switch_watchdog_route_checked(
    app: &AppHandle,
    state: &AppState,
    group_id: String,
    node_id: String,
    close_old: Option<bool>,
    prev_node_name_hint: Option<String>,
    expected_active_node_id: Option<&str>,
    version: TopologyVersion,
) -> Result<SwitchResultDto, String> {
    let _switching_guard = SwitchingActiveGuard::enter(app, state);
    let _cfg_guard = state.config_transition_lock.lock().await;
    select_group_node_locked(
        app,
        state,
        group_id,
        node_id,
        close_old,
        prev_node_name_hint,
        Some(false),
        Some(expected_active_node_id),
        false,
        Some(version),
        SwitchOriginIntent::AutoFailover,
        None,
    )
    .await
}

pub(crate) async fn switch_chain_front_verified(
    app: &AppHandle,
    state: &AppState,
    group_id: &str,
    old_id: &str,
    new_id: &str,
    version: TopologyVersion,
    scope: ChainRelayTeardownScope,
) -> Result<(), String> {
    if old_id == new_id {
        return Err("目标已是原前置，本次无需切换".to_string());
    }
    let _switching_guard = SwitchingActiveGuard::enter(app, state);
    let _cfg_guard = state.config_transition_lock.lock().await;
    {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        if let Some(mut candidate_group) = db
            .get_multi_group(group_id)
            .map_err(|e| e.to_string())?
        {
            if candidate_group.mode == MultiGroupMode::Manual {
                return Err("前置分组为手动固定模式，禁止自动切换前置".to_string());
            }
            let all_nodes = db.list_nodes().map_err(|e| e.to_string())?;
            let all_groups = db.list_multi_groups().map_err(|e| e.to_string())?;
            candidate_group.active_node_id = Some(new_id.to_string());
            validate_group_chain_safety(&all_nodes, &all_groups, &candidate_group)?;
        }
    }
    chain_switch::switch_chain_group_locked(
        app, state, group_id, new_id, Some((old_id, version)), Some(&scope), true,
    )
    .await?;
    let cfg = state.snapshot_config();
    state.wake_account_guard();
    sync_tray_and_window_side_effects(app, state, &cfg);
    emit_groups_updated(app);
    Ok(())
}

/// Shared locked `StrictCircuitBreak -> REJECT` helper used by both `watchdog` and `account_guard`:
/// holds `config_transition_lock`, checks `expected_active_node_id` to avoid racing user switches,
/// persists `MultiGroupState::CircuitOpen`, switches the Mihomo selector to `REJECT`, and drains
/// all active connections on the group.
pub async fn circuit_break_group_to_reject_internal(
    app: &AppHandle,
    state: &AppState,
    group_id: &str,
    expected_active_node_id: Option<Option<&str>>,
) -> Result<(String, usize), String> {
    let _cfg_guard = state.config_transition_lock.lock().await;
    let (_, prev_topology) = state.routing_snapshot();
    let (prev_group, compiled_group_name, is_load_balance) = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        let mut group = db
            .get_multi_group(group_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("未找到指定路线分组（{group_id}）"))?;
        let prev_group = group.clone();
        if group.mode == MultiGroupMode::Manual {
            return Err("MANUAL_GROUP_NO_AUTO_CIRCUIT_BREAK: 手动固定模式分组禁止自动熔断至 REJECT".to_string());
        }
        if let Some(expected_active) = expected_active_node_id {
            let current_active = group
                .active_node_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let expected_trimmed = expected_active.map(str::trim).filter(|s| !s.is_empty());
            if current_active != expected_trimmed {
                return Err("ACTIVE_NODE_CHANGED: 分组当前节点已变更，已放弃熔断切换".to_string());
            }
        }
        let is_lb = matches!(
            group.mode,
            catcloud_core::models::MultiGroupMode::LoadBalanceConsistentHash
                | catcloud_core::models::MultiGroupMode::LoadBalanceRoundRobin
        );
        group.state = catcloud_core::models::MultiGroupState::CircuitOpen;
        group.active_node_id = None;
        db.upsert_multi_group_with_backfill_scope(&group, Some(&HashSet::new()))
            .map_err(|e| e.to_string())?;
        let cname = prev_topology
            .group_names
            .get(group.id.trim())
            .cloned()
            .unwrap_or_else(|| resolve_compiled_group_name(&group));
        (prev_group, cname, is_lb)
    };

    let mut closed_connections = 0usize;
    if state.adapter.has_live_controller().await {
        if is_load_balance {
            // Load-balance groups do not accept `PUT /proxies/:group`; trigger reload so the
            // compiler emits `REJECT` for the `CircuitOpen` group, rolling back DB if rejected.
            if let Some(outcome) = trigger_reload_if_running(app, state, false).await {
                if outcome.rejected {
                    if let Ok(db) = state.storage.lock() {
                        if let Err(rb_err) = db.upsert_multi_group_checked_with_backfill_scope(
                            &prev_group,
                            Some(&HashSet::new()),
                        ) {
                            tracing::warn!(
                                group_id = %prev_group.id,
                                error = %rb_err,
                                "负载均衡熔断重载失败后补偿回滚分组快照未通过图安全校验，已保留较新合法配置"
                            );
                        }
                    }
                    return Err(format!(
                        "负载均衡分组「{compiled_group_name}」严格熔断重载失败：{}",
                        outcome.error.unwrap_or_else(|| "未知原因".to_string())
                    ));
                }
            }
        } else if let Err(e) = state
            .adapter
            .select_group_proxy(&compiled_group_name, "REJECT")
            .await
        {
            if let Ok(db) = state.storage.lock() {
                if let Err(rb_err) = db.upsert_multi_group_checked_with_backfill_scope(
                    &prev_group,
                    Some(&HashSet::new()),
                ) {
                    tracing::warn!(
                        group_id = %prev_group.id,
                        error = %rb_err,
                        "严格熔断切换失败后补偿回滚分组快照未通过图安全校验，已保留较新合法配置"
                    );
                }
            }
            return Err(format!(
                "分组「{compiled_group_name}」严格熔断切换为 REJECT 失败：{e}"
            ));
        } else {
            state.bump_route_selection();
        }
        state.suppress_planned_closes();
        if let Ok(closed) = state
            .adapter
            .close_connections_for_group_or_node(Some(&compiled_group_name), None)
            .await
        {
            closed_connections = closed;
        }
    }

    state.reset_session_storm_for_group(&compiled_group_name);
    state.clear_group_selection_origin(group_id);
    state.clear_group_auto_switch_into(group_id);
    emit_groups_updated(app);
    crate::commands::emit_runtime_snapshot(app, state);
    crate::commands::refresh_tray(app, state);
    Ok((compiled_group_name, closed_connections))
}


/// Pure state transition helper for [`mark_account_guard_status_switched_clean`]:
/// updates the switched target entry and appends a group-labeled event, while strictly preserving
/// the top-level primary-route fields (`active_node_id`, `active_node_name`, `last_switched_*`,
/// `closed_connections`) whenever the switched group is a non-primary `independent_routing` group.
#[allow(clippy::too_many_arguments)]
pub(in crate::commands) fn apply_account_guard_status_switched_clean(
    guard_status: &mut crate::commands::AccountGuardStatusDto,
    switched_group_id: Option<&str>,
    switched_group_name: Option<&str>,
    is_primary_route: bool,
    from_node_name: Option<String>,
    to_node_id: &str,
    to_node_name: &str,
    closed_connections: usize,
    now_iso: &str,
) {
    let mut matched = false;
    let mut resolved_group_name = switched_group_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    for t in &mut guard_status.targets {
        if t.target_kind == "single_node" {
            t.target_kind = "single".to_string();
        }
        let is_match = match switched_group_id {
            Some(gid) => t.group_id.as_deref() == Some(gid),
            None => t.target_kind == "single",
        };
        if is_match {
            matched = true;
            if resolved_group_name.is_none() {
                resolved_group_name = t
                    .group_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
            }
            t.node_id = Some(to_node_id.to_string());
            t.node_name = Some(to_node_name.to_string());
            t.state = "switched".to_string();
            t.failed_services.clear();
            t.reasons.clear();
            t.checked_at = Some(now_iso.to_string());
            t.last_switched_from = from_node_name.clone();
            t.last_switched_to = Some(to_node_name.to_string());
            t.closed_connections = closed_connections;
        }
    }

    let target_label = match (switched_group_id, resolved_group_name.as_deref()) {
        (Some(_), Some(gname)) => gname.to_string(),
        (Some(gid), None) => gid.to_string(),
        (None, _) => "单节点主路由".to_string(),
    };
    let summary = if !is_primary_route && switched_group_id.is_some() {
        format!(
            "独立分流组「{target_label}」已一键切至干净节点「{to_node_name}」（断开旧连接 {closed_connections} 条），后台守卫即将复核"
        )
    } else if let Some(gname) = resolved_group_name.as_deref() {
        format!(
            "主路由组「{gname}」已一键切至干净节点「{to_node_name}」（断开旧连接 {closed_connections} 条），后台守卫即将复核"
        )
    } else {
        format!(
            "已一键切至干净节点「{to_node_name}」（断开旧连接 {closed_connections} 条），后台守卫即将复核"
        )
    };

    let primary_target_snapshot = guard_status
        .targets
        .iter()
        .find(|t| matches!(t.target_kind.as_str(), "primary_group" | "single"))
        .cloned();

    if is_primary_route {
        if matched || guard_status.state == "risk_alert" || guard_status.enabled {
            guard_status.state = "switched".to_string();
        }
        guard_status.active_node_id = Some(to_node_id.to_string());
        guard_status.active_node_name = Some(to_node_name.to_string());
        guard_status.failed_services.clear();
        guard_status.reasons.clear();
        guard_status.last_switched_from = from_node_name.clone();
        guard_status.last_switched_to = Some(to_node_name.to_string());
        guard_status.closed_connections = closed_connections;
    } else if let Some(primary_target) = primary_target_snapshot {
        guard_status.state = if guard_status.enabled {
            primary_target.state.clone()
        } else {
            "disabled".to_string()
        };
        if primary_target.node_id.is_some()
            && guard_status.active_node_id != primary_target.node_id
        {
            guard_status.active_node_id = primary_target.node_id;
            guard_status.active_node_name = primary_target.node_name;
        }
        guard_status.exit_country = primary_target.exit_country;
        guard_status.ip_risk_level = primary_target.ip_risk_level;
        if !primary_target.checked_services.is_empty() {
            guard_status.checked_services = primary_target.checked_services;
        }
        guard_status.failed_services = primary_target.failed_services;
        guard_status.reasons = primary_target.reasons;
    } else {
        // No primary-route target exists: keep top-level in primary-absent state while leaving
        // every independent group's real status & alerts intact inside `targets`.
        guard_status.state = if guard_status.enabled {
            "idle".to_string()
        } else {
            "disabled".to_string()
        };
        guard_status.active_node_id = None;
        guard_status.active_node_name = None;
        guard_status.exit_country = None;
        guard_status.ip_risk_level = None;
        guard_status.checked_services.clear();
        guard_status.failed_services.clear();
        guard_status.reasons.clear();
        guard_status.last_switched_from = None;
        guard_status.last_switched_to = None;
        guard_status.closed_connections = 0;
    }
    guard_status.last_checked_at = Some(now_iso.to_string());
    guard_status.last_action_summary = Some(summary.clone());
    guard_status.l1_stale_hours = crate::commands::ACCOUNT_GUARD_L1_STALE_HOURS;
    guard_status.recent_events.insert(
        0,
        crate::commands::AccountGuardEventDto {
            timestamp: now_iso.to_string(),
            kind: "switched".to_string(),
            target_label,
            from_node_name,
            to_node_name: Some(to_node_name.to_string()),
            reasons: Vec::new(),
            closed_connections,
            summary,
        },
    );
    guard_status.recent_events.truncate(20);
}

/// Update the in-memory `account_guard_status` immediately after a manual one-click clean-node
/// failover so the Home shield bar clears `risk_alert` right away instead of staying red until
/// the next background cycle.
#[allow(clippy::too_many_arguments)]
fn mark_account_guard_status_switched_clean(
    app: &AppHandle,
    state: &AppState,
    switched_group_id: Option<&str>,
    switched_group_name: Option<&str>,
    is_primary_route: bool,
    from_node_name: Option<String>,
    to_node_id: &str,
    to_node_name: &str,
    closed_connections: usize,
) {
    let mut guard_status = state.snapshot_account_guard_status();
    let now_iso = chrono::Utc::now().to_rfc3339();
    apply_account_guard_status_switched_clean(
        &mut guard_status,
        switched_group_id,
        switched_group_name,
        is_primary_route,
        from_node_name,
        to_node_id,
        to_node_name,
        closed_connections,
        &now_iso,
    );
    state.set_account_guard_status(guard_status.clone());
    let _ = app.emit(crate::commands::EVENT_ACCOUNT_GUARD, &guard_status);
}


/// Rank single-node candidates for one-click "switch to clean node", distinguishing real probe
/// measurements (`has_real_probe_data()`) from pure instability synthetic snapshots while keeping
/// `node_instability_tier(snap)` in the priority tuple so unprobed clean nodes strictly beat
/// unprobed storm nodes and real-failed nodes stay last.
pub(crate) fn rank_switch_to_clean_single_candidates<'a>(
    nodes: &'a [ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    prev_id: Option<&str>,
    health_pool: &NodeHealthPool,
    now: Instant,
) -> Vec<&'a ProxyNode> {
    let mut candidates: Vec<(u8, u8, u8, u8, u8, f64, usize, &ProxyNode)> = nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| n.enabled && prev_id != Some(n.id.as_str()))
        .filter_map(|(idx, n)| {
            let snap = snaps.get(&n.id);
            let real_snap = snap.filter(|s| s.has_real_probe_data());
            if is_softly_google_or_gemini_restricted(snap)
                || snap.is_some_and(|s| s.unlocked_sites.get("windsurf") == Some(&false))
            {
                return None;
            }
            if let Some(rt) = health_pool.get(&n.id) {
                if rt.is_in_cooldown(now)
                    || rt.is_in_l1_stall_cooldown(now)
                    || rt.last_health == Some(RuntimeDualHealth::Failed)
                {
                    return None;
                }
            }
            // Known L0-offline nodes (`snap.ok == false`) must ALWAYS rank behind reachable or
            // untested nodes regardless of historical purity tier.
            let l0_failed_tier = if real_snap.is_some_and(|s| !s.ok) {
                1u8
            } else {
                0u8
            };
            let purity_tier = google_purity_tier(snap);
            // Further demote chronic dirty pools (>= 3 24h Google dirty hits) behind occasional 1-2 hit nodes.
            let chronic_dirty_tier = if real_snap.is_some_and(|s| s.recent_google_dirty_count >= 3) {
                1u8
            } else {
                0u8
            };
            let instability_tier = super::strategy_rank::effective_node_instability_tier(
                snap,
                Some(health_pool),
                &n.id,
                now,
            );
            let verified_clean = real_snap.is_some_and(|s| {
                s.google_clean == Some(true)
                    && (s.unlocked_sites.get("gemini") != Some(&false)
                        || s.is_gemini_web_sorry_captcha_only())
                    && s.unlocked_sites.get("claude") != Some(&false)
                    && s.unlocked_sites.get("chatgpt") != Some(&false)
                    && s.unlocked_sites.get("windsurf") != Some(&false)
                    && s.ip_risk_level.as_deref() != Some("proxy_risk")
            });
            let is_web_captcha =
                real_snap.is_some_and(ProbeSnapshot::is_gemini_web_sorry_captcha_only);
            // Freshness threshold aligns with `ACCOUNT_GUARD_L1_STALE_HOURS` (24h) exposed via
            // `AccountGuardStatusDto.l1_stale_hours` so backend selection and UI badges agree.
            // Stratify cleanly: fresh full-clean (0) > fresh web-CAPTCHA only (1) > stale clean (2)
            // > L0-ok unverified (3) > unprobed (4) > other (5).
            let verified_l1_stale = super::strategy_rank::is_l1_green_stale_24h(real_snap);
            let is_l0_ok = real_snap.is_some_and(|s| s.ok);
            let tier = if verified_clean && !verified_l1_stale && is_l0_ok && !is_web_captcha {
                0u8
            } else if verified_clean && !verified_l1_stale && is_l0_ok {
                1u8
            } else if verified_clean && is_l0_ok {
                2u8
            } else if is_l0_ok {
                3u8
            } else if real_snap.is_none() {
                4u8
            } else {
                5u8
            };
            let latency = resolve_node_latency_ms_with_pool(health_pool, &n.id, real_snap, now)
                .filter(|v| v.is_finite())
                .unwrap_or(f64::INFINITY);
            Some((
                l0_failed_tier,
                purity_tier,
                chronic_dirty_tier,
                tier,
                instability_tier,
                latency,
                idx,
                n,
            ))
        })
        .collect();

    candidates.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
            .then_with(|| a.3.cmp(&b.3))
            .then_with(|| a.4.cmp(&b.4))
            .then_with(|| a.5.total_cmp(&b.5))
            .then_with(|| a.6.cmp(&b.6))
    });
    candidates
        .into_iter()
        .map(|(_, _, _, _, _, _, _, n)| n)
        .collect()
}

/// One-click clean-node failover IPC for single-node mode or any multi-group (including
/// `independent_routing` groups) currently showing an account-guard `risk_alert`:
/// strictly excludes all known Google-dirty, AI-restricted, or `proxy_risk` nodes, forces
/// old connections closed, and immediately clears the Home `risk_alert` banner.
#[tauri::command]
pub async fn switch_to_clean_node(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<SwitchResultDto, String> {
    let cfg = state.snapshot_config();
    // Always inspect `guard_snap.targets` BEFORE checking `cfg.route_mode`: even when the global
    // primary route is `RouteTargetMode::Single`, an auxiliary `independent_routing` group can
    // hold a `risk_alert` and MUST be switched strictly in-place without touching the healthy
    // primary single node or tearing down its connections (BUG-03).
    let guard_snap = state.snapshot_account_guard_status();
    let risk_group_id = guard_snap
        .targets
        .iter()
        .find(|t| t.state == "risk_alert" && t.group_id.is_some())
        .and_then(|t| t.group_id.clone());
    if cfg.route_mode == RouteTargetMode::Group || risk_group_id.is_some() {
        let (_, topology) = state.routing_snapshot();
        let (group, all_nodes, all_groups, subs, effective_nodes, snaps, primary_group_id) = {
            let db = state.storage.lock().map_err(|e| e.to_string())?;
            let all_nodes = db.list_nodes().map_err(|e| e.to_string())?;
            let subs = db.list_subscriptions().map_err(|e| e.to_string())?;
            let groups = db.list_multi_groups().map_err(|e| e.to_string())?;
            let stored_chain_only =
                catcloud_core::storage::Storage::chain_only_group_ids(&groups, &all_nodes, Some(&cfg));
            let primary_group_id = crate::commands::resolve_verified_primary_group_id(
                &cfg,
                &groups,
                &all_nodes,
                Some(&topology),
            );
            let target_gid = risk_group_id.or_else(|| primary_group_id.clone());
            let group = target_gid
                .as_deref()
                .and_then(|gid| {
                    groups.iter().find(|group| {
                        group.id == gid && !group_is_chain_only(group, &topology, &stored_chain_only)
                    })
                })
                .cloned()
                .ok_or_else(|| "暂无可切换的路线分组".to_string())?;
            let (effective_nodes, _) = effective_nodes_for_group_selection(
                &group,
                &all_nodes,
                &subs,
                &groups,
                chrono::Utc::now(),
            );
            let ids: Vec<String> = effective_nodes.iter().map(|n| n.id.clone()).collect();
            let snaps = db
                .get_probe_snapshots_batch(&ids, group.primary_probe_id.as_deref())
                .map_err(|e| e.to_string())?;
            (group, all_nodes, groups, subs, effective_nodes, snaps, primary_group_id)
        };
        if matches!(
            group.mode,
            catcloud_core::models::MultiGroupMode::LoadBalanceConsistentHash
                | catcloud_core::models::MultiGroupMode::LoadBalanceRoundRobin
        ) {
            return Err(format!(
                "分组「{}」为负载均衡模式，请到「智能多选组」移除异常节点或调整成员",
                group.name
            ));
        }
        let prev_id = group.active_node_id.clone();
        let prev_name = prev_id
            .as_deref()
            .and_then(|id| all_nodes.iter().find(|n| n.id == id))
            .map(|n| n.name.clone());
        let health_pool = state.snapshot_node_health_pool();
        let empty_cooldowns = HashSet::new();
        let next_id = crate::commands::strategy_rank::pick_strictly_clean_group_candidates_with_runtime_and_subs_and_groups(
            &group,
            &effective_nodes,
            &snaps,
            prev_id.as_deref(),
            &empty_cooldowns,
            Some(&health_pool),
            Instant::now(),
            1,
            Some(&subs),
            Some(&all_nodes),
            Some(&all_groups),
            Utc::now(),
        )
        .into_iter()
        .next()
        .ok_or_else(|| "当前分组暂无其他符合纯净度要求的干净备用节点，请先批量测速或切换其他分组".to_string())?;
        let is_primary_route = cfg.route_mode == RouteTargetMode::Group
            && primary_group_id.as_deref() == Some(group.id.as_str());
        let res = if !is_primary_route
            && (group.independent_routing || cfg.route_mode != RouteTargetMode::Group)
        {
            select_group_node_in_place_internal(
                &app,
                &state,
                group.id.clone(),
                next_id,
                Some(true),
                prev_name.clone(),
            )
            .await?
        } else {
            select_group_node_core(
                &app,
                &state,
                group.id.clone(),
                next_id,
                Some(true),
                prev_name.clone(),
                None,
                None,
                false,
                SwitchOriginIntent::Manual,
            )
            .await?
        };
        mark_account_guard_status_switched_clean(
            &app,
            &state,
            Some(&group.id),
            Some(&group.name),
            is_primary_route,
            prev_name,
            &res.active_node_id,
            &res.active_node_name,
            res.closed_connections,
        );
        state.wake_account_guard();
        return Ok(res);
    }

    let (all_nodes, nodes, snaps) = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        let all_nodes = db.list_nodes().map_err(|e| e.to_string())?;
        if all_nodes.is_empty() {
            return Err("暂无可用节点，请先导入订阅".to_string());
        }
        let subs = db.list_subscriptions().map_err(|e| e.to_string())?;
        let groups = db.list_multi_groups().map_err(|e| e.to_string())?;
        let nodes = effective_nodes_for_single_selection(
            &all_nodes,
            &subs,
            &groups,
            chrono::Utc::now(),
        );
        let ids: Vec<String> = nodes.iter().map(|n| n.id.clone()).collect();
        let snaps = db
            .get_probe_snapshots_batch(&ids, None)
            .map_err(|e| e.to_string())?;
        (all_nodes, nodes, snaps)
    };
    let prev_id = cfg.active_single_node_id.clone();
    let prev_name = prev_id
        .as_deref()
        .and_then(|id| all_nodes.iter().find(|n| n.id == id))
        .map(|n| n.name.clone());
    let health_pool = state.snapshot_node_health_pool();
    let now = Instant::now();
    let candidates = rank_switch_to_clean_single_candidates(
        &nodes,
        &snaps,
        prev_id.as_deref(),
        &health_pool,
        now,
    );

    let Some(next) = candidates.first().copied() else {
        return Err("暂无其他已验证干净的备用节点，请先在「节点与测速」刷新节点状态".to_string());
    };
    let next_snap = snaps.get(&next.id);
    let next_id = next.id.clone();
    let next_name = next.name.clone();
    let next_region = next.region_code.clone();
    let latency_ms = state.resolve_node_latency_ms(&next_id, next_snap);
    let up_mbps = next_snap.and_then(|s| s.up_mbps);

    let (_dto, closed_connections) =
        select_single_node_with_closed(&app, &state, next_id.clone(), false).await?;
    mark_account_guard_status_switched_clean(
        &app,
        &state,
        None,
        None,
        true,
        prev_name,
        &next_id,
        &next_name,
        closed_connections,
    );
    state.wake_account_guard();
    Ok(SwitchResultDto {
        group_id: SINGLE_NODE_GROUP_NAME.to_string(),
        previous_node_id: prev_id,
        active_node_id: next_id,
        active_node_name: next_name,
        active_node_region: next_region,
        latency_ms,
        up_mbps,
        closed_connections,
    })
}


/// Select group IDs eligible for post-probe auto-reconciliation and switch toast emission.
/// - Never selects any group while `cfg.route_mode != RouteTargetMode::Group` (Single-node mode).
/// - When `compiled_group_ids` is provided (running core), filters out groups that were pruned
///   from the active compiled Mihomo configuration.
pub(in crate::commands) fn select_reconcilable_active_group_ids(
    cfg: &AppConfig,
    groups: &[MultiGroup],
    compiled_group_ids: Option<&HashSet<String>>,
) -> Vec<String> {
    select_reconcilable_active_group_ids_with_topology(cfg, groups, compiled_group_ids, None)
}

pub(in crate::commands) fn select_reconcilable_active_group_ids_with_topology(
    cfg: &AppConfig,
    groups: &[MultiGroup],
    compiled_group_ids: Option<&HashSet<String>>,
    topology: Option<&CompiledRoutingTopology>,
) -> Vec<String> {
    let is_chain_only = |group: &MultiGroup| {
        topology.is_some_and(|topology| topology.chain_only_group_ids.contains(group.id.trim()))
    };
    let is_compiled = |group: &MultiGroup| {
        compiled_group_ids.is_none_or(|ids| ids.contains(group.id.trim()))
    };
    let mut ids: Vec<String> = groups
        .iter()
        .filter(|group| {
            is_chain_only(group)
                && is_compiled(group)
                && topology.is_some_and(|topology| {
                    topology.select_group_ids.contains(group.id.trim())
                        && chain_switch::has_live_dependents(topology, group.id.trim())
                })
        })
        .map(|group| group.id.clone())
        .collect();
    if cfg.route_mode != RouteTargetMode::Group {
        return ids;
    }
    let active_gid = cfg
        .active_group_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|aid| groups.iter().find(|g| g.id == aid && !is_chain_only(g)))
        .map(|group| group.id.as_str());

    for g in groups {
        let is_primary = active_gid == Some(g.id.as_str());
        let is_strategy_mode = matches!(
            g.mode,
            MultiGroupMode::StickyBest | MultiGroupMode::ConditionalPool
        );
        if !(is_primary || (g.independent_routing && is_strategy_mode)) {
            continue;
        }
        if !is_compiled(g) {
            continue;
        }
        if !ids.iter().any(|existing| existing == &g.id) {
            ids.push(g.id.clone());
        }
    }
    ids
}


/// Reconcile a single multi-group against current membership, hard gates, and probe snapshots.
/// Persists any `active_node_id` update to SQLite, optionally hot-switches Mihomo & closes stale
/// connections when `sync_live_core` is true, and optionally emits `catcloud://strategy-switch`.
pub async fn reconcile_group_best_node_internal(
    app: &AppHandle,
    state: &AppState,
    group_id: &str,
    sync_live_core: bool,
    emit_notification: bool,
) -> Result<Option<SwitchResultDto>, String> {
    let _cfg_guard = state.config_transition_lock.lock().await;
    let sync_live_core = sync_live_core || state.adapter.has_live_controller().await;
    reconcile_group_best_node_locked(
        app,
        state,
        group_id,
        sync_live_core,
        emit_notification,
        None,
        None,
        false,
        SwitchOriginIntent::Manual,
    )
    .await
}

/// Subscription/broken-chain guard variant of [`reconcile_group_best_node_internal`]:
/// uses an explicit human-readable `reason_zh` (preventing misleading "disabled/removed" toast text
/// and duplicate log entries) and allows rotating an unavailable active front inside a shared
/// `select` relay pool onto a healthy backup front.
pub async fn reconcile_group_best_node_for_subscription_guard_internal(
    app: &AppHandle,
    state: &AppState,
    group_id: &str,
    reason_zh: &str,
    emit_notification: bool,
) -> Result<Option<SwitchResultDto>, String> {
    let _cfg_guard = state.config_transition_lock.lock().await;
    let sync_live_core = state.adapter.has_live_controller().await;
    reconcile_group_best_node_locked(
        app,
        state,
        group_id,
        sync_live_core,
        emit_notification,
        None,
        Some(reason_zh),
        true,
        SwitchOriginIntent::AutoFailover,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn reconcile_group_best_node_locked(
    app: &AppHandle,
    state: &AppState,
    group_id: &str,
    sync_live_core: bool,
    emit_notification: bool,
    close_old: Option<bool>,
    reason_override: Option<&str>,
    allow_unavailable_shared_front: bool,
    origin_intent: SwitchOriginIntent,
) -> Result<Option<SwitchResultDto>, String> {
    let live = sync_live_core && state.adapter.has_live_controller().await;
    let (_, topology) = state.routing_snapshot();
    if live
        && (!topology.select_group_ids.contains(group_id)
            || (!allow_unavailable_shared_front
                && topology
                    .chain_group_dependents
                    .get(group_id)
                    .is_some_and(|ids| ids.len() > 1)))
    {
        return Ok(None);
    }
    let cfg = state.snapshot_config();
    let health_pool = state.snapshot_node_health_pool();
    let now = Instant::now();
    let (group_name, decision, result) = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        let Some(mut group) = db
            .get_multi_group(group_id)
            .map_err(|e| e.to_string())?
        else {
            return Ok(None);
        };
        if validate_group_switch_origin_mode(&group.mode, origin_intent).is_err() {
            return Ok(None);
        }
        let mut nodes = db.list_nodes().map_err(|e| e.to_string())?;
        let all_nodes = nodes.clone();
        let groups = db.list_multi_groups().map_err(|e| e.to_string())?;
        let subs = db.list_subscriptions().unwrap_or_default();
        let now_utc = chrono::Utc::now();
        let stored_chain_only =
            catcloud_core::storage::Storage::chain_only_group_ids(&groups, &nodes, Some(&cfg));
        let chain_only = group_is_chain_only(&group, &topology, &stored_chain_only);
        // Compute subscription/chain exclusions on the FULL node set before retaining group members
        // so cross-group chain upstreams are never misclassified as missing.
        let (mut effective_nodes, _) = effective_nodes_for_group_selection(
            &group,
            &nodes,
            &subs,
            &groups,
            now_utc,
        );
        if live {
            if chain_only && !chain_switch::has_live_dependents(&topology, group_id) {
                return Ok(None);
            }
            nodes.retain(|node| chain_switch::has_effective_member(&topology, group_id, &node.id));
            effective_nodes
                .retain(|node| chain_switch::has_effective_member(&topology, group_id, &node.id));
        } else if chain_only {
            nodes.retain(|node| group.member_node_ids.contains(&node.id));
            effective_nodes.retain(|node| group.member_node_ids.contains(&node.id));
        }
        let node_ids: Vec<String> = nodes.iter().map(|n| n.id.clone()).collect();
        let snaps = db
            .get_probe_snapshots_batch(&node_ids, group.primary_probe_id.as_deref())
            .map_err(|e| e.to_string())?;

        let prev_active = group.active_node_id.clone();
        let decision = reconcile_group_best_node_in_memory_with_runtime_and_subs_and_groups(
            &mut group,
            &effective_nodes,
            &snaps,
            Some(&health_pool),
            now,
            Some(&subs),
            Some(&all_nodes),
            Some(&groups),
            now_utc,
        );
        if !live && group.active_node_id != prev_active {
            let full_nodes = db.list_nodes().map_err(|e| e.to_string())?;
            validate_group_chain_safety(&full_nodes, &groups, &group)?;
            db.update_multi_group_runtime(
                group_id,
                group.active_node_id.as_deref(),
                &group.state,
                group.escalated_since.as_deref(),
            )
            .map_err(|e| e.to_string())?;
        }

        let Some(dec) = decision else {
            return Ok(None);
        };
        let target_region = nodes
            .iter()
            .find(|n| n.id == dec.to_node_id)
            .map(|n| n.region_code.clone())
            .unwrap_or_else(|| "--".to_string());
        let snap = snaps.get(&dec.to_node_id);
        let result = SwitchResultDto {
            group_id: group_id.to_owned(),
            previous_node_id: dec.from_node_id.clone(),
            active_node_id: dec.to_node_id.clone(),
            active_node_name: dec.to_node_name.clone(),
            active_node_region: target_region,
            latency_ms: resolve_node_latency_ms_with_pool(&health_pool, &dec.to_node_id, snap, now),
            up_mbps: snap.and_then(|sample| sample.up_mbps),
            closed_connections: 0,
        };
        (group.name, dec, result)
    };

    let result = if live {
        select_group_node_locked(
            app,
            state,
            group_id.to_owned(),
            decision.to_node_id.clone(),
            close_old,
            Some(decision.from_node_name.clone()),
            Some(false),
            Some(decision.from_node_id.as_deref()),
            false,
            None,
            origin_intent,
            None,
        )
        .await?
    } else {
        match origin_intent {
            SwitchOriginIntent::Manual => {
                state.record_group_manual_selection(group_id, &decision.to_node_id);
                state.clear_group_auto_switch_into(group_id);
            }
            SwitchOriginIntent::AutoFailover => {
                state.record_group_auto_failover_node(group_id, &decision.to_node_id);
                state.record_group_auto_switch_into(group_id, &decision.to_node_id);
            }
            SwitchOriginIntent::AutoReturnManual => {
                state.record_group_manual_selection(group_id, &decision.to_node_id);
                state.record_group_auto_switch_into(group_id, &decision.to_node_id);
            }
        }
        result
    };
    let closed_connections = result.closed_connections;

    state.record_group_auto_switch(group_id);
    let display_reason = reason_override.unwrap_or(decision.reason.as_str());
    if reason_override.is_some() {
        state.log_app_event(
            "info",
            "订阅守护",
            &format!(
                "分组「{}」原节点「{}」{}，已优雅切至健康候选「{}」（断开旧连接 {} 条；原节点保留在组内，额度恢复后将自动回归）",
                group_name,
                decision.from_node_name,
                display_reason,
                decision.to_node_name,
                closed_connections
            ),
        );
    } else {
        state.log_app_event(
            "info",
            "策略择优",
            &format!(
                "分组「{}」自动择优切换：{} -> {}（{}，断开旧连接 {} 条）",
                group_name,
                decision.from_node_name,
                decision.to_node_name,
                display_reason,
                closed_connections
            ),
        );
    }

    if emit_notification && live {
        let _ = app.emit(
            EVENT_STRATEGY_SWITCH,
            serde_json::json!({
                "group_name": group_name,
                "from_node": decision.from_node_name,
                "to_node": decision.to_node_name,
                "reason": display_reason,
            }),
        );
    }
    if !live {
        emit_groups_updated(app);
    }
    Ok(Some(result))
}


#[tauri::command]
pub async fn switch_next_best_node(
    app: AppHandle,
    state: State<'_, AppState>,
    group_id: String,
) -> Result<SwitchResultDto, String> {
    switch_next_best_internal(&app, &state, group_id).await
}


pub(in crate::commands) fn should_activate_group_on_node_select(
    explicit: Option<bool>,
    group_independent_routing: bool,
    group_id: &str,
    current_route_mode: RouteTargetMode,
    current_active_group_id: Option<&str>,
) -> bool {
    if let Some(flag) = explicit {
        return flag;
    }
    if group_independent_routing {
        return current_route_mode == RouteTargetMode::Group
            && current_active_group_id
                .map(str::trim)
                .is_some_and(|active| !active.is_empty() && active == group_id);
    }
    true
}

fn should_activate_group_on_node_select_with_role(
    chain_only: bool,
    explicit: Option<bool>,
    group_independent_routing: bool,
    group_id: &str,
    current_route_mode: RouteTargetMode,
    current_active_group_id: Option<&str>,
) -> bool {
    !chain_only
        && should_activate_group_on_node_select(
            explicit, group_independent_routing, group_id, current_route_mode, current_active_group_id,
        )
}


#[tauri::command]
pub async fn select_group_node(
    app: AppHandle,
    state: State<'_, AppState>,
    group_id: String,
    node_id: String,
    close_old: Option<bool>,
    activate_group: Option<bool>,
) -> Result<SwitchResultDto, String> {
    select_group_node_core(
        &app,
        &state,
        group_id,
        node_id,
        close_old,
        None,
        activate_group,
        None,
        true,
        SwitchOriginIntent::Manual,
    )
    .await
}


#[tauri::command]
pub async fn set_active_group(
    app: AppHandle,
    state: State<'_, AppState>,
    group_id: String,
) -> Result<CoreRuntimeInfoDto, String> {
    let _switching_guard = SwitchingActiveGuard::enter(&app, &state);
    let trimmed = group_id.trim().to_string();
    if trimmed.is_empty() {
        return Err("路线分组标识不能为空".to_string());
    }
    let _cfg_guard = state.config_transition_lock.lock().await;
    let prev_cfg = state.snapshot_config();
    let (_, topology) = state.routing_snapshot();
    let was_single = prev_cfg.route_mode == RouteTargetMode::Single;
    let group_changed = prev_cfg.active_group_id.as_deref() != Some(trimmed.as_str());
    let changed = was_single || group_changed;
    let group_name = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        let Some(group) = db
            .get_multi_group(&trimmed)
            .map_err(|e| e.to_string())?
        else {
            return Err(format!("未找到指定路线分组（{trimmed}）"));
        };
        let groups = db.list_multi_groups().map_err(|e| e.to_string())?;
        let nodes = db.list_nodes().map_err(|e| e.to_string())?;
        let stored_chain_only =
            catcloud_core::storage::Storage::chain_only_group_ids(&groups, &nodes, Some(&prev_cfg));
        if group_is_chain_only(&group, &topology, &stored_chain_only) {
            return Err("前置分组不能设为主路由，请选择业务分组".to_string());
        }
        topology.group_names.get(&trimmed).cloned()
            .unwrap_or_else(|| resolve_compiled_group_name(&group))
    };

    // Sanitize ghost active_node_id and auto-pick best healthy candidate before activating group.
    let reconciled = if chain_switch::has_live_dependents(&topology, &trimmed) {
        None
    } else {
        reconcile_group_best_node_locked(
            &app,
            &state,
            &trimmed,
            !changed,
            false,
            Some(false),
            None,
            false,
            SwitchOriginIntent::Manual,
        )
        .await?
    };

    let (prev_main_route, target_active_node_id) = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        let prev_route = changed
            .then(|| snapshot_prev_main_route(&prev_cfg, &db, &topology))
            .flatten();
        let next_active_id = reconciled
            .as_ref()
            .map(|sw| sw.active_node_id.clone())
            .or_else(|| {
                db.get_multi_group(&trimmed)
                    .ok()
                    .flatten()
                    .and_then(|g| g.active_node_id)
            });
        (prev_route, next_active_id)
    };

    let mut cfg = (*prev_cfg).clone();
    cfg.route_mode = RouteTargetMode::Group;
    cfg.active_group_id = Some(trimmed);
    state
        .persist_non_preaccel_config(&cfg)
        .map_err(|e| e.to_string())?;
    let mut closed_connections = 0usize;
    if changed {
        if let Some(outcome) = trigger_reload_if_running(&app, &state, was_single).await {
            if outcome.rejected {
                let _ = state.persist_non_preaccel_config(&prev_cfg);
                sync_tray_and_window_side_effects(&app, &state, &prev_cfg);
                let detail = outcome
                    .error
                    .as_deref()
                    .map(format_mihomo_error_for_user)
                    .unwrap_or_else(|| "未知原因".to_string());
                return Err(format!("切换活跃路线分组失败，核心配置重载未通过：{detail}"));
            }
        }
        if state.adapter.has_live_controller().await {
            if let Some((ref old_group, ref old_node)) = prev_main_route.as_ref().and_then(|prev| {
                resolve_prev_main_route_close_spec(
                    prev,
                    RouteTargetMode::Group,
                    &group_name,
                    target_active_node_id.as_deref(),
                )
            }) {
                state.suppress_planned_closes();
                if let Ok(closed) = state
                    .adapter
                    .close_connections_for_group_or_node(
                        Some(old_group.as_str()),
                        old_node.as_deref(),
                    )
                    .await
                {
                    closed_connections = closed;
                }
            }
        }
    }
    if changed {
        state.log_app_event(
            "info",
            "路线组",
            &format!("已切换活跃路线分组至「{group_name}」（断开旧连接 {closed_connections} 条）"),
        );
    }
    sync_tray_and_window_side_effects(&app, &state, &cfg);
    if changed || reconciled.is_some() {
        emit_groups_updated(&app);
        state.wake_account_guard();
    }
    build_runtime_info_dto(&state)
}


#[tauri::command]
pub async fn select_single_node(
    app: AppHandle,
    state: State<'_, AppState>,
    node_id: String,
) -> Result<CoreRuntimeInfoDto, String> {
    select_single_node_internal(&app, &state, node_id).await
}


#[tauri::command]
pub fn list_multi_groups(state: State<'_, AppState>) -> Result<Vec<MultiGroup>, String> {
    let health_pool = state.snapshot_node_health_pool();
    let now = Instant::now();
    let db = state.storage.lock().map_err(|e| e.to_string())?;
    let mut groups = db.list_multi_groups().map_err(|e| e.to_string())?;
    if let Ok(nodes) = db.list_nodes() {
        let subs = db.list_subscriptions().unwrap_or_default();
        let all_groups_snap = groups.clone();
        let now_utc = chrono::Utc::now();
        let node_ids: Vec<String> = nodes.iter().map(|n| n.id.clone()).collect();
        for g in &mut groups {
            let needs_sanitize = match g.active_node_id.as_deref() {
                Some(aid) => !is_valid_group_member(g, aid, &nodes),
                None => !g.member_node_ids.is_empty(),
            };
            if needs_sanitize {
                let (effective_nodes, _) = effective_nodes_for_group_selection(
                    g,
                    &nodes,
                    &subs,
                    &all_groups_snap,
                    now_utc,
                );
                let snaps = db
                    .get_probe_snapshots_batch(&node_ids, g.primary_probe_id.as_deref())
                    .unwrap_or_default();
                let _ = sanitize_group_active_node_with_runtime_and_subs_and_groups(
                    g,
                    &effective_nodes,
                    &snaps,
                    Some(&health_pool),
                    now,
                    Some(&subs),
                    Some(&nodes),
                    Some(&all_groups_snap),
                    now_utc,
                );
            }
        }
    }
    Ok(groups)
}


#[tauri::command]
pub async fn upsert_multi_group(
    app: AppHandle,
    state: State<'_, AppState>,
    mut group: MultiGroup,
) -> Result<MultiGroup, String> {
    if group.id.trim().is_empty() {
        group.id = format!("grp-{}", uuid::Uuid::new_v4().simple());
    }
    catcloud_core::strategy::formula::validate_formula(&group.formula_expr)
        .map_err(|e| format!("分组排序公式无效：{e}"))?;
    group.hard_gates = group
        .hard_gates
        .into_iter()
        .map(|g| g.trim().to_string())
        .filter(|g| !g.is_empty())
        .collect();
    validate_group_hard_gates(&group.hard_gates)?;
    let _cfg_guard = state.config_transition_lock.lock().await;
    let (_, prev_topology) = state.routing_snapshot();
    let (prev_group, prev_active_id, prev_active_name, next_active_name) = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        let existing_group = db.get_multi_group(&group.id).map_err(|e| e.to_string())?;
        let all_groups = db.list_multi_groups().map_err(|e| e.to_string())?;
        let existing_prev = existing_group
            .as_ref()
            .and_then(|g| g.active_node_id.clone())
            .or_else(|| group.active_node_id.clone());
        let nodes = db.list_nodes().map_err(|e| e.to_string())?;
        let node_ids: Vec<String> = nodes.iter().map(|n| n.id.clone()).collect();
        let snaps = db
            .get_probe_snapshots_batch(&node_ids, group.primary_probe_id.as_deref())
            .unwrap_or_default();
        let prev_name = existing_prev
            .as_deref()
            .and_then(|id| nodes.iter().find(|n| n.id == id))
            .map(|n| n.name.clone());

        group.normalize_fallback_members();
        let mut eval_groups = all_groups.clone();
        if let Some(slot) = eval_groups.iter_mut().find(|g| g.id == group.id) {
            *slot = group.clone();
        } else {
            eval_groups.push(group.clone());
        }

        // Sanitize ghost active_node_id and re-pick best healthy candidate if current violates
        // updated hard gates/membership while preserving healthy in-group selection.
        let subs = db.list_subscriptions().unwrap_or_default();
        let now_utc = chrono::Utc::now();
        let (effective_nodes, _) = effective_nodes_for_group_selection(
            &group,
            &nodes,
            &subs,
            &eval_groups,
            now_utc,
        );
        let health_pool = state.snapshot_node_health_pool();
        let now = Instant::now();
        let _ = sanitize_group_active_node_with_runtime_and_subs_and_groups(
            &mut group,
            &effective_nodes,
            &snaps,
            Some(&health_pool),
            now,
            Some(&subs),
            Some(&nodes),
            Some(&eval_groups),
            now_utc,
        );
        let reconcile_decision = reconcile_group_best_node_in_memory_with_runtime_and_subs_and_groups(
            &mut group,
            &effective_nodes,
            &snaps,
            Some(&health_pool),
            now,
            Some(&subs),
            Some(&nodes),
            Some(&eval_groups),
            now_utc,
        );

        // Guard upstream chain relay groups against becoming empty, losing static enabled
        // members, or forming direct/indirect cycles with landing nodes inside the same savepoint.
        db.upsert_multi_group_checked_with_backfill_scope(&group, None)
            .map_err(|e| e.to_string())?;

        let next_name = group
            .active_node_id
            .as_deref()
            .and_then(|id| nodes.iter().find(|n| n.id == id))
            .map(|n| n.name.clone());
        if group.active_node_id != existing_prev {
            let from_label = prev_name.as_deref().unwrap_or("未选");
            let to_label = next_name.as_deref().unwrap_or("未选");
            let reason = reconcile_decision
                .as_ref()
                .map(|d| d.reason.as_str())
                .unwrap_or("保存分组后按组策略重选");
            state.log_app_event(
                "info",
                "节点切换",
                &format!(
                    "分组「{}」更新配置后切换节点：{} -> {}（原因：{}）",
                    group.name, from_label, to_label, reason
                ),
            );
        }
        (existing_group, existing_prev, prev_name, next_name)
    };
    let prev_cfg_before_rename = state.snapshot_config();
    let mut cfg_rules_cascaded = false;
    if let Some(ref old_g) = prev_group {
        if old_g.name.trim() != group.name.trim() {
            let mut next_cfg = (*prev_cfg_before_rename).clone();
            let touched = catcloud_core::core_adapter::cascade_group_name_change_in_global_rules(
                &mut next_cfg,
                &old_g.name,
                Some(&group.name),
            );
            if touched > 0 {
                if let Err(err) = state.persist_non_preaccel_config(&next_cfg) {
                    if let Ok(db) = state.storage.lock() {
                        rollback_upsert_multi_group_in_storage(
                            &db,
                            &group.id,
                            prev_group.as_ref(),
                        );
                    }
                    return Err(err.to_string());
                }
                cfg_rules_cascaded = true;
            }
        }
    }
    if let Some(outcome) = trigger_reload_if_running(&app, &state, false).await {
        if outcome.rejected || (!outcome.applied && outcome.error.is_some()) {
            if let Ok(db) = state.storage.lock() {
                rollback_upsert_multi_group_in_storage(&db, &group.id, prev_group.as_ref());
            }
            if cfg_rules_cascaded {
                let _ = state.persist_non_preaccel_config(&prev_cfg_before_rename);
            }
            let cfg = state.snapshot_config();
            sync_tray_and_window_side_effects(&app, &state, &cfg);
            let detail = outcome
                .error
                .as_deref()
                .map(format_mihomo_error_for_user)
                .unwrap_or_else(|| "未知原因".to_string());
            return Err(format!(
                "保存路线分组「{}」失败，核心配置重载未通过：{detail}",
                group.name
            ));
        }
    }
    if group.active_node_id != prev_active_id {
        if let Some(ref nid) = group.active_node_id {
            state.record_group_manual_selection(&group.id, nid);
        } else {
            state.clear_group_selection_origin(&group.id);
        }
        state.clear_group_auto_switch_into(&group.id);
    }
    let (_, topology) = state.routing_snapshot();
    if group.active_node_id != prev_active_id
        && !chain_switch::has_live_dependents(&prev_topology, group.id.trim())
        && !chain_switch::has_live_dependents(&topology, group.id.trim())
        && !topology.chain_only_group_ids.contains(group.id.trim())
        && state.adapter.has_live_controller().await
    {
        let compiled_group_name = topology
            .group_names
            .get(group.id.trim())
            .cloned()
            .unwrap_or_else(|| resolve_compiled_group_name(&group));
        let prev_compiled_group_name = prev_topology
            .group_names
            .get(group.id.trim())
            .cloned()
            .or_else(|| prev_group.as_ref().map(resolve_compiled_group_name));
        if let Some(ref next_id) = group.active_node_id {
            let fallback = next_active_name.as_deref().unwrap_or(next_id.as_str());
            let target_proxy = state.resolve_compiled_proxy_name(next_id, fallback);
            if state
                .adapter
                .select_group_proxy(&compiled_group_name, &target_proxy)
                .await
                .is_ok()
            {
                state.bump_route_selection();
            }
        }
        if matches!(group.switch_mode, SwitchMode::ForceCloseOld)
            || prev_active_id
                .as_deref()
                .is_some_and(|pid| !group.member_node_ids.iter().any(|m| m == pid))
        {
            state.suppress_planned_closes();
            let prev_compiled = prev_active_id.as_deref().map(|pid| {
                let fb = prev_active_name.as_deref().unwrap_or("");
                state.resolve_compiled_proxy_name(pid, fb)
            });
            let prev_target = prev_compiled
                .as_deref()
                .filter(|s| !s.is_empty())
                .or(prev_active_name.as_deref());
            let _ = state
                .adapter
                .close_connections_for_group_or_node(Some(&compiled_group_name), prev_target)
                .await;
            if let Some(ref old_compiled_name) = prev_compiled_group_name
                && old_compiled_name != &compiled_group_name
            {
                let _ = state
                    .adapter
                    .close_connections_for_group_or_node(Some(old_compiled_name), prev_target)
                    .await;
            }
        }
    }
    let cfg = state.snapshot_config();
    sync_tray_and_window_side_effects(&app, &state, &cfg);
    emit_groups_updated(&app);
    state.wake_account_guard();
    Ok(group)
}


fn rollback_upsert_multi_group_in_storage(
    db: &catcloud_core::storage::Storage,
    group_id: &str,
    prev_group: Option<&MultiGroup>,
) {
    match prev_group {
        Some(old_group) => {
            if let Err(rb_err) =
                db.upsert_multi_group_checked_with_backfill_scope(old_group, Some(&HashSet::new()))
            {
                tracing::warn!(
                    group_id = %old_group.id,
                    error = %rb_err,
                    "保存分组失败后补偿回滚旧快照未通过图安全校验，已保留较新合法配置"
                );
            }
        }
        None => {
            let _ = db.delete_multi_group(group_id);
        }
    }
}

fn rollback_delete_multi_group_in_storage(
    db: &catcloud_core::storage::Storage,
    group_id: &str,
    prev_group: Option<&MultiGroup>,
    affected_chain_snapshots: &[ChainDialerRollbackSnapshot],
    affected_fallback_group_ids: &[String],
) {
    if let Err(rb_err) = db.rollback_delete_multi_group_checked(
        group_id,
        prev_group,
        affected_chain_snapshots,
        affected_fallback_group_ids,
    ) {
        tracing::warn!(
            group_id = %group_id,
            error = %rb_err,
            "删除分组失败后原子补偿回滚未通过终态图安全校验，已保留当前合法配置"
        );
    }
}

#[tauri::command]
pub async fn delete_multi_group(
    app: AppHandle,
    state: State<'_, AppState>,
    group_id: String,
) -> Result<bool, String> {
    let _cfg_guard = state.config_transition_lock.lock().await;
    let prev_cfg = state.snapshot_config();
    let (_, topology) = state.routing_snapshot();
    let (
        prev_group,
        affected_chain_snapshots,
        affected_fallback_group_ids,
        deleted,
        next_fallback_group_id,
    ) = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        let prev_group = db.get_multi_group(&group_id).map_err(|e| e.to_string())?;
        let affected_fallback_group_ids: Vec<String> = db
            .list_multi_groups()
            .map_err(|e| e.to_string())?
            .into_iter()
            .filter(|g| {
                g.id != group_id && g.fallback_pool_id.as_deref() == Some(group_id.as_str())
            })
            .map(|g| g.id)
            .collect();
        let (deleted, affected_chain_snapshots) = db
            .delete_multi_group_with_rollback_snapshots(&group_id)
            .map_err(|e| e.to_string())?;
        let next_id = if deleted && prev_cfg.active_group_id.as_deref() == Some(group_id.as_str()) {
            db.list_multi_groups().ok().zip(db.list_nodes().ok()).and_then(|(groups, nodes)| {
                let stored_chain_only = catcloud_core::storage::Storage::chain_only_group_ids(
                    &groups, &nodes, Some(&prev_cfg),
                );
                groups.into_iter()
                    .find(|group| !group_is_chain_only(group, &topology, &stored_chain_only))
                    .map(|group| group.id)
            })
        } else {
            None
        };
        (
            prev_group,
            affected_chain_snapshots,
            affected_fallback_group_ids,
            deleted,
            next_id,
        )
    };
    if deleted {
        let mut cfg = (*prev_cfg).clone();
        let active_changed = cfg.active_group_id.as_deref() == Some(group_id.as_str());
        if active_changed {
            cfg.active_group_id = next_fallback_group_id;
        }
        let cascaded_rules = prev_group.as_ref().map_or(0, |old_g| {
            catcloud_core::core_adapter::cascade_group_name_change_in_global_rules(
                &mut cfg,
                &old_g.name,
                None,
            )
        });
        let cfg_mutated = active_changed || cascaded_rules > 0;
        if cfg_mutated {
            if let Err(err) = state.persist_non_preaccel_config(&cfg) {
                if let Ok(db) = state.storage.lock() {
                    rollback_delete_multi_group_in_storage(
                        &db,
                        &group_id,
                        prev_group.as_ref(),
                        &affected_chain_snapshots,
                        &affected_fallback_group_ids,
                    );
                }
                return Err(err.to_string());
            }
        }
        if let Some(outcome) = trigger_reload_if_running(&app, &state, false).await {
            if outcome.rejected || (!outcome.applied && outcome.error.is_some()) {
                if let Ok(db) = state.storage.lock() {
                    rollback_delete_multi_group_in_storage(
                        &db,
                        &group_id,
                        prev_group.as_ref(),
                        &affected_chain_snapshots,
                        &affected_fallback_group_ids,
                    );
                }
                if cfg_mutated {
                    let _ = state.persist_non_preaccel_config(&prev_cfg);
                }
                sync_tray_and_window_side_effects(&app, &state, &prev_cfg);
                let detail = outcome
                    .error
                    .as_deref()
                    .map(format_mihomo_error_for_user)
                    .unwrap_or_else(|| "未知原因".to_string());
                return Err(format!("删除路线分组失败，核心配置重载未通过：{detail}"));
            }
        }
        if let Ok(mut pool) = state.node_health_pool.write() {
            pool.remove_group_cursor(&group_id);
        }
        state.clear_group_selection_origin(&group_id);
        state.clear_group_auto_switch_into(&group_id);
        let latest_cfg = state.snapshot_config();
        emit_config_updated(&app, &latest_cfg);
        emit_groups_updated(&app);
        if !affected_chain_snapshots.is_empty() {
            emit_nodes_updated(&app);
        }
        sync_tray_and_window_side_effects(&app, &state, &latest_cfg);
    }
    Ok(deleted)
}


/// Return `true` when any enabled proxy node references `group_id` as its upstream
/// `ChainDialerTarget::Group` relay (or legacy `raw_config["dialer-proxy"]` / `dialer_proxy`
/// matching `group_id`).
#[cfg_attr(not(test), allow(dead_code))]
pub(in crate::commands) fn is_group_referenced_as_chain_relay(
    group_id: &str,
    nodes: &[ProxyNode],
) -> bool {
    is_group_referenced_as_chain_relay_with_name(group_id, None, nodes)
}

/// Return `true` when any enabled proxy node references `group` as its upstream chain relay,
/// matching either structured `ChainDialerTarget::Group { group_id }` or legacy
/// `raw_config["dialer-proxy"]` / `dialer_proxy` against the group's canonical route name
/// (`group.name.trim()` when non-empty, otherwise `group.id.trim()`).
pub(in crate::commands) fn is_group_referenced_as_chain_relay_for_group(
    group: &MultiGroup,
    nodes: &[ProxyNode],
) -> bool {
    is_group_referenced_as_chain_relay_with_name(&group.id, Some(&group.name), nodes)
}

fn is_group_referenced_as_chain_relay_with_name(
    group_id: &str,
    group_name: Option<&str>,
    nodes: &[ProxyNode],
) -> bool {
    let trimmed = group_id.trim();
    if trimmed.is_empty() {
        return false;
    }
    let canonical_name = group_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(trimmed);
    nodes.iter().any(|n| {
        n.enabled
            && (matches!(
                n.chain_dialer.as_ref(),
                Some(ChainDialerTarget::Group { group_id: gid }) if gid.trim() == trimmed
            ) || n.legacy_raw_dialer_proxy() == Some(canonical_name))
    })
}


/// Determine whether mutating `group`'s member list affects any live running core route.
/// Inactive / idle groups (not the active primary group in Group mode and not carrying
/// `independent_routing`) only persist to SQLite and emit UI/tray updates with zero L2 reloads.
pub(in crate::commands) fn should_reload_core_for_group_member_update(
    cfg: &AppConfig,
    group: &MultiGroup,
) -> bool {
    (cfg.route_mode == RouteTargetMode::Group
        && cfg.active_group_id.as_deref() == Some(group.id.as_str()))
        || group.independent_routing
}


/// Chain-aware reload check for group member edits: in addition to the active primary group or an
/// `independent_routing` group, any group referenced by an enabled node via
/// `ChainDialerTarget::Group` or legacy `raw_config["dialer-proxy"]` MUST trigger a core
/// hot-reload when its members change.
pub(in crate::commands) fn should_reload_core_for_group_member_update_with_chain(
    cfg: &AppConfig,
    group: &MultiGroup,
    nodes: &[ProxyNode],
) -> bool {
    should_reload_core_for_group_member_update(cfg, group)
        || is_group_referenced_as_chain_relay_for_group(group, nodes)
}


#[tauri::command]
pub async fn update_multi_group_members(
    app: AppHandle,
    state: State<'_, AppState>,
    group_id: String,
    member_node_ids: Vec<String>,
) -> Result<MultiGroup, String> {
    let _cfg_guard = state.config_transition_lock.lock().await;
    let (_, prev_topology) = state.routing_snapshot();
    let cfg_before_reload = state.snapshot_config();
    let (
        updated,
        prev_group,
        prev_active_id,
        prev_active_name,
        next_active_name,
        is_running_group,
    ) = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        let mut group = db
            .get_multi_group(&group_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("未找到指定路线分组（{group_id}）"))?;
        let all_groups = db.list_multi_groups().map_err(|e| e.to_string())?;
        let prev_group = group.clone();
        let prev_active = group.active_node_id.clone();
        let nodes = db.list_nodes().map_err(|e| e.to_string())?;
        let node_ids: Vec<String> = nodes.iter().map(|n| n.id.clone()).collect();
        let snaps = db
            .get_probe_snapshots_batch(&node_ids, group.primary_probe_id.as_deref())
            .unwrap_or_default();
        let prev_name = prev_active
            .as_deref()
            .and_then(|id| nodes.iter().find(|n| n.id == id))
            .map(|n| n.name.clone());

        group.member_node_ids = member_node_ids;
        group.normalize_fallback_members();
        let mut eval_groups = all_groups.clone();
        if let Some(slot) = eval_groups.iter_mut().find(|g| g.id == group.id) {
            *slot = group.clone();
        }
        let subs = db.list_subscriptions().unwrap_or_default();
        let now_utc = chrono::Utc::now();
        let (effective_nodes, _) = effective_nodes_for_group_selection(
            &group,
            &nodes,
            &subs,
            &eval_groups,
            now_utc,
        );
        let health_pool = state.snapshot_node_health_pool();
        let now = Instant::now();
        let _ = sanitize_group_active_node_with_runtime_and_subs_and_groups(
            &mut group,
            &effective_nodes,
            &snaps,
            Some(&health_pool),
            now,
            Some(&subs),
            Some(&nodes),
            Some(&eval_groups),
            now_utc,
        );
        let reconcile_decision = reconcile_group_best_node_in_memory_with_runtime_and_subs_and_groups(
            &mut group,
            &effective_nodes,
            &snaps,
            Some(&health_pool),
            now,
            Some(&subs),
            Some(&nodes),
            Some(&eval_groups),
            now_utc,
        );

        // Guard upstream chain relay groups against losing all static enabled members or forming
        // direct/indirect cycles inside the same SQLite savepoint as persisting the group.
        db.upsert_multi_group_checked_with_backfill_scope(&group, None)
            .map_err(|e| e.to_string())?;
        let is_running_group = should_reload_core_for_group_member_update_with_chain(
            &cfg_before_reload,
            &group,
            &nodes,
        );

        let next_name = group
            .active_node_id
            .as_deref()
            .and_then(|id| nodes.iter().find(|n| n.id == id))
            .map(|n| n.name.clone());
        if group.active_node_id != prev_active {
            let from_label = prev_name.as_deref().unwrap_or("未选");
            let to_label = next_name.as_deref().unwrap_or("未选");
            let reason = reconcile_decision
                .as_ref()
                .map(|d| d.reason.as_str())
                .unwrap_or("调整分组成员后按组策略重选");
            state.log_app_event(
                "info",
                "节点切换",
                &format!(
                    "分组「{}」更新成员后切换节点：{} -> {}（原因：{}）",
                    group.name, from_label, to_label, reason
                ),
            );
        }
        (
            group,
            prev_group,
            prev_active,
            prev_name,
            next_name,
            is_running_group,
        )
    };
    let active_changed = updated.active_node_id != prev_active_id;
    let members_changed = updated.member_node_ids != prev_group.member_node_ids;
    if is_running_group && (members_changed || active_changed) {
        // When the active node itself did not change (only idle members added/removed), restrict
        // the reload strictly to non-disruptive L2 (`allow_l3_restart = false`) and never tear down
        // any live connections.
        let reload_outcome = if active_changed {
            trigger_reload_if_running(&app, &state, false).await
        } else {
            trigger_reload_if_running_with_options(&app, &state, false, false).await
        };
        if let Some(outcome) = reload_outcome {
            if outcome.rejected {
                if let Ok(db) = state.storage.lock() {
                    if let Err(rb_err) = db.upsert_multi_group_checked_with_backfill_scope(
                        &prev_group,
                        Some(&HashSet::new()),
                    ) {
                        tracing::warn!(
                            group_id = %prev_group.id,
                            error = %rb_err,
                            "更新分组成员重载被拒后补偿回滚旧快照未通过图安全校验，已保留较新合法配置"
                        );
                    }
                }
                let cfg = state.snapshot_config();
                sync_tray_and_window_side_effects(&app, &state, &cfg);
                let detail = outcome
                    .error
                    .as_deref()
                    .map(format_mihomo_error_for_user)
                    .unwrap_or_else(|| "未知原因".to_string());
                return Err(format!(
                    "更新路线分组「{}」成员失败，核心配置重载未通过：{detail}",
                    updated.name
                ));
            }
        }
        let (_, topology) = state.routing_snapshot();
        if active_changed
            && !chain_switch::has_live_dependents(&prev_topology, updated.id.trim())
            && !chain_switch::has_live_dependents(&topology, updated.id.trim())
            && !topology.chain_only_group_ids.contains(updated.id.trim())
            && state.adapter.has_live_controller().await
        {
            let compiled_group_name = topology
                .group_names
                .get(updated.id.trim())
                .cloned()
                .unwrap_or_else(|| resolve_compiled_group_name(&updated));
            let prev_compiled_group_name = prev_topology
                .group_names
                .get(updated.id.trim())
                .cloned();
            if let Some(ref next_id) = updated.active_node_id {
                let fallback = next_active_name.as_deref().unwrap_or(next_id.as_str());
                let target_proxy = state.resolve_compiled_proxy_name(next_id, fallback);
                if state
                    .adapter
                    .select_group_proxy(&compiled_group_name, &target_proxy)
                    .await
                    .is_ok()
                {
                    state.bump_route_selection();
                }
            }
            state.suppress_planned_closes();
            let prev_compiled = prev_active_id.as_deref().map(|pid| {
                let fb = prev_active_name.as_deref().unwrap_or("");
                state.resolve_compiled_proxy_name(pid, fb)
            });
            let prev_target = prev_compiled
                .as_deref()
                .filter(|s| !s.is_empty())
                .or(prev_active_name.as_deref());
            let _ = state
                .adapter
                .close_connections_for_group_or_node(Some(&compiled_group_name), prev_target)
                .await;
            if let Some(ref old_compiled_name) = prev_compiled_group_name
                && old_compiled_name != &compiled_group_name
            {
                let _ = state
                    .adapter
                    .close_connections_for_group_or_node(Some(old_compiled_name), prev_target)
                    .await;
            }
        }
    }
    if active_changed {
        if let Some(ref nid) = updated.active_node_id {
            state.record_group_manual_selection(&updated.id, nid);
        } else {
            state.clear_group_selection_origin(&updated.id);
        }
        state.clear_group_auto_switch_into(&updated.id);
    }
    let cfg = state.snapshot_config();
    sync_tray_and_window_side_effects(&app, &state, &cfg);
    emit_groups_updated(&app);
    state.wake_account_guard();
    Ok(updated)
}


#[tauri::command]
pub async fn update_group_fallback_members(
    app: AppHandle,
    state: State<'_, AppState>,
    group_id: String,
    fallback_node_ids: Vec<String>,
) -> Result<MultiGroup, String> {
    let trimmed = group_id.trim().to_string();
    if trimmed.is_empty() {
        return Err("路线分组标识不能为空".to_string());
    }
    let _cfg_guard = state.config_transition_lock.lock().await;
    let (_, prev_topology) = state.routing_snapshot();
    let (
        mut updated,
        prev_active_id,
        prev_active_name,
        candidate_primary_id,
        candidate_primary_name,
        declared_has_primaries_on_demote,
    ) = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        let prev_group = db
            .get_multi_group(&trimmed)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("未找到指定路线分组（{trimmed}）"))?;
        let prev_active = prev_group.active_node_id.clone();
        let was_fallback_before = prev_active
            .as_deref()
            .is_some_and(|aid| prev_group.is_fallback_member(aid));

        let group = db
            .update_multi_group_fallback_members(&trimmed, &fallback_node_ids)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("未找到指定路线分组（{trimmed}）"))?;
        let is_fallback_now = group
            .active_node_id
            .as_deref()
            .is_some_and(|aid| group.is_fallback_member(aid));
        let active_newly_demoted = !was_fallback_before
            && is_fallback_now
            && matches!(
                group.mode,
                MultiGroupMode::StickyBest | MultiGroupMode::ConditionalPool
            );
        // Distinguish "group declares primary members (even if all are currently disabled or
        // unhealthy)" from "all members were marked fallback".
        let declared_has_primaries = active_newly_demoted && !group.primary_member_ids().is_empty();

        let mut prev_name: Option<String> = None;
        let mut next_primary_id: Option<String> = None;
        let mut next_primary_name: Option<String> = None;

        if declared_has_primaries {
            let nodes = db.list_nodes().unwrap_or_default();
            let subs = db.list_subscriptions().unwrap_or_default();
            let all_groups = db.list_multi_groups().unwrap_or_default();
            let now_utc = chrono::Utc::now();
            prev_name = prev_active
                .as_deref()
                .and_then(|id| nodes.iter().find(|n| n.id == id))
                .map(|n| n.name.clone());
            if group_has_effective_fallback_split_for_nodes(&group, &nodes) {
                let node_ids: Vec<String> = nodes.iter().map(|n| n.id.clone()).collect();
                let snaps = db
                    .get_probe_snapshots_batch(&node_ids, group.primary_probe_id.as_deref())
                    .unwrap_or_default();
                let (effective_nodes, _) = effective_nodes_for_group_selection(
                    &group,
                    &nodes,
                    &subs,
                    &all_groups,
                    now_utc,
                );
                let health_pool = state.snapshot_node_health_pool();
                let now = Instant::now();
                let mut candidate_group = group.clone();
                let _ = reconcile_group_best_node_in_memory_with_runtime_and_subs_and_groups(
                    &mut candidate_group,
                    &effective_nodes,
                    &snaps,
                    Some(&health_pool),
                    now,
                    Some(&subs),
                    Some(&nodes),
                    Some(&all_groups),
                    now_utc,
                );
                if let Some(new_primary_id) = candidate_group
                    .active_node_id
                    .as_deref()
                    .filter(|nid| {
                        Some(*nid) != prev_active.as_deref()
                            && !candidate_group.is_fallback_member(nid)
                    })
                    .map(ToString::to_string)
                {
                    next_primary_name = nodes
                        .iter()
                        .find(|n| n.id == new_primary_id)
                        .map(|n| n.name.clone());
                    next_primary_id = Some(new_primary_id);
                }
            }
        }
        (
            group,
            prev_active,
            prev_name,
            next_primary_id,
            next_primary_name,
            declared_has_primaries,
        )
    };

    if let Some(new_primary_id) = candidate_primary_id {
        let compiled_group_name = prev_topology
            .group_names
            .get(updated.id.trim())
            .cloned()
            .unwrap_or_else(|| resolve_compiled_group_name(&updated));
        let fallback_label = candidate_primary_name
            .as_deref()
            .unwrap_or(new_primary_id.as_str());
        let target_proxy = state.resolve_compiled_proxy_name(&new_primary_id, fallback_label);
        let live_controller = state.adapter.has_live_controller().await;

        let controller_ok_or_offline = if live_controller {
            match state
                .adapter
                .select_group_proxy(&compiled_group_name, &target_proxy)
                .await
            {
                Ok(()) => true,
                Err(err) => {
                    tracing::warn!(
                        group_id = %updated.id,
                        target = %new_primary_id,
                        error = %err,
                        "现役降保底后控制器热切健康主力失败，保持原活跃节点并转入自动回切观察"
                    );
                    false
                }
            }
        } else {
            true
        };

        let mut runtime_persisted = false;
        if controller_ok_or_offline {
            // Persist ONLY runtime columns via `update_multi_group_runtime` after re-checking
            // that active/fallback/membership preconditions still hold (never overwrite full row
            // against concurrent CLI member edits).
            let persist_res: Result<bool, String> = (|| {
                let db = state.storage.lock().map_err(|e| e.to_string())?;
                let Some(cur) = db.get_multi_group(&updated.id).map_err(|e| e.to_string())? else {
                    return Ok(false);
                };
                let still_matches = cur.active_node_id == prev_active_id
                    && prev_active_id
                        .as_deref()
                        .is_some_and(|aid| cur.is_fallback_member(aid))
                    && cur.member_node_ids.iter().any(|m| m == &new_primary_id)
                    && !cur.is_fallback_member(&new_primary_id);
                if !still_matches {
                    return Ok(false);
                }
                let ok = db
                    .update_multi_group_runtime(
                        &cur.id,
                        Some(&new_primary_id),
                        &cur.state,
                        cur.escalated_since.as_deref(),
                    )
                    .map_err(|e| e.to_string())?;
                if ok {
                    if let Ok(Some(fresh)) = db.get_multi_group(&cur.id) {
                        updated = fresh;
                    } else {
                        updated.active_node_id = Some(new_primary_id.clone());
                    }
                }
                Ok(ok)
            })();
            match persist_res {
                Ok(true) => {
                    runtime_persisted = true;
                }
                Ok(false) | Err(_) => {
                    // Roll back controller selection if live switched yet DB CAS/commit did not apply.
                    if live_controller {
                        if let Some(ref prev_id) = prev_active_id {
                            let prev_fb = prev_active_name.as_deref().unwrap_or(prev_id.as_str());
                            let prev_proxy = state.resolve_compiled_proxy_name(prev_id, prev_fb);
                            let _ = state
                                .adapter
                                .select_group_proxy(&compiled_group_name, &prev_proxy)
                                .await;
                        }
                    }
                }
            }
        }

        if runtime_persisted {
            if live_controller {
                state.bump_route_selection();
                if matches!(updated.switch_mode, SwitchMode::ForceCloseOld) {
                    state.suppress_planned_closes();
                    let prev_compiled = prev_active_id.as_deref().map(|pid| {
                        let fb = prev_active_name.as_deref().unwrap_or("");
                        state.resolve_compiled_proxy_name(pid, fb)
                    });
                    let prev_target = prev_compiled
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .or(prev_active_name.as_deref());
                    let _ = state
                        .adapter
                        .close_connections_for_group_or_node(
                            Some(&compiled_group_name),
                            prev_target,
                        )
                        .await;
                }
            }
            state.record_group_manual_selection(&updated.id, &new_primary_id);
            state.clear_group_auto_switch_into(&updated.id);
            let from_label = prev_active_name
                .as_deref()
                .or(prev_active_id.as_deref())
                .unwrap_or("未选");
            let to_label = candidate_primary_name
                .as_deref()
                .unwrap_or(new_primary_id.as_str());
            let mode_note = if live_controller {
                "实时已切换"
            } else {
                "核心未运行，已保存待启动后生效"
            };
            state.log_app_event(
                "info",
                "路线组",
                &format!(
                    "分组「{}」将当前现役节点降为保底席，已切换至健康主力：{} -> {}（{}，主力 {} 个 / 保底 {} 个）",
                    updated.name,
                    from_label,
                    to_label,
                    mode_note,
                    updated.primary_member_ids().len(),
                    updated.fallback_member_node_ids.len()
                ),
            );
            let cfg = state.snapshot_config();
            sync_tray_and_window_side_effects(&app, &state, &cfg);
        } else {
            if let Some(ref active_id) = updated.active_node_id {
                state.record_group_auto_failover_node(&updated.id, active_id);
            }
            state.log_app_event(
                "warn",
                "路线组",
                &format!(
                    "分组「{}」保底席角色已保存，但实时切换健康主力未完成；暂保持原活跃节点并转入自动回切观察（主力 {} 个 / 保底 {} 个）",
                    updated.name,
                    updated.primary_member_ids().len(),
                    updated.fallback_member_node_ids.len()
                ),
            );
        }
    } else if declared_has_primaries_on_demote {
        if let Some(ref active_id) = updated.active_node_id {
            // Mark as AutoFailover so background maintenance automatically returns to a primary
            // seat once any declared primary becomes enabled and healthy instead of remaining
            // pinned on fallback.
            state.record_group_auto_failover_node(&updated.id, active_id);
        }
        state.log_app_event(
            "info",
            "路线组",
            &format!(
                "分组「{}」将当前现役节点降为保底席，当前暂无可用健康主力；已转入自动保底态（主力恢复或启用后将自动无感回切，主力 {} 个 / 保底 {} 个）",
                updated.name,
                updated.primary_member_ids().len(),
                updated.fallback_member_node_ids.len()
            ),
        );
    } else {
        state.log_app_event(
            "info",
            "路线组",
            &format!(
                "分组「{}」更新组内保底席：主力 {} 个 / 保底 {} 个（无需重载核心，已即时生效）",
                updated.name,
                updated.primary_member_ids().len(),
                updated.fallback_member_node_ids.len()
            ),
        );
    }
    emit_groups_updated(&app);
    Ok(updated)
}


#[tauri::command]
pub fn validate_formula_expr(expr: String) -> Result<bool, String> {
    catcloud_core::strategy::formula::validate_formula(&expr)
        .map(|_| true)
        .map_err(|e| e.to_string())
}


#[tauri::command]
pub fn evaluate_multi_group(
    state: State<'_, AppState>,
    group_id: String,
) -> Result<catcloud_core::strategy::evaluator::GroupEvaluationReport, String> {
    let db = state.storage.lock().map_err(|e| e.to_string())?;
    let group = db
        .get_multi_group(&group_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("未找到指定路线分组（{group_id}）"))?;
    let nodes = db.list_nodes().map_err(|e| e.to_string())?;
    let subs = db.list_subscriptions().unwrap_or_default();
    let now_utc = chrono::Utc::now();
    let all_groups = db.list_multi_groups().unwrap_or_default();
    let (effective_nodes, _) = effective_nodes_for_group_selection(
        &group,
        &nodes,
        &subs,
        &all_groups,
        now_utc,
    );
    let ids: Vec<String> = nodes.iter().map(|n| n.id.clone()).collect();
    let snaps = db
        .get_probe_snapshots_batch(&ids, group.primary_probe_id.as_deref())
        .map_err(|e| e.to_string())?;
    let health_pool = state.snapshot_node_health_pool();
    evaluate_group_candidates_with_runtime_and_subs_and_groups(
        &group,
        &effective_nodes,
        &snaps,
        Some(&health_pool),
        Instant::now(),
        Some(&subs),
        Some(&nodes),
        Some(&all_groups),
        now_utc,
    )
    .map_err(|e| e.to_string())
}

#[cfg(test)]
mod stage46_group_activation_tests {
    use super::*;

    #[test]
    fn pure_front_group_overrides_explicit_tray_activation_without_blocking_dual_use() {
        let group = MultiGroup {
            id: "front".to_owned(),
            ..Default::default()
        };
        let topology = CompiledRoutingTopology::default();
        let stored_only = HashSet::from([group.id.clone()]);
        let pure = group_is_chain_only(&group, &topology, &stored_only);
        assert!(pure);
        assert!(!should_activate_group_on_node_select_with_role(
            pure, Some(true), false, &group.id, RouteTargetMode::Group, Some("business"),
        ));
        assert!(!should_activate_group_on_node_select_with_role(
            pure, None, false, &group.id, RouteTargetMode::Single, None,
        ));

        let dual_use = MultiGroup { independent_routing: true, ..group };
        let pure = group_is_chain_only(&dual_use, &topology, &stored_only);
        assert!(!pure);
        assert!(should_activate_group_on_node_select_with_role(
            pure, Some(true), true, &dual_use.id, RouteTargetMode::Group, Some("business"),
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use catcloud_core::models::{NodeInstabilityEventKind, SubscriptionRecord};
    use catcloud_core::storage::Storage;

    #[test]
    fn rank_switch_next_prefers_stable_tier0_over_instability_tier1_and_force_clear_preserves_sqlite_history() {
        let storage = Storage::open_in_memory().expect("open in-memory storage");
        storage
            .upsert_subscription(&SubscriptionRecord {
                id: "sub-1".to_string(),
                name: "Sub 1".to_string(),
                ..Default::default()
            })
            .expect("insert subscription");

        let tw02 = ProxyNode {
            id: "tw02".to_string(),
            sub_id: "sub-1".to_string(),
            name: "TW02[A]".to_string(),
            protocol: "anytls".to_string(),
            enabled: true,
            multiplier: 1.0,
            ..Default::default()
        };
        let tw03 = ProxyNode {
            id: "tw03".to_string(),
            sub_id: "sub-1".to_string(),
            name: "TW03".to_string(),
            protocol: "anytls".to_string(),
            enabled: true,
            multiplier: 1.0,
            ..Default::default()
        };
        storage.upsert_node(&tw02).expect("insert tw02");
        storage.upsert_node(&tw03).expect("insert tw03");
        storage
            .record_node_instability_event(
                "tw02",
                NodeInstabilityEventKind::SessionStorm,
                "storm burst",
            )
            .expect("record instability event");

        let now = Instant::now();
        let mut pool = NodeHealthPool::new();
        pool.record_session_storm_failure("tw02", now);
        assert!(pool.is_in_cooldown("tw02", now));

        // Explicit manual user selection lifts in-memory storm cooldown without deleting SQLite 24h history.
        pool.force_clear_node("tw02");
        assert!(!pool.is_in_cooldown("tw02", now));

        let mut snaps = HashMap::new();
        snaps.insert(
            "tw02".to_string(),
            ProbeSnapshot {
                node_id: "tw02".to_string(),
                ok: true,
                latency_ms: Some(120.0),
                up_mbps: Some(25.0),
                down_mbps: Some(180.0),
                google_clean: Some(true),
                recent_instability_count: 1,
                recent_storm_count: 1,
                recent_6h_storm_count: 1,
                ..Default::default()
            },
        );
        snaps.insert(
            "tw03".to_string(),
            ProbeSnapshot {
                node_id: "tw03".to_string(),
                ok: true,
                latency_ms: Some(140.0),
                up_mbps: Some(10.0),
                down_mbps: Some(90.0),
                google_clean: Some(true),
                ..Default::default()
            },
        );

        let group = MultiGroup {
            id: "g-1".to_string(),
            name: "主力组".to_string(),
            mode: MultiGroupMode::StickyBest,
            hard_gates: vec!["google_clean == 1".to_string()],
            member_node_ids: vec!["tw02".to_string(), "tw03".to_string()],
            active_node_id: Some("tw02".to_string()),
            ..Default::default()
        };
        let nodes = vec![tw02, tw03];
        let ordered = rank_switch_next_group_candidates(&group, &nodes, &snaps, Some(&pool), now);
        let ordered_ids: Vec<&str> = ordered.iter().map(|n| n.id.as_str()).collect();
        assert_eq!(ordered_ids, vec!["tw03", "tw02"]);

        // SQLite 24h record remains intact after in-memory `force_clear_node`.
        let persisted = storage
            .get_probe_snapshot("tw02", None)
            .expect("query snapshot")
            .expect("synthetic instability snapshot exists");
        assert_eq!(persisted.recent_6h_storm_count, 1);
        assert_eq!(node_instability_tier(Some(&persisted)), 1);
    }

    #[test]
    fn unprobed_clean_strictly_beats_unprobed_synthetic_storm_across_switch_next_and_clean_node() {
        use catcloud_core::models::ProbeResultRecord;

        let mut storage = Storage::open_in_memory().expect("open in-memory storage");
        storage
            .seed_builtin_probes()
            .expect("seed builtin probe definitions");
        storage
            .upsert_subscription(&SubscriptionRecord {
                id: "sub-1".to_string(),
                name: "Sub 1".to_string(),
                ..Default::default()
            })
            .expect("insert subscription");

        let mk_node = |id: &str, name: &str| ProxyNode {
            id: id.to_string(),
            sub_id: "sub-1".to_string(),
            name: name.to_string(),
            protocol: "anytls".to_string(),
            enabled: true,
            multiplier: 1.0,
            ..Default::default()
        };
        // Deliberately put `n-storm` FIRST in node/member ordering to verify clean wins on rank,
        // never by insertion order.
        let n_storm = mk_node("n-storm", "未测速风暴节点");
        let n_clean = mk_node("n-clean", "未测速干净节点");
        let n_fail = mk_node("n-fail", "真实测速失败节点");
        let n_active = mk_node("n-active", "现役风险节点");
        let nodes = vec![n_storm, n_clean, n_fail, n_active];
        for n in &nodes {
            storage.upsert_node(n).expect("insert node");
        }

        // Persist a recent `SessionStorm` for `n-storm` WITHOUT any `probe_results` row so SQLite
        // synthesizes `ProbeSnapshot::synthetic_for_instability`.
        storage
            .record_node_instability_event(
                "n-storm",
                NodeInstabilityEventKind::SessionStorm,
                "unprobed storm burst",
            )
            .expect("record instability event");
        // Persist a real failed latency probe for `n-fail`.
        storage
            .insert_probe_result(&ProbeResultRecord {
                node_id: "n-fail".to_string(),
                probe_id: "builtin_latency".to_string(),
                tested_at: "2026-12-06T18:00:00Z".to_string(),
                ok: false,
                ..Default::default()
            })
            .expect("insert failed latency probe");

        let ids: Vec<String> = nodes.iter().map(|n| n.id.clone()).collect();
        let snaps = storage
            .get_probe_snapshots_batch(&ids, None)
            .expect("load snapshots batch");
        let storm_snap = snaps.get("n-storm").expect("synthetic storm snapshot exists");
        assert!(!storm_snap.has_real_probe_data());
        assert!(!storm_snap.ok);
        assert_eq!(node_instability_tier(Some(storm_snap)), 1);
        assert!(snaps.get("n-clean").is_none());
        let fail_snap = snaps.get("n-fail").expect("real failed snapshot exists");
        assert!(fail_snap.has_real_probe_data());
        assert!(!fail_snap.ok);

        let now = Instant::now();
        let cold_pool = NodeHealthPool::new();

        // 1. Group-mode `rank_switch_next_group_candidates` (both empty & non-empty hard_gates)
        //    and `pick_strictly_clean_group_candidates_with_runtime` (group `switch_to_clean_node`):
        //    unprobed clean MUST strictly beat unprobed storm.
        for hard_gates in [vec![], vec!["google_clean == 1".to_string()]] {
            let group = MultiGroup {
                id: "g-clean".to_string(),
                name: "主力组".to_string(),
                mode: MultiGroupMode::StickyBest,
                hard_gates,
                member_node_ids: vec![
                    "n-storm".to_string(),
                    "n-clean".to_string(),
                    "n-active".to_string(),
                ],
                active_node_id: Some("n-active".to_string()),
                ..Default::default()
            };

            let next_group_ids: Vec<&str> =
                rank_switch_next_group_candidates(&group, &nodes, &snaps, Some(&cold_pool), now)
                    .into_iter()
                    .map(|n| n.id.as_str())
                    .collect();
            let clean_pos = next_group_ids
                .iter()
                .position(|&id| id == "n-clean")
                .expect("n-clean ranked");
            let storm_pos = next_group_ids
                .iter()
                .position(|&id| id == "n-storm")
                .expect("n-storm ranked");
            assert!(
                clean_pos < storm_pos,
                "rank_switch_next_group_candidates must rank n-clean ahead of n-storm, got {next_group_ids:?}"
            );

            let group_clean_pick =
                crate::commands::strategy_rank::pick_strictly_clean_group_candidates_with_runtime(
                    &group,
                    &nodes,
                    &snaps,
                    Some("n-active"),
                    &HashSet::new(),
                    Some(&cold_pool),
                    now,
                    3,
                );
            assert_eq!(
                group_clean_pick.first().map(String::as_str),
                Some("n-clean"),
                "group switch_to_clean_node must pick unprobed clean ahead of unprobed storm, got {group_clean_pick:?}"
            );
        }

        // 2. Single-node `switch_next_best_internal` ranking: unprobed clean > unprobed storm > real failed.
        let single_next_ids: Vec<&str> =
            rank_switch_next_single_candidates(&nodes[..3], &snaps, &cold_pool, now)
                .into_iter()
                .map(|n| n.id.as_str())
                .collect();
        assert_eq!(single_next_ids, vec!["n-clean", "n-storm", "n-fail"]);

        // 3. Single-node `switch_to_clean_node` ranking: unprobed clean > unprobed storm > real failed.
        let single_clean_ids: Vec<&str> = rank_switch_to_clean_single_candidates(
            &nodes,
            &snaps,
            Some("n-active"),
            &cold_pool,
            now,
        )
        .into_iter()
        .map(|n| n.id.as_str())
        .collect();
        assert_eq!(single_clean_ids, vec!["n-clean", "n-storm", "n-fail"]);
    }

    #[test]
    fn chain_relay_group_member_update_requires_reload_and_validates_cycle_safety() {
        let mut cfg = AppConfig::default();
        cfg.route_mode = RouteTargetMode::Single;
        cfg.active_group_id = Some("g-other".to_string());

        let relay_group = MultiGroup {
            id: "g-hk-relay".to_string(),
            name: "香港前置组".to_string(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec!["hk-1".to_string()],
            independent_routing: false,
            ..Default::default()
        };
        let hk1 = ProxyNode {
            id: "hk-1".to_string(),
            sub_id: "sub-1".to_string(),
            name: "HK 01".to_string(),
            enabled: true,
            ..Default::default()
        };
        let mut tw_landing = ProxyNode {
            id: "tw-1".to_string(),
            sub_id: "sub-1".to_string(),
            name: "TW 落地".to_string(),
            enabled: true,
            chain_dialer: Some(ChainDialerTarget::Group {
                group_id: "g-hk-relay".to_string(),
            }),
            ..Default::default()
        };

        // Inactive non-independent group normally skips reload, but MUST reload once referenced as a chain relay.
        assert!(!should_reload_core_for_group_member_update(&cfg, &relay_group));
        assert!(should_reload_core_for_group_member_update_with_chain(
            &cfg,
            &relay_group,
            &[hk1.clone(), tw_landing.clone()],
        ));

        // Disabled referencer should not force a reload.
        tw_landing.enabled = false;
        assert!(!should_reload_core_for_group_member_update_with_chain(
            &cfg,
            &relay_group,
            &[hk1.clone(), tw_landing.clone()],
        ));

        // Re-enable referencer and verify cycle / empty-member guard via `validate_group_chain_safety`.
        tw_landing.enabled = true;
        let nodes = vec![hk1, tw_landing];
        let mut cyclic_group = relay_group.clone();
        cyclic_group.member_node_ids.push("tw-1".to_string());
        let cycle_err = validate_group_chain_safety(&nodes, &[relay_group.clone()], &cyclic_group)
            .expect_err("adding landing node into its own relay group must be rejected");
        assert!(cycle_err.contains("循环"));

        let mut empty_group = relay_group.clone();
        empty_group.member_node_ids.clear();
        let empty_err = validate_group_chain_safety(&nodes, &[relay_group], &empty_group)
            .expect_err("clearing members of an active chain relay group must be rejected");
        assert!(empty_err.contains("静态成员"));
    }

    #[test]
    fn single_node_ranking_uses_effective_penalty_score_and_demotes_l1_stall_cooldown() {
        use catcloud_core::strategy::health_pool::L1_STALL_COOLDOWN_SECS;
        use std::time::Duration;

        let n_stall = ProxyNode {
            id: "n-stall".to_string(),
            sub_id: "sub-1".to_string(),
            name: "Fast-Stall".to_string(),
            enabled: true,
            ..Default::default()
        };
        let n_normal = ProxyNode {
            id: "n-normal".to_string(),
            sub_id: "sub-1".to_string(),
            name: "Normal-OK".to_string(),
            enabled: true,
            ..Default::default()
        };
        let nodes = vec![n_stall, n_normal];
        let mut snaps = HashMap::new();
        snaps.insert(
            "n-stall".to_string(),
            ProbeSnapshot {
                node_id: "n-stall".to_string(),
                tested_at: "2026-12-09T10:00:00Z".to_string(),
                ok: true,
                latency_ms: Some(30.0),
                up_mbps: Some(25.0),
                google_clean: Some(true),
                ..Default::default()
            },
        );
        snaps.insert(
            "n-normal".to_string(),
            ProbeSnapshot {
                node_id: "n-normal".to_string(),
                tested_at: "2026-12-09T10:00:00Z".to_string(),
                ok: true,
                latency_ms: Some(90.0),
                up_mbps: Some(12.0),
                google_clean: Some(true),
                ..Default::default()
            },
        );

        let t0 = Instant::now();
        let mut pool = NodeHealthPool::new();
        pool.record_probe_result("n-stall", RuntimeDualHealth::FullHealthy, Some(30.0), t0);
        pool.record_probe_result("n-normal", RuntimeDualHealth::FullHealthy, Some(90.0), t0);
        pool.record_l1_stall_cooldown("n-stall", t0);

        // During active 15m L1 stall cooldown, `n-stall` MUST be demoted behind `n-normal`.
        let during_ids: Vec<&str> = rank_switch_next_single_candidates(&nodes, &snaps, &pool, t0)
            .into_iter()
            .map(|n| n.id.as_str())
            .collect();
        assert_eq!(during_ids, vec!["n-normal", "n-stall"]);

        // Once the 15m L1 stall cooldown expires, `effective_penalty_score(after)` drops the
        // residual 180.0 penalty so the faster 30ms `n-stall` naturally beats 90ms `n-normal`.
        let after_expiry = t0 + Duration::from_secs(L1_STALL_COOLDOWN_SECS + 1);
        let after_ids: Vec<&str> =
            rank_switch_next_single_candidates(&nodes, &snaps, &pool, after_expiry)
                .into_iter()
                .map(|n| n.id.as_str())
                .collect();
        assert_eq!(after_ids, vec!["n-stall", "n-normal"]);
    }

    #[test]
    fn rollback_delete_multi_group_restores_group_fallback_pool_ids_and_chain_refs() {
        let storage = Storage::open_in_memory().expect("open in-memory storage");
        storage
            .upsert_subscription(&SubscriptionRecord {
                id: "sub-1".to_string(),
                name: "Sub 1".to_string(),
                ..Default::default()
            })
            .unwrap();
        let hk = ProxyNode {
            id: "hk-1".to_string(),
            sub_id: "sub-1".to_string(),
            name: "HK-1".to_string(),
            enabled: true,
            ..Default::default()
        };
        let tw = ProxyNode {
            id: "tw-1".to_string(),
            sub_id: "sub-1".to_string(),
            name: "TW-1".to_string(),
            enabled: true,
            chain_dialer: Some(ChainDialerTarget::Group {
                group_id: "g-target".to_string(),
            }),
            ..Default::default()
        };
        storage.upsert_node(&hk).unwrap();
        storage.upsert_node(&tw).unwrap();

        let target_group = MultiGroup {
            id: "g-target".to_string(),
            name: "被删组".to_string(),
            member_node_ids: vec!["hk-1".to_string()],
            ..Default::default()
        };
        let caller_group = MultiGroup {
            id: "g-caller".to_string(),
            name: "引用回退池组".to_string(),
            member_node_ids: vec!["tw-1".to_string()],
            fallback_pool_id: Some("g-target".to_string()),
            ..Default::default()
        };
        storage.upsert_multi_group(&target_group).unwrap();
        storage.upsert_multi_group(&caller_group).unwrap();

        let prev_group = storage.get_multi_group("g-target").unwrap();
        let affected_fallback_ids: Vec<String> = storage
            .list_multi_groups()
            .unwrap()
            .into_iter()
            .filter(|g| g.id != "g-target" && g.fallback_pool_id.as_deref() == Some("g-target"))
            .map(|g| g.id)
            .collect();
        assert_eq!(affected_fallback_ids, vec!["g-caller".to_string()]);

        let (deleted, affected_chain_snapshots) = storage
            .delete_multi_group_with_rollback_snapshots("g-target")
            .unwrap();
        assert!(deleted);
        assert_eq!(affected_chain_snapshots.len(), 1);
        assert!(storage.get_multi_group("g-target").unwrap().is_none());
        assert_eq!(
            storage
                .get_multi_group("g-caller")
                .unwrap()
                .unwrap()
                .fallback_pool_id,
            None
        );
        assert_eq!(storage.get_node("tw-1").unwrap().unwrap().chain_dialer, None);

        rollback_delete_multi_group_in_storage(
            &storage,
            "g-target",
            prev_group.as_ref(),
            &affected_chain_snapshots,
            &affected_fallback_ids,
        );
        assert!(storage.get_multi_group("g-target").unwrap().is_some());
        assert_eq!(
            storage
                .get_multi_group("g-caller")
                .unwrap()
                .unwrap()
                .fallback_pool_id
                .as_deref(),
            Some("g-target")
        );
        assert_eq!(
            storage.get_node("tw-1").unwrap().unwrap().chain_dialer,
            Some(ChainDialerTarget::Group {
                group_id: "g-target".to_string()
            })
        );
    }

    #[test]
    fn legacy_raw_dialer_proxy_group_reference_triggers_chain_relay_reload() {
        let mut cfg = AppConfig::default();
        cfg.route_mode = RouteTargetMode::Group;
        cfg.active_group_id = Some("g-business".to_string());

        let named_relay_group = MultiGroup {
            id: "g-hk-relay".to_string(),
            name: "香港前置组".to_string(),
            member_node_ids: vec!["hk-1".to_string()],
            independent_routing: false,
            ..Default::default()
        };
        let unnamed_relay_group = MultiGroup {
            id: "g-id-only".to_string(),
            name: "   ".to_string(),
            member_node_ids: vec!["hk-1".to_string()],
            independent_routing: false,
            ..Default::default()
        };

        let mut legacy_landing = ProxyNode {
            id: "tw-legacy".to_string(),
            sub_id: "sub-1".to_string(),
            name: "TW 落地".to_string(),
            enabled: true,
            raw_config: serde_json::json!({
                "name": "TW 落地",
                "dialer-proxy": "香港前置组"
            }),
            ..Default::default()
        };
        assert!(should_reload_core_for_group_member_update_with_chain(
            &cfg,
            &named_relay_group,
            std::slice::from_ref(&legacy_landing),
        ));
        assert!(!should_reload_core_for_group_member_update_with_chain(
            &cfg,
            &unnamed_relay_group,
            std::slice::from_ref(&legacy_landing),
        ));

        // Disabled referencer must not force reload.
        legacy_landing.enabled = false;
        assert!(!should_reload_core_for_group_member_update_with_chain(
            &cfg,
            &named_relay_group,
            std::slice::from_ref(&legacy_landing),
        ));

        // Blank group name falls back to canonical `group.id.trim()` matching (`dialer_proxy` alias too).
        let id_legacy_landing = ProxyNode {
            id: "tw-legacy-id".to_string(),
            sub_id: "sub-1".to_string(),
            name: "TW ID 落地".to_string(),
            enabled: true,
            raw_config: serde_json::json!({
                "name": "TW ID 落地",
                "dialer_proxy": "g-id-only"
            }),
            ..Default::default()
        };
        assert!(is_group_referenced_as_chain_relay(
            "g-id-only",
            std::slice::from_ref(&id_legacy_landing),
        ));
        assert!(should_reload_core_for_group_member_update_with_chain(
            &cfg,
            &unnamed_relay_group,
            std::slice::from_ref(&id_legacy_landing),
        ));
    }

    #[test]
    fn rank_switch_to_clean_single_prefers_fresh_l1_over_24h_stale_cached_green() {
        let now_utc = chrono::Utc::now();
        let fresh_ts = (now_utc - chrono::Duration::minutes(10)).to_rfc3339();
        let stale_ts = (now_utc - chrono::Duration::days(13)).to_rfc3339();
        let fresh_lat_ts = (now_utc - chrono::Duration::minutes(2)).to_rfc3339();

        let stale_faster = ProxyNode {
            id: "node-stale-fast".into(),
            name: "13天前旧绿但延迟更低".into(),
            enabled: true,
            ..Default::default()
        };
        let fresh_slower = ProxyNode {
            id: "node-fresh-clean".into(),
            name: "刚刚验绿真家宽".into(),
            enabled: true,
            ..Default::default()
        };
        let nodes = vec![stale_faster, fresh_slower];

        let mut s_stale = ProbeSnapshot {
            node_id: "node-stale-fast".into(),
            tested_at: fresh_lat_ts.clone(),
            ok: true,
            latency_ms: Some(45.0),
            google_clean: Some(true),
            ip_risk_level: Some("clean".into()),
            ..Default::default()
        };
        s_stale.unlocked_sites.insert("gemini".into(), true);
        s_stale.per_probe_tested_at.insert("builtin_latency".into(), fresh_lat_ts);
        s_stale.per_probe_tested_at.insert("builtin_google_cn".into(), stale_ts.clone());
        s_stale.per_probe_tested_at.insert("builtin_unlock_gemini".into(), stale_ts);

        let mut s_fresh = ProbeSnapshot {
            node_id: "node-fresh-clean".into(),
            tested_at: fresh_ts.clone(),
            ok: true,
            latency_ms: Some(120.0),
            google_clean: Some(true),
            ip_risk_level: Some("clean".into()),
            ..Default::default()
        };
        s_fresh.unlocked_sites.insert("gemini".into(), true);
        s_fresh.per_probe_tested_at.insert("builtin_google_cn".into(), fresh_ts.clone());
        s_fresh.per_probe_tested_at.insert("builtin_unlock_gemini".into(), fresh_ts.clone());

        let mut snaps = HashMap::new();
        snaps.insert("node-stale-fast".into(), s_stale);
        snaps.insert("node-fresh-clean".into(), s_fresh);

        let pool = NodeHealthPool::new();
        let ranked = rank_switch_to_clean_single_candidates(
            &nodes,
            &snaps,
            None,
            &pool,
            Instant::now(),
        );
        assert_eq!(ranked.len(), 2);
        assert_eq!(
            ranked[0].id, "node-fresh-clean",
            "fresh <24h verified clean node must outrank 13-day-old stale cached green even with higher latency"
        );

        // An L0-offline node (ok=false) with historical green L1 must NEVER beat a live node (ok=true).
        let dead_historical = ProxyNode {
            id: "node-dead-green".into(),
            name: "已离线历史绿".into(),
            enabled: true,
            ..Default::default()
        };
        let live_unverified_l1 = ProxyNode {
            id: "node-live-l0".into(),
            name: "在线存活待复核".into(),
            enabled: true,
            ..Default::default()
        };
        let mut s_dead = ProbeSnapshot {
            node_id: "node-dead-green".into(),
            tested_at: fresh_ts.clone(),
            ok: false,
            latency_ms: None,
            google_clean: Some(true),
            ip_risk_level: Some("clean".into()),
            ..Default::default()
        };
        s_dead.unlocked_sites.insert("gemini".into(), true);
        s_dead.per_probe_tested_at.insert("builtin_google_cn".into(), fresh_ts.clone());
        let mut s_live = ProbeSnapshot {
            node_id: "node-live-l0".into(),
            tested_at: fresh_ts,
            ok: true,
            latency_ms: Some(95.0),
            google_clean: Some(true),
            recent_google_dirty_count: 1,
            ..Default::default()
        };
        s_live.unlocked_sites.insert("gemini".into(), true);
        let mut snaps2 = HashMap::new();
        snaps2.insert("node-dead-green".into(), s_dead);
        snaps2.insert("node-live-l0".into(), s_live);
        let nodes2 = [dead_historical, live_unverified_l1];
        let ranked2 = rank_switch_to_clean_single_candidates(
            &nodes2,
            &snaps2,
            None,
            &pool,
            Instant::now(),
        );
        assert_eq!(
            ranked2[0].id, "node-live-l0",
            "L0-offline node (ok=false) must never outrank a live reachable candidate even with purity_tier=1"
        );
    }

    #[test]
    fn select_group_node_storage_guard_blocks_dynamic_pool_fallback_cycle() {
        let storage = Storage::open_in_memory().expect("open in-memory storage");
        storage
            .upsert_subscription(&SubscriptionRecord {
                id: "sub-1".to_string(),
                name: "Sub 1".to_string(),
                ..Default::default()
            })
            .unwrap();

        let front = ProxyNode {
            id: "front-1".to_string(),
            sub_id: "sub-1".to_string(),
            name: "Front-1".to_string(),
            enabled: true,
            ..Default::default()
        };
        let landing = ProxyNode {
            id: "landing-1".to_string(),
            sub_id: "sub-1".to_string(),
            name: "Landing-1".to_string(),
            enabled: true,
            chain_dialer: Some(ChainDialerTarget::Group {
                group_id: "front-pool".to_string(),
            }),
            ..Default::default()
        };
        let safe = ProxyNode {
            id: "safe-1".to_string(),
            sub_id: "sub-1".to_string(),
            name: "Safe-1".to_string(),
            enabled: true,
            ..Default::default()
        };
        storage.upsert_node(&front).unwrap();
        storage.upsert_node(&landing).unwrap();
        storage.upsert_node(&safe).unwrap();

        let front_pool = MultiGroup {
            id: "front-pool".to_string(),
            name: "Front-Pool".to_string(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec!["front-1".to_string()],
            active_node_id: Some("front-1".to_string()),
            fallback_pool_id: Some("dyn-pool".to_string()),
            ..Default::default()
        };
        let mut dyn_pool = MultiGroup {
            id: "dyn-pool".to_string(),
            name: "Dyn-Pool".to_string(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: Vec::new(),
            active_node_id: Some("front-1".to_string()),
            ..Default::default()
        };
        storage.upsert_multi_group(&front_pool).unwrap();
        storage.upsert_multi_group(&dyn_pool).unwrap();

        // Attempting to switch dynamic pool `active_node_id` to `landing-1` closes
        // `landing-1 -> front-pool -fallback-> dyn-pool -> landing-1` and MUST be rejected.
        let mut cyclic_dyn = dyn_pool.clone();
        cyclic_dyn.active_node_id = Some("landing-1".to_string());
        let err = validate_and_persist_group_selection_in_storage(&storage, &cyclic_dyn)
            .expect_err("dynamic pool active_node_id closing fallback cycle must fail");
        assert!(err.contains("循环依赖"), "unexpected error: {err}");
        assert_eq!(
            storage
                .get_multi_group("dyn-pool")
                .unwrap()
                .unwrap()
                .active_node_id
                .as_deref(),
            Some("front-1"),
            "rejected selection must not persist cyclic active_node_id"
        );

        // Switching to acyclic `safe-1` succeeds and persists cleanly.
        dyn_pool.active_node_id = Some("safe-1".to_string());
        validate_and_persist_group_selection_in_storage(&storage, &dyn_pool)
            .expect("acyclic dynamic pool selection should persist");
        assert_eq!(
            storage
                .get_multi_group("dyn-pool")
                .unwrap()
                .unwrap()
                .active_node_id
                .as_deref(),
            Some("safe-1")
        );
    }

    #[test]
    fn m1_switch_next_best_keeps_independent_group_in_place_without_hijacking_global_route() {
        let g_bolivia = MultiGroup {
            id: "grp-bolivia".to_string(),
            name: "玻利维亚独立入口".to_string(),
            independent_routing: true,
            ..Default::default()
        };
        let g_main = MultiGroup {
            id: "grp-main".to_string(),
            name: "主力组".to_string(),
            independent_routing: false,
            ..Default::default()
        };
        // Non-primary independent routing group MUST NOT hijack global route in Group or Single mode.
        assert!(
            !resolve_switch_next_best_activate_group(
                &g_bolivia,
                false,
                RouteTargetMode::Group,
                Some("grp-main"),
            ),
            "independent routing group must stay in-place when another primary group is active"
        );
        assert!(
            !resolve_switch_next_best_activate_group(
                &g_bolivia,
                false,
                RouteTargetMode::Single,
                None,
            ),
            "independent routing group must stay in-place when global route is Single"
        );
        // When the independent group IS the current primary group, keeping it primary is allowed.
        assert!(resolve_switch_next_best_activate_group(
            &g_bolivia,
            false,
            RouteTargetMode::Group,
            Some("grp-bolivia"),
        ));
        // Chain-only groups never hijack global route.
        assert!(!resolve_switch_next_best_activate_group(
            &g_main,
            true,
            RouteTargetMode::Group,
            Some("grp-main"),
        ));
        // Regular business group retains normal activation behavior.
        assert!(resolve_switch_next_best_activate_group(
            &g_main,
            false,
            RouteTargetMode::Group,
            Some("grp-main"),
        ));
    }

    #[test]
    fn bug04_mark_switched_clean_isolates_independent_group_from_top_level_global_shield() {
        let mut status = crate::commands::AccountGuardStatusDto::initial_for_config(
            &catcloud_core::models::AccountGuardConfig::default(),
        );
        status.enabled = true;
        status.state = "risk_alert".to_string();
        status.active_node_id = Some("node-main".to_string());
        status.active_node_name = Some("主力日本".to_string());
        status.last_switched_from = Some("旧主力".to_string());
        status.last_switched_to = Some("主力日本".to_string());
        status.closed_connections = 3;
        status.targets = vec![
            crate::commands::AccountGuardTargetStatusDto {
                target_kind: "primary_group".to_string(),
                group_id: Some("grp-main".to_string()),
                group_name: Some("主力组".to_string()),
                node_id: Some("node-main".to_string()),
                node_name: Some("主力日本".to_string()),
                state: "clean".to_string(),
                exit_country: Some("JP".to_string()),
                ip_risk_level: Some("clean".to_string()),
                checked_services: vec!["google".to_string()],
                failed_services: vec![],
                reasons: vec![],
                checked_at: Some("2026-04-12T00:00:00Z".to_string()),
                last_switched_from: None,
                last_switched_to: None,
                closed_connections: 0,
            },
            crate::commands::AccountGuardTargetStatusDto {
                target_kind: "independent_group".to_string(),
                group_id: Some("grp-ai".to_string()),
                group_name: Some("AI 独立组".to_string()),
                node_id: Some("node-dirty".to_string()),
                node_name: Some("脏节点".to_string()),
                state: "risk_alert".to_string(),
                exit_country: Some("CN".to_string()),
                ip_risk_level: Some("proxy_risk".to_string()),
                checked_services: vec!["claude".to_string()],
                failed_services: vec!["claude".to_string()],
                reasons: vec!["Claude 区域受限".to_string()],
                checked_at: Some("2026-04-12T00:00:00Z".to_string()),
                last_switched_from: None,
                last_switched_to: None,
                closed_connections: 0,
            },
        ];

        // Switching the independent group MUST update only targets[1] + recent_events and
        // MUST NOT overwrite top-level primary-route active_node_* / last_switched_* / closed_connections.
        apply_account_guard_status_switched_clean(
            &mut status,
            Some("grp-ai"),
            Some("AI 独立组"),
            false,
            Some("脏节点".to_string()),
            "node-clean-ai",
            "纯净美国",
            7,
            "2026-04-12T00:05:00Z",
        );
        assert_eq!(status.active_node_id.as_deref(), Some("node-main"));
        assert_eq!(status.active_node_name.as_deref(), Some("主力日本"));
        assert_eq!(status.last_switched_from.as_deref(), Some("旧主力"));
        assert_eq!(status.last_switched_to.as_deref(), Some("主力日本"));
        assert_eq!(status.closed_connections, 3);
        assert_eq!(status.state, "clean");
        assert_eq!(status.l1_stale_hours, crate::commands::ACCOUNT_GUARD_L1_STALE_HOURS);
        assert_eq!(status.targets[1].state, "switched");
        assert_eq!(status.targets[1].node_id.as_deref(), Some("node-clean-ai"));
        assert_eq!(status.targets[1].closed_connections, 7);
        assert_eq!(status.recent_events.len(), 1);
        assert_eq!(status.recent_events[0].target_label, "AI 独立组");
        assert!(status.recent_events[0].summary.contains("AI 独立组"));

        // Single-node legacy `single_node` target_kind is normalized to `single` and updates top-level.
        status.targets.push(crate::commands::AccountGuardTargetStatusDto {
            target_kind: "single_node".to_string(),
            group_id: None,
            group_name: None,
            node_id: Some("s-old".to_string()),
            node_name: Some("旧单节点".to_string()),
            state: "risk_alert".to_string(),
            exit_country: None,
            ip_risk_level: None,
            checked_services: vec![],
            failed_services: vec!["google".to_string()],
            reasons: vec!["送中".to_string()],
            checked_at: None,
            last_switched_from: None,
            last_switched_to: None,
            closed_connections: 0,
        });
        apply_account_guard_status_switched_clean(
            &mut status,
            None,
            None,
            true,
            Some("旧单节点".to_string()),
            "s-new",
            "新单节点",
            5,
            "2026-04-12T00:06:00Z",
        );
        assert_eq!(status.targets[2].target_kind, "single");
        assert_eq!(status.active_node_id.as_deref(), Some("s-new"));
        assert_eq!(status.active_node_name.as_deref(), Some("新单节点"));
        assert_eq!(status.last_switched_from.as_deref(), Some("旧单节点"));
        assert_eq!(status.last_switched_to.as_deref(), Some("新单节点"));
        assert_eq!(status.closed_connections, 5);
    }

    #[test]
    fn bug01_bug02_should_activate_group_on_node_select_protects_single_and_implicit_primary() {
        // Single mode: selecting a node in an independent_routing group MUST stay in-place (`false`)
        // even if `active_group_id` is None, empty, or stale-equal to this group ID.
        assert!(!should_activate_group_on_node_select(
            None,
            true,
            "grp-bolivia",
            RouteTargetMode::Single,
            None,
        ));
        assert!(!should_activate_group_on_node_select(
            None,
            true,
            "grp-bolivia",
            RouteTargetMode::Single,
            Some("grp-bolivia"),
        ));
        // Group mode with `active_group_id == None` or blank: independent_routing group MUST NOT
        // hijack implicit primary route.
        assert!(!should_activate_group_on_node_select(
            None,
            true,
            "grp-bolivia",
            RouteTargetMode::Group,
            None,
        ));
        assert!(!should_activate_group_on_node_select(
            None,
            true,
            "grp-bolivia",
            RouteTargetMode::Group,
            Some("   "),
        ));
        // Group mode where another primary group is active -> `false`.
        assert!(!should_activate_group_on_node_select(
            None,
            true,
            "grp-bolivia",
            RouteTargetMode::Group,
            Some("grp-main"),
        ));
        // Group mode where this exact independent group IS the pinned primary -> `true` (trimmed match).
        assert!(should_activate_group_on_node_select(
            None,
            true,
            "grp-bolivia",
            RouteTargetMode::Group,
            Some(" grp-bolivia "),
        ));
        // Regular non-independent business group keeps normal activation behavior.
        assert!(should_activate_group_on_node_select(
            None,
            false,
            "grp-main",
            RouteTargetMode::Single,
            None,
        ));
        // Explicit override continues to be honored when callers intentionally pass Some(true/false).
        assert!(should_activate_group_on_node_select(
            Some(true),
            true,
            "grp-bolivia",
            RouteTargetMode::Single,
            None,
        ));
        assert!(!should_activate_group_on_node_select(
            Some(false),
            false,
            "grp-main",
            RouteTargetMode::Group,
            Some("grp-main"),
        ));
    }

    #[test]
    fn bug11a_independent_group_clean_switch_under_single_mode_preserves_top_level_single_node() {
        let mut status = crate::commands::AccountGuardStatusDto::initial_for_config(
            &catcloud_core::models::AccountGuardConfig::default(),
        );
        status.enabled = true;
        status.state = "risk_alert".to_string();
        status.active_node_id = Some("single-tw".to_string());
        status.active_node_name = Some("台湾家宽单节点".to_string());
        status.last_switched_from = Some("旧台湾".to_string());
        status.last_switched_to = Some("台湾家宽单节点".to_string());
        status.closed_connections = 2;
        status.targets = vec![
            crate::commands::AccountGuardTargetStatusDto {
                target_kind: "single".to_string(),
                group_id: None,
                group_name: None,
                node_id: Some("single-tw".to_string()),
                node_name: Some("台湾家宽单节点".to_string()),
                state: "protected".to_string(),
                exit_country: Some("TW".to_string()),
                ip_risk_level: Some("clean".to_string()),
                checked_services: vec!["google".to_string()],
                failed_services: vec![],
                reasons: vec![],
                checked_at: Some("2026-04-12T00:00:00Z".to_string()),
                last_switched_from: None,
                last_switched_to: None,
                closed_connections: 0,
            },
            crate::commands::AccountGuardTargetStatusDto {
                target_kind: "independent_group".to_string(),
                group_id: Some("grp-bolivia".to_string()),
                group_name: Some("玻利维亚独立组".to_string()),
                node_id: Some("bo-dirty".to_string()),
                node_name: Some("玻利维亚脏节点".to_string()),
                state: "risk_alert".to_string(),
                exit_country: Some("CN".to_string()),
                ip_risk_level: Some("proxy_risk".to_string()),
                checked_services: vec!["claude".to_string()],
                failed_services: vec!["claude".to_string()],
                reasons: vec!["高危代理 IP".to_string()],
                checked_at: Some("2026-04-12T00:00:00Z".to_string()),
                last_switched_from: None,
                last_switched_to: None,
                closed_connections: 0,
            },
        ];

        apply_account_guard_status_switched_clean(
            &mut status,
            Some("grp-bolivia"),
            Some("玻利维亚独立组"),
            false,
            Some("玻利维亚脏节点".to_string()),
            "bo-clean",
            "玻利维亚纯净节点",
            4,
            "2026-04-12T00:10:00Z",
        );

        assert_eq!(status.state, "protected");
        assert_eq!(status.active_node_id.as_deref(), Some("single-tw"));
        assert_eq!(status.active_node_name.as_deref(), Some("台湾家宽单节点"));
        assert_eq!(status.last_switched_from.as_deref(), Some("旧台湾"));
        assert_eq!(status.last_switched_to.as_deref(), Some("台湾家宽单节点"));
        assert_eq!(status.closed_connections, 2);
        assert_eq!(status.targets[1].state, "switched");
        assert_eq!(status.targets[1].node_id.as_deref(), Some("bo-clean"));
        assert_eq!(status.targets[1].closed_connections, 4);
    }

    #[test]
    fn p1_08_manual_independent_switch_keeps_primary_top_level_even_with_sibling_independent_alert() {
        let mut status = crate::commands::AccountGuardStatusDto::initial_for_config(
            &catcloud_core::models::AccountGuardConfig::default(),
        );
        status.enabled = true;
        status.state = "protected".to_string();
        status.active_node_id = Some("main-jp-1".to_string());
        status.active_node_name = Some("主力日本".to_string());
        status.exit_country = Some("JP".to_string());
        status.ip_risk_level = Some("clean".to_string());
        status.last_switched_from = Some("旧日本".to_string());
        status.last_switched_to = Some("主力日本".to_string());
        status.closed_connections = 1;
        status.targets = vec![
            crate::commands::AccountGuardTargetStatusDto {
                target_kind: "primary_group".to_string(),
                group_id: Some("grp-main".to_string()),
                group_name: Some("主力组".to_string()),
                node_id: Some("main-jp-1".to_string()),
                node_name: Some("主力日本".to_string()),
                state: "protected".to_string(),
                exit_country: Some("JP".to_string()),
                ip_risk_level: Some("clean".to_string()),
                checked_services: vec!["google_clean".to_string()],
                failed_services: vec![],
                reasons: vec![],
                checked_at: Some("2026-12-24T12:00:00Z".to_string()),
                last_switched_from: None,
                last_switched_to: None,
                closed_connections: 0,
            },
            crate::commands::AccountGuardTargetStatusDto {
                target_kind: "independent_group".to_string(),
                group_id: Some("grp-indep-1".to_string()),
                group_name: Some("独立组A".to_string()),
                node_id: Some("indep-1-dirty".to_string()),
                node_name: Some("异常节点A".to_string()),
                state: "risk_alert".to_string(),
                exit_country: Some("HK".to_string()),
                ip_risk_level: Some("proxy_risk".to_string()),
                checked_services: vec!["claude".to_string()],
                failed_services: vec!["claude".to_string()],
                reasons: vec!["Claude 区域受限".to_string()],
                checked_at: Some("2026-12-24T12:00:00Z".to_string()),
                last_switched_from: None,
                last_switched_to: None,
                closed_connections: 0,
            },
            crate::commands::AccountGuardTargetStatusDto {
                target_kind: "independent_group".to_string(),
                group_id: Some("grp-indep-2".to_string()),
                group_name: Some("独立组B".to_string()),
                node_id: Some("indep-2-dirty".to_string()),
                node_name: Some("异常节点B".to_string()),
                state: "risk_alert".to_string(),
                exit_country: Some("CN".to_string()),
                ip_risk_level: Some("proxy_risk".to_string()),
                checked_services: vec!["gemini".to_string()],
                failed_services: vec!["gemini".to_string()],
                reasons: vec!["Google 疑似送中".to_string()],
                checked_at: Some("2026-12-24T12:00:00Z".to_string()),
                last_switched_from: None,
                last_switched_to: None,
                closed_connections: 0,
            },
        ];

        // 1. Manually switching independent group A while independent group B is STILL alerting
        //    must keep top-level fields pinned to the healthy primary route and leave B's alert intact.
        apply_account_guard_status_switched_clean(
            &mut status,
            Some("grp-indep-1"),
            Some("独立组A"),
            false,
            Some("异常节点A".to_string()),
            "indep-1-clean",
            "纯净节点A",
            6,
            "2026-12-24T12:05:00Z",
        );
        assert_eq!(status.state, "protected");
        assert_eq!(status.active_node_id.as_deref(), Some("main-jp-1"));
        assert_eq!(status.active_node_name.as_deref(), Some("主力日本"));
        assert_eq!(status.exit_country.as_deref(), Some("JP"));
        assert!(status.failed_services.is_empty());
        assert!(status.reasons.is_empty());
        assert_eq!(status.last_switched_from.as_deref(), Some("旧日本"));
        assert_eq!(status.last_switched_to.as_deref(), Some("主力日本"));
        assert_eq!(status.closed_connections, 1);
        assert_eq!(status.targets[1].state, "switched");
        assert_eq!(status.targets[1].node_id.as_deref(), Some("indep-1-clean"));
        assert_eq!(status.targets[1].closed_connections, 6);
        assert_eq!(status.targets[2].state, "risk_alert");
        assert_eq!(status.targets[2].reasons, vec!["Google 疑似送中".to_string()]);

        // 2. Switching the primary route itself transitions top-level to `switched` even while
        //    independent group B remains `risk_alert` inside `targets`.
        apply_account_guard_status_switched_clean(
            &mut status,
            Some("grp-main"),
            Some("主力组"),
            true,
            Some("主力日本".to_string()),
            "main-jp-2",
            "主力日本2",
            2,
            "2026-12-24T12:06:00Z",
        );
        assert_eq!(status.state, "switched");
        assert_eq!(status.active_node_id.as_deref(), Some("main-jp-2"));
        assert_eq!(status.active_node_name.as_deref(), Some("主力日本2"));
        assert!(status.failed_services.is_empty());
        assert!(status.reasons.is_empty());
        assert_eq!(status.closed_connections, 2);
        assert_eq!(status.targets[2].state, "risk_alert");

        // 3. No primary target at all (independent-only): top-level stays primary-absent `"idle"`
        //    with empty primary fields, while the switched independent target updates in `targets`.
        let mut indep_only = crate::commands::AccountGuardStatusDto::initial_for_config(
            &catcloud_core::models::AccountGuardConfig::default(),
        );
        indep_only.enabled = true;
        indep_only.targets = vec![status.targets[2].clone()];
        apply_account_guard_status_switched_clean(
            &mut indep_only,
            Some("grp-indep-2"),
            Some("独立组B"),
            false,
            Some("异常节点B".to_string()),
            "indep-2-clean",
            "纯净节点B",
            3,
            "2026-12-24T12:07:00Z",
        );
        assert_eq!(indep_only.state, "idle");
        assert!(indep_only.active_node_id.is_none());
        assert!(indep_only.active_node_name.is_none());
        assert!(indep_only.reasons.is_empty());
        assert_eq!(indep_only.closed_connections, 0);
        assert_eq!(indep_only.targets[0].state, "switched");
        assert_eq!(indep_only.targets[0].node_id.as_deref(), Some("indep-2-clean"));
        assert_eq!(indep_only.targets[0].closed_connections, 3);
    }

    #[test]
    fn v0328_p1_1_locked_switch_blocks_auto_origins_on_manual_group_but_allows_explicit_manual() {
        // Concurrent automatic switch origins (watchdog failover, account_guard, pool_maintenance
        // slow/cheap/preaccel-return) MUST be rejected once the latest group mode in SQLite is Manual.
        let err_failover = validate_group_switch_origin_mode(
            &MultiGroupMode::Manual,
            SwitchOriginIntent::AutoFailover,
        )
        .expect_err("AutoFailover must be rejected on Manual group");
        assert!(err_failover.starts_with("MANUAL_GROUP_NO_AUTO_SWITCH"));

        let err_return = validate_group_switch_origin_mode(
            &MultiGroupMode::Manual,
            SwitchOriginIntent::AutoReturnManual,
        )
        .expect_err("AutoReturnManual must be rejected on Manual group");
        assert!(err_return.starts_with("MANUAL_GROUP_NO_AUTO_SWITCH"));

        // Explicit user selection (`SwitchOriginIntent::Manual`) MUST always be allowed on Manual.
        assert!(
            validate_group_switch_origin_mode(&MultiGroupMode::Manual, SwitchOriginIntent::Manual)
                .is_ok()
        );

        // Automatic modes continue to allow both manual and automatic origins.
        for mode in [MultiGroupMode::StickyBest, MultiGroupMode::ConditionalPool] {
            for origin in [
                SwitchOriginIntent::Manual,
                SwitchOriginIntent::AutoFailover,
                SwitchOriginIntent::AutoReturnManual,
            ] {
                assert!(
                    validate_group_switch_origin_mode(&mode, origin).is_ok(),
                    "expected mode {mode:?} + origin {origin:?} to be allowed"
                );
            }
        }
    }

    #[test]
    fn switch_next_ranks_chained_after_direct_within_same_instability_tier() {
        let mk_node = |id: &str, chained: bool| ProxyNode {
            id: id.to_string(),
            name: id.to_string(),
            sub_id: "sub-1".to_string(),
            protocol: "trojan".to_string(),
            server: format!("{id}.example.test"),
            port: 443,
            enabled: true,
            multiplier: 1.0,
            chain_dialer: chained.then(|| ChainDialerTarget::Node {
                node_id: "front-1".to_string(),
            }),
            ..Default::default()
        };
        let n_direct_ok = mk_node("n-direct-ok", false);
        let n_direct_instab = mk_node("n-direct-instab", false);
        let n_chain_ok = mk_node("n-chain-ok", true);
        let nodes = vec![n_direct_ok, n_direct_instab, n_chain_ok];

        let mk_snap = |id: &str, lat: f64, up: f64, down: f64, storm: u32| ProbeSnapshot {
            node_id: id.to_string(),
            tested_at: Utc::now().to_rfc3339(),
            ok: true,
            latency_ms: Some(lat),
            up_mbps: Some(up),
            down_mbps: Some(down),
            google_clean: Some(true),
            recent_instability_count: storm,
            recent_storm_count: storm,
            recent_6h_storm_count: storm,
            ..Default::default()
        };
        let mut snaps = HashMap::new();
        snaps.insert("n-direct-ok".into(), mk_snap("n-direct-ok", 120.0, 20.0, 80.0, 0));
        snaps.insert("n-direct-instab".into(), mk_snap("n-direct-instab", 40.0, 90.0, 300.0, 2));
        snaps.insert("n-chain-ok".into(), mk_snap("n-chain-ok", 50.0, 80.0, 250.0, 0));

        let pool = NodeHealthPool::new();
        let now = Instant::now();
        let single_ids: Vec<&str> = rank_switch_next_single_candidates(&nodes, &snaps, &pool, now)
            .into_iter()
            .map(|n| n.id.as_str())
            .collect();
        assert_eq!(single_ids, vec!["n-direct-ok", "n-chain-ok", "n-direct-instab"]);

        let group = MultiGroup {
            id: "g-switch-next".into(),
            name: "切优组".into(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec![
                "n-direct-ok".into(),
                "n-direct-instab".into(),
                "n-chain-ok".into(),
            ],
            ..Default::default()
        };
        let group_ids: Vec<&str> =
            rank_switch_next_group_candidates(&group, &nodes, &snaps, Some(&pool), now)
                .into_iter()
                .map(|n| n.id.as_str())
                .collect();
        assert_eq!(group_ids, vec!["n-direct-ok", "n-chain-ok", "n-direct-instab"]);
    }
}

