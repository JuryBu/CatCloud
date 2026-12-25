use std::collections::{HashMap, HashSet};
use std::time::Instant;

use catcloud_core::core_adapter::config_compiler::{
    CompiledDialerBinding, CompiledRoutingTopology,
};
use catcloud_core::models::{
    AppConfig, MAX_EXPLICIT_CHAIN_DIALER_HOPS, MultiGroup, ProxyNode, RouteTargetMode,
    collect_unavailable_subscription_ids, is_ipv6_only_node, node_instability_tier,
};
use catcloud_core::preaccel::normalize_relay_host_key;
use catcloud_core::strategy::health_pool::{NodeHealthPool, RuntimeDualHealth};
use chrono::{DateTime, Utc};

use crate::commands::{AppState, resolve_verified_primary_group_id};

const REFERENCE_HIGH_LATENCY_MS: f64 = 350.0;
const REFERENCE_MODERATE_LATENCY_MS: f64 = 250.0;
const REFERENCE_HIGH_JITTER_MS: f64 = 80.0;
const REFERENCE_HIGH_LOSS_PCT: f64 = 5.0;
const REFERENCE_FRESH_WINDOW_SECS: i64 = 24 * 3600;
const REFERENCE_FUTURE_CLOCK_SKEW_SECS: i64 = 5 * 60;

fn is_preferred_low_latency_region(region_code: &str) -> bool {
    matches!(
        region_code.trim().to_ascii_uppercase().as_str(),
        "TW" | "HK" | "SG" | "JP" | "US" | "KR"
    )
}

fn region_preference_tier(region_code: &str) -> u8 {
    let trimmed = region_code.trim();
    if trimmed.is_empty() {
        1
    } else if is_preferred_low_latency_region(trimmed) {
        0
    } else {
        2
    }
}

fn is_runtime_cooling_or_failed(
    health_pool: Option<&NodeHealthPool>,
    node_id: &str,
    now_inst: Instant,
) -> bool {
    health_pool.and_then(|pool| pool.get(node_id)).is_some_and(|h| {
        h.is_in_cooldown(now_inst)
            || h.is_in_l1_stall_cooldown(now_inst)
            || h.last_health == Some(RuntimeDualHealth::Failed)
    })
}

fn candidate_latency_and_stability_tiers(
    node: &ProxyNode,
    snap: Option<&catcloud_core::models::ProbeSnapshot>,
    health_pool: Option<&NodeHealthPool>,
    now_inst: Instant,
    now_utc: Option<DateTime<Utc>>,
) -> (u8, u8, u8, u8, u64) {
    let rt_entry = health_pool.and_then(|pool| pool.get(&node.id));
    let rt_instability = health_pool
        .map(|pool| pool.runtime_instability_tier(&node.id, now_inst))
        .unwrap_or(0);
    let live_ms = health_pool
        .and_then(|pool| pool.live_latency_ms_at(&node.id, now_inst))
        .filter(|v| v.is_finite() && *v > 0.0);
    let ewma_ms = rt_entry
        .and_then(|h| h.ewma_latency_ms)
        .filter(|v| v.is_finite() && *v > 0.0);
    let snap_ms = snap
        .and_then(|s| s.latency_ms)
        .filter(|v| v.is_finite() && *v > 0.0);
    let eff_latency_ms = live_ms.or(ewma_ms).or(snap_ms);

    let high_jitter_or_loss = snap.is_some_and(|s| {
        s.jitter_ms
            .is_some_and(|j| j.is_finite() && j >= REFERENCE_HIGH_JITTER_MS)
            || s.loss_pct
                .is_some_and(|l| l.is_finite() && l >= REFERENCE_HIGH_LOSS_PCT)
    });
    let rt_degraded = rt_entry.is_some_and(|h| {
        h.needs_recovery_attention()
            || matches!(
                h.last_health,
                Some(RuntimeDualHealth::Degraded | RuntimeDualHealth::Failed)
            )
    });

    let stability_tier = if node_instability_tier(snap) > 0
        || rt_instability > 0
        || rt_degraded
        || high_jitter_or_loss
    {
        1u8
    } else {
        0u8
    };
    let latency_tier = match eff_latency_ms {
        Some(ms) if ms >= REFERENCE_HIGH_LATENCY_MS => 2u8,
        Some(ms) if ms >= REFERENCE_MODERATE_LATENCY_MS => 1u8,
        Some(_) => 0u8,
        None => 1u8,
    };
    let freshness_tier = match (now_utc, snap) {
        (Some(now), Some(s)) => {
            let raw_ts = s
                .per_probe_tested_at
                .get("builtin_latency")
                .map(String::as_str)
                .filter(|t| !t.trim().is_empty())
                .unwrap_or(s.tested_at.trim());
            match DateTime::parse_from_rfc3339(raw_ts) {
                Ok(parsed) => {
                    let utc = parsed.with_timezone(&Utc);
                    let skew = utc.signed_duration_since(now).num_seconds();
                    let age = now.signed_duration_since(utc).num_seconds();
                    if skew > REFERENCE_FUTURE_CLOCK_SKEW_SECS || age > REFERENCE_FRESH_WINDOW_SECS {
                        1u8
                    } else {
                        0u8
                    }
                }
                Err(_) => 1u8,
            }
        }
        _ => 0u8,
    };
    let region_tier = region_preference_tier(&node.region_code);
    let latency_bucket = eff_latency_ms
        .map(|ms| (ms / 30.0).floor().max(0.0) as u64)
        .unwrap_or(u64::MAX / 2);
    (
        stability_tier,
        latency_tier,
        freshness_tier,
        region_tier,
        latency_bucket,
    )
}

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
    let (nodes, groups, unavailable_subs) = {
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
        let subs = db
            .list_subscriptions()
            .map_err(|_| WaveReferenceError::SnapshotUnavailable)?;
        let unavailable_subs = collect_unavailable_subscription_ids(&subs, chrono::Utc::now());
        (nodes, groups, unavailable_subs)
    };
    let active_primary_gid =
        resolve_verified_primary_group_id(cfg, &groups, &nodes, Some(&topology));
    let Some(group) = groups.iter().find(|g| g.id == group_id) else {
        return Ok(None);
    };
    let is_active_scope = active_primary_gid.as_deref() == Some(group_id) || group.independent_routing;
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
    if unavailable_subs.contains_key(&node.sub_id)
        || node.has_effective_chain_dialer()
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
    let health_pool = st.snapshot_node_health_pool();
    let now_inst = Instant::now();
    let now_utc = Utc::now();
    let (nodes, groups, unavailable_subs, snapshots) = {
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
        let subs = db
            .list_subscriptions()
            .map_err(|_| WaveReferenceError::SnapshotUnavailable)?;
        let unavailable_subs = collect_unavailable_subscription_ids(&subs, now_utc);
        let snapshots = if active_scope_only {
            HashMap::new()
        } else {
            let ids: Vec<_> = nodes
                .iter()
                .filter(|node| !unavailable_subs.contains_key(&node.sub_id))
                .map(|node| node.id.clone())
                .collect();
            db.get_probe_snapshots_batch(&ids, None)
                .map_err(|_| WaveReferenceError::SnapshotUnavailable)?
        };
        (nodes, groups, unavailable_subs, snapshots)
    };
    let eligible = |node: &ProxyNode| {
        node.enabled
            && !unavailable_subs.contains_key(&node.sub_id)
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
    let verified_primary_gid =
        resolve_verified_primary_group_id(cfg, &groups, &nodes, Some(&topology));
    let active_group = verified_primary_gid
        .as_deref()
        .and_then(|group_id| groups.iter().find(|group| group.id == group_id));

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

    // Keep primary route entries strictly separate from auxiliary `independent_routing` entries so
    // an auxiliary direct exit (e.g. a Bolivia listener group) can NEVER outrank the primary
    // route's real chained `GlobalPreAccel` front or falsely claim `is_active_route_entry = true`.
    let mut primary_entries: Vec<(&ProxyNode, Vec<(String, String)>)> = Vec::new();
    match cfg.route_mode {
        RouteTargetMode::Single => {
            if let Some(id) = cfg
                .active_single_node_id
                .as_deref()
                .filter(|id| requested.is_none_or(|expected| expected == *id))
                && let Some(node) = nodes.iter().find(|node| node.enabled && node.id == id)
            {
                primary_entries.push((node, Vec::new()));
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
                primary_entries.push((node, anchor.into_iter().collect()));
            }
        }
    }

    let mut independent_entries: Vec<(&ProxyNode, Vec<(String, String)>)> = Vec::new();
    for group in &groups {
        if verified_primary_gid.as_deref() == Some(group.id.as_str()) {
            continue;
        }
        if group.independent_routing
            && topology.group_names.contains_key(&group.id)
            && let Some((member_id, anchor)) = resolve_select_group_active(group)
            && requested.is_none_or(|expected| expected == member_id)
            && let Some(node) = nodes
                .iter()
                .find(|node| node.enabled && node.id == member_id)
        {
            independent_entries.push((node, anchor.into_iter().collect()));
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
                let rank = |node: &ProxyNode| {
                    let snap = snapshots.get(&node.id);
                    let rt_bad = is_runtime_cooling_or_failed(Some(&health_pool), &node.id, now_inst);
                    let ok_tier: u8 = if rt_bad {
                        3
                    } else {
                        match snap {
                            Some(s) if s.ok => 0,
                            None => 1,
                            Some(_) => 2,
                        }
                    };
                    let (stab, lat, fresh, reg, lat_bucket) = candidate_latency_and_stability_tiers(
                        node,
                        snap,
                        Some(&health_pool),
                        now_inst,
                        Some(now_utc),
                    );
                    let up = snap
                        .filter(|s| s.ok)
                        .and_then(|s| s.up_mbps)
                        .filter(|v| v.is_finite() && *v > 0.0)
                        .unwrap_or(0.0);
                    (ok_tier, stab, lat, fresh, reg, lat_bucket, -up)
                };
                let lr = rank(left);
                let rr = rank(right);
                lr.0.cmp(&rr.0)
                    .then_with(|| lr.1.cmp(&rr.1))
                    .then_with(|| lr.2.cmp(&rr.2))
                    .then_with(|| lr.3.cmp(&rr.3))
                    .then_with(|| lr.4.cmp(&rr.4))
                    .then_with(|| lr.5.cmp(&rr.5))
                    .then_with(|| lr.6.total_cmp(&rr.6))
                    .then_with(|| left.id.cmp(&right.id))
            })
    };

    let sub_eligible_nodes: Vec<ProxyNode> = if unavailable_subs.is_empty() {
        Vec::new()
    } else {
        nodes
            .iter()
            .filter(|n| !unavailable_subs.contains_key(&n.sub_id))
            .cloned()
            .collect()
    };
    let resolve_pool: &[ProxyNode] = if unavailable_subs.is_empty() {
        &nodes
    } else {
        &sub_eligible_nodes
    };

    let resolve_entries = |entries: &[(&ProxyNode, Vec<(String, String)>)],
                           mark_active: bool|
     -> Option<Reference> {
        if let Some((node, anchors)) = entries.iter().find(|(node, _)| eligible(node)) {
            return direct(node, anchors.clone(), mark_active);
        }
        for (landing, outer_anchors) in entries {
            if unavailable_subs.contains_key(&landing.sub_id) {
                continue;
            }
            if let Some((node, mut chain_selections)) =
                resolve_entry(landing, resolve_pool, &groups, &topology)
                && eligible(node)
            {
                let mut selections = outer_anchors.clone();
                selections.append(&mut chain_selections);
                let Some(compiled) = topology.node_names.get(&node.id).cloned() else {
                    continue;
                };
                return Some(Reference {
                    node: node.clone(),
                    compiled,
                    group_selections: selections,
                    is_active_route_entry: mark_active,
                });
            }
        }
        None
    };

    // 1. Always resolve the verified primary route (BOTH direct AND chained front) FIRST so
    //    ordinary A/B probes test the real main business path with `is_active_route_entry = true`.
    if let Some(primary_ref) = resolve_entries(&primary_entries, true) {
        return Ok(Some(primary_ref));
    }

    // 2. When the caller explicitly requested a non-primary independent node (e.g. scoped
    //    diagnostic), resolve it from `independent_entries` WITHOUT promoting it to primary.
    if requested.is_some()
        && let Some(indep_ref) = resolve_entries(&independent_entries, false)
    {
        return Ok(Some(indep_ref));
    }

    // 3. When the primary route does NOT use `GlobalPreAccel` (e.g. Direct/LB/uncompiled),
    //    diagnostic fallbacks prefer healthy low-latency peers and NEVER mark `is_active_route_entry = true`.
    if !active_scope_only {
        if let Some(node) = active_group.and_then(|group| best_peer(Some(&group.member_node_ids))) {
            return Ok(direct(node, Vec::new(), false));
        }
        if let Some(node) = best_peer(None) {
            return Ok(direct(node, Vec::new(), false));
        }
        if let Some(indep_ref) = resolve_entries(&independent_entries, false) {
            return Ok(Some(indep_ref));
        }
        return Ok(None);
    }

    Ok(resolve_entries(&independent_entries, false))
}

/// Host-only physical entry key for independent witness selection (excluding port so two nodes on
/// the same host with different ports can never masquerade as independent physical entries, while
/// keeping `commands::preaccel_exit_entry_host_key`'s `host:port` inhibition granularity intact).
fn normalized_exit_entry_key(node: &ProxyNode) -> String {
    if node.port == 0 {
        return String::new();
    }
    normalize_relay_host_key(&node.server)
}

/// Pure witness selector over an already-filtered eligible node pool:
/// - Excludes `primary` itself, every node sharing `primary`'s normalized physical entry host
///   (e.g. sibling nodes of the same flapping entry cluster or same host on a different port),
///   known-failed snapshots (`ok == false`), and runtime cooling/failed nodes;
/// - Within comparable independence levels (`cross_sub` + bidirectional `>= 3.0 Mbps` > healthy),
///   strictly prefers stable, low-latency (`< 350ms`), fresh, preferred-region (`TW/HK/SG/JP/US/KR`)
///   witnesses ahead of jittery/high-latency or remote-region nodes, deterministically rotating
///   across comparable top-tier witnesses via `cursor`.
#[cfg(test)]
pub(super) fn pick_independent_witness_from_pool<'a>(
    primary: &ProxyNode,
    eligible_nodes: &[&'a ProxyNode],
    snapshots: &HashMap<String, catcloud_core::models::ProbeSnapshot>,
    cursor: usize,
) -> Option<&'a ProxyNode> {
    pick_independent_witness_from_pool_with_health(
        primary,
        eligible_nodes,
        snapshots,
        None,
        Instant::now(),
        None,
        cursor,
    )
}

pub(super) fn pick_independent_witness_from_pool_with_health<'a>(
    primary: &ProxyNode,
    eligible_nodes: &[&'a ProxyNode],
    snapshots: &HashMap<String, catcloud_core::models::ProbeSnapshot>,
    health_pool: Option<&NodeHealthPool>,
    now_inst: Instant,
    now_utc: Option<DateTime<Utc>>,
    cursor: usize,
) -> Option<&'a ProxyNode> {
    let primary_entry = normalized_exit_entry_key(primary);
    let mut ranked: Vec<((u8, u8, u8, u8, u8), &'a ProxyNode)> = eligible_nodes
        .iter()
        .copied()
        .filter(|node| {
            if node.id == primary.id || node.port == 0 {
                return false;
            }
            if is_runtime_cooling_or_failed(health_pool, &node.id, now_inst) {
                return false;
            }
            if snapshots.get(&node.id).is_some_and(|s| !s.ok) {
                return false;
            }
            let entry = normalized_exit_entry_key(node);
            !primary_entry.is_empty() && !entry.is_empty() && entry != primary_entry
        })
        .map(|node| {
            let cross_sub = !primary.sub_id.is_empty()
                && !node.sub_id.is_empty()
                && node.sub_id != primary.sub_id;
            let snap = snapshots.get(&node.id);
            let ok = snap.is_some_and(|s| s.ok);
            let fast_bi = ok
                && snap.is_some_and(|s| {
                    s.up_mbps.is_some_and(|v| v.is_finite() && v >= 3.0)
                        && s.down_mbps.is_some_and(|v| v.is_finite() && v >= 3.0)
                });
            let independence_tier = match (cross_sub, fast_bi, ok) {
                (true, true, _) => 0u8,
                (true, false, true) => 1u8,
                (false, true, _) => 2u8,
                (true, false, false) => 3u8,
                (false, false, true) => 4u8,
                (false, false, false) => 5u8,
            };
            let (stab, lat, fresh, reg, _) = candidate_latency_and_stability_tiers(
                node,
                snap,
                health_pool,
                now_inst,
                now_utc,
            );
            // Prioritize healthy/stable/low-latency (<350ms) ahead of jittery (>=350ms) peers so
            // a 461ms flapping node never shares the top rotation tier with an 85ms healthy peer.
            let health_band = if stab > 0 || lat >= 2 { 1u8 } else { 0u8 };
            ((health_band, independence_tier, lat, fresh, reg), node)
        })
        .collect();
    if ranked.is_empty() {
        return None;
    }
    ranked.sort_by(|(lt, ln), (rt, rn)| lt.cmp(rt).then_with(|| ln.id.cmp(&rn.id)));
    let best_key = ranked[0].0;
    let top_tier: Vec<&'a ProxyNode> = ranked
        .into_iter()
        .take_while(|(k, _)| *k == best_key)
        .map(|(_, n)| n)
        .collect();
    top_tier.get(cursor % top_tier.len()).copied()
}

/// Structured result for independent witness selection so callers strictly distinguish:
/// - `Err(SnapshotUnavailable)` (DB lock/read contention -> `Busy`, NEVER fall back to same-exit);
/// - `PrimaryIneligible` (primary itself became disabled/exhausted/drifted -> `Incomplete`, NEVER fall back);
/// - `NoIndependentEligible` (verified complete pool with eligible primary and truly 0 distinct-host peers -> allow bounded 500ms same-exit recheck);
/// - `Picked(Reference)` (independent witness ready for dual-row corroboration).
pub(super) enum IndependentWitnessChoice {
    Picked(Reference),
    NoIndependentEligible,
    PrimaryIneligible,
}

pub(super) fn select_independent_witness_checked(
    st: &AppState,
    primary: &ProxyNode,
    supports_ipv6: bool,
    cursor: usize,
) -> Result<IndependentWitnessChoice, WaveReferenceError> {
    let (_, topology) = st.routing_snapshot();
    let health_pool = st.snapshot_node_health_pool();
    let now_inst = Instant::now();
    let now_utc = Utc::now();
    let (nodes, unavailable_subs, snapshots) = {
        let db = st
            .storage
            .try_lock()
            .map_err(|_| WaveReferenceError::SnapshotUnavailable)?;
        let nodes = db
            .list_nodes()
            .map_err(|_| WaveReferenceError::SnapshotUnavailable)?;
        let subs = db
            .list_subscriptions()
            .map_err(|_| WaveReferenceError::SnapshotUnavailable)?;
        let unavailable_subs = collect_unavailable_subscription_ids(&subs, now_utc);
        let ids: Vec<String> = nodes
            .iter()
            .filter(|n| !unavailable_subs.contains_key(&n.sub_id))
            .map(|n| n.id.clone())
            .collect();
        let snapshots = db
            .get_probe_snapshots_batch(&ids, None)
            .map_err(|_| WaveReferenceError::SnapshotUnavailable)?;
        (nodes, unavailable_subs, snapshots)
    };
    let primary_live = nodes.iter().find(|n| n.id == primary.id);
    let primary_ok = primary_live.is_some_and(|live_primary| {
        live_primary.enabled
            && !unavailable_subs.contains_key(&live_primary.sub_id)
            && !live_primary.has_effective_chain_dialer()
            && !live_primary.is_udp_only_transport()
            && topology.matches_probe_node(live_primary)
            && live_primary.server == primary.server
            && live_primary.port == primary.port
    });
    if !primary_ok {
        return Ok(IndependentWitnessChoice::PrimaryIneligible);
    }
    let eligible_with_compiled: HashMap<&str, (&ProxyNode, &str)> = nodes
        .iter()
        .filter_map(|node| {
            let compiled = topology.node_names.get(&node.id)?.as_str();
            let ok = node.enabled
                && node.port > 0
                && !unavailable_subs.contains_key(&node.sub_id)
                && !node.has_effective_chain_dialer()
                && !node.is_udp_only_transport()
                && (supports_ipv6 || !is_ipv6_only_node(node))
                && topology.matches_probe_node(node)
                && matches!(
                    topology.bindings.get(&node.id),
                    Some(CompiledDialerBinding::GlobalPreAccel)
                );
            ok.then_some((node.id.as_str(), (node, compiled)))
        })
        .collect();
    let eligible_nodes: Vec<&ProxyNode> = eligible_with_compiled
        .values()
        .map(|(node, _)| *node)
        .collect();
    let Some(witness) = pick_independent_witness_from_pool_with_health(
        primary,
        &eligible_nodes,
        &snapshots,
        Some(&health_pool),
        now_inst,
        Some(now_utc),
        cursor,
    ) else {
        return Ok(IndependentWitnessChoice::NoIndependentEligible);
    };
    let compiled = eligible_with_compiled
        .get(witness.id.as_str())
        .map(|(_, cname)| (*cname).to_string())
        .unwrap_or_else(|| witness.name.clone());
    Ok(IndependentWitnessChoice::Picked(Reference {
        node: witness.clone(),
        compiled,
        group_selections: Vec::new(),
        is_active_route_entry: false,
    }))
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

    #[test]
    fn independent_witness_excludes_same_entry_cluster_and_prefers_healthy_cross_sub() {
        let mk_node = |id: &str, sub: &str, server: &str| -> ProxyNode {
            let mut n = ProxyNode::default();
            n.id = id.into();
            n.sub_id = sub.into();
            n.name = id.into();
            n.enabled = true;
            n.server = server.into();
            n.port = 443;
            n
        };
        let mk_snap = |id: &str, ok: bool, up: f64, down: f64| -> catcloud_core::models::ProbeSnapshot {
            catcloud_core::models::ProbeSnapshot {
                node_id: id.into(),
                tested_at: "2026-12-23T02:00:00Z".into(),
                ok,
                latency_ms: Some(90.0),
                up_mbps: Some(up),
                down_mbps: Some(down),
                google_clean: Some(true),
                ..Default::default()
            }
        };

        let primary_03a = mk_node("tw-03a", "sub-a", "entry-a.example.com");
        let same_entry_02a = mk_node("tw-02a", "sub-a", "ENTRY-A.EXAMPLE.COM");
        let same_sub_diff_entry_05 = mk_node("tw-05", "sub-a", "entry-b.example.com");
        let cross_sub_fast_1 = mk_node("tw-06", "sub-b", "entry-c.example.com");
        let cross_sub_fast_2 = mk_node("tw-07", "sub-b", "entry-d.example.com");

        let pool = [
            &primary_03a,
            &same_entry_02a,
            &same_sub_diff_entry_05,
            &cross_sub_fast_1,
            &cross_sub_fast_2,
        ];
        let mut snaps = HashMap::new();
        snaps.insert("tw-02a".into(), mk_snap("tw-02a", true, 20.0, 20.0));
        snaps.insert("tw-05".into(), mk_snap("tw-05", true, 20.0, 20.0));
        snaps.insert("tw-06".into(), mk_snap("tw-06", true, 12.0, 10.0));
        snaps.insert("tw-07".into(), mk_snap("tw-07", true, 15.0, 11.0));

        // Cursor rotates deterministically across top-tier cross-sub healthy witnesses (`tw-06`, `tw-07`).
        let w0 = pick_independent_witness_from_pool(&primary_03a, &pool, &snaps, 0)
            .expect("must pick cross-sub healthy witness");
        let w1 = pick_independent_witness_from_pool(&primary_03a, &pool, &snaps, 1)
            .expect("must rotate across top tier");
        assert_eq!(w0.id, "tw-06");
        assert_eq!(w1.id, "tw-07");

        // When ONLY same-entry siblings exist, returns `None` (never validates against same flapping entry!).
        let same_entry_only = [&primary_03a, &same_entry_02a];
        assert!(
            pick_independent_witness_from_pool(&primary_03a, &same_entry_only, &snaps, 0).is_none()
        );

        // When cross-sub is unavailable, distinct-entry same-sub healthy node (`tw-05`) is allowed.
        let same_sub_distinct = [&primary_03a, &same_entry_02a, &same_sub_diff_entry_05];
        let w_distinct =
            pick_independent_witness_from_pool(&primary_03a, &same_sub_distinct, &snaps, 0)
                .expect("must pick distinct-entry witness");
        assert_eq!(w_distinct.id, "tw-05");

        // Same host on a DIFFERENT port MUST NOT count as an independent witness (host-only key).
        let mut same_host_diff_port = mk_node("tw-diff-port", "sub-b", "entry-a.example.com");
        same_host_diff_port.port = 8443;
        snaps.insert("tw-diff-port".into(), mk_snap("tw-diff-port", true, 30.0, 30.0));
        let same_host_pool = [&primary_03a, &same_host_diff_port];
        assert!(
            pick_independent_witness_from_pool(&primary_03a, &same_host_pool, &snaps, 0).is_none(),
            "same physical host with a different port must NOT masquerade as an independent witness"
        );
    }

    #[test]
    fn issue2_select_prefers_primary_chained_front_over_direct_independent_group_in_all_orders() {
        use sha2::{Digest, Sha256};

        let make_node = |id: &str, name: &str, server: &str, port: u16, region: &str| -> ProxyNode {
            let mut node = ProxyNode::default();
            node.id = id.into();
            node.sub_id = "sub-test".into();
            node.name = name.into();
            node.enabled = true;
            node.region_code = region.into();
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

        for reverse_group_order in [false, true] {
            let tmp_dir = std::env::temp_dir().join(format!(
                "catcloud-ref-issue2-test-{}",
                uuid::Uuid::new_v4()
            ));
            let paths = catcloud_core::paths::AppPaths::from_data_dir(tmp_dir.clone(), false)
                .expect("init paths");
            let storage = catcloud_core::storage::Storage::open_in_memory().expect("open mem db");

            let mut landing = make_node("tw-landing", "TW Landing", "tw.example.com", 443, "TW");
            landing.chain_dialer = Some(catcloud_core::models::ChainDialerTarget::Node {
                node_id: "hk-front".into(),
            });
            let hk_front = make_node("hk-front", "HK Front", "hk.example.com", 14000, "HK");
            let bolivia = make_node("bo-direct", "🇧🇴玻利维亚", "bo.example.com", 22509, "BO");

            let sub = catcloud_core::models::SubscriptionRecord {
                id: "sub-test".into(),
                name: "Test Sub".into(),
                enabled: true,
                ..Default::default()
            };
            storage.upsert_subscription(&sub).unwrap();
            storage.upsert_node(&landing).unwrap();
            storage.upsert_node(&hk_front).unwrap();
            storage.upsert_node(&bolivia).unwrap();

            let mut grp_tw = MultiGroup::default();
            grp_tw.id = "grp-tw".into();
            grp_tw.name = "TW Main".into();
            grp_tw.active_node_id = Some("tw-landing".into());
            grp_tw.member_node_ids = vec!["tw-landing".into()];

            let mut grp_bo = MultiGroup::default();
            grp_bo.id = "grp-bolivia".into();
            grp_bo.name = "Bolivia Indep".into();
            grp_bo.independent_routing = true;
            grp_bo.active_node_id = Some("bo-direct".into());
            grp_bo.member_node_ids = vec!["bo-direct".into()];

            if reverse_group_order {
                storage.upsert_multi_group(&grp_bo).unwrap();
                storage.upsert_multi_group(&grp_tw).unwrap();
            } else {
                storage.upsert_multi_group(&grp_tw).unwrap();
                storage.upsert_multi_group(&grp_bo).unwrap();
            }

            let mut cfg = AppConfig::default();
            cfg.route_mode = RouteTargetMode::Group;
            cfg.active_group_id = Some("grp-tw".into());
            let job_guard = std::sync::Arc::new(
                catcloud_core::process_guard::JobGuard::new().expect("job guard"),
            );
            let state = AppState::new(paths, cfg.clone(), storage, job_guard);

            let mut topology = CompiledRoutingTopology::default();
            topology.group_names.insert("grp-tw".into(), "TW Main".into());
            topology.group_names.insert("grp-bolivia".into(), "Bolivia Indep".into());
            topology.select_group_ids.insert("grp-tw".into());
            topology.select_group_ids.insert("grp-bolivia".into());
            topology.group_members.insert("grp-tw".into(), vec!["tw-landing".into()]);
            topology.group_members.insert("grp-bolivia".into(), vec!["bo-direct".into()]);
            topology.node_names.insert("tw-landing".into(), "TW Landing".into());
            topology.node_names.insert("hk-front".into(), "HK Front".into());
            topology.node_names.insert("bo-direct".into(), "🇧🇴玻利维亚".into());
            topology.proxy_fingerprints.insert("TW Landing".into(), node_fp(&landing, "TW Landing"));
            topology.proxy_fingerprints.insert("HK Front".into(), node_fp(&hk_front, "HK Front"));
            topology.proxy_fingerprints.insert("🇧🇴玻利维亚".into(), node_fp(&bolivia, "🇧🇴玻利维亚"));
            topology.bindings.insert(
                "tw-landing".into(),
                CompiledDialerBinding::ChainNode {
                    node_id: "hk-front".into(),
                    proxy_name: "HK Front".into(),
                },
            );
            topology.bindings.insert("hk-front".into(), CompiledDialerBinding::GlobalPreAccel);
            topology.bindings.insert("bo-direct".into(), CompiledDialerBinding::GlobalPreAccel);
            state.publish_test_topology(topology.clone());

            // 1. Ordinary A/B (`requested = None`) MUST select `hk-front` (primary chained front)
            //    with `is_active_route_entry = true`, NOT direct independent `bo-direct`!
            let picked = select(&state, &cfg, false, false, None).expect("must pick primary front");
            assert_eq!(picked.node.id, "hk-front", "reverse={reverse_group_order}");
            assert!(picked.is_active_route_entry);
            assert_eq!(
                picked.group_selections,
                vec![("TW Main".to_string(), "TW Landing".to_string())]
            );

            // 2. When primary does NOT use GlobalPreAccel (Direct), borrowed/diagnostic fallback
            //    MUST NOT claim `is_active_route_entry = true`!
            let mut primary_direct_topo = topology.clone();
            primary_direct_topo
                .bindings
                .insert("hk-front".into(), CompiledDialerBinding::Direct);
            state.publish_test_topology(primary_direct_topo.clone());
            let diag = select(&state, &cfg, false, false, None).expect("diagnostic fallback");
            assert!(!diag.is_active_route_entry);

            // 3. Single mode (Direct active single) + direct independent group -> NEVER `is_active_route_entry = true`!
            let mut single_cfg = cfg.clone();
            single_cfg.route_mode = RouteTargetMode::Single;
            single_cfg.active_single_node_id = Some("hk-front".into());
            let single_diag = select(&state, &single_cfg, false, false, None).expect("single diag");
            assert!(!single_diag.is_active_route_entry);

            // 4. Shared node ID belonging to BOTH primary and independent group keeps `is_active_route_entry = true`.
            let mut shared_grp_tw = grp_tw.clone();
            shared_grp_tw.active_node_id = Some("bo-direct".into());
            shared_grp_tw.member_node_ids = vec!["bo-direct".into()];
            {
                let db = state.storage.lock().unwrap();
                db.upsert_multi_group(&shared_grp_tw).unwrap();
            }
            let mut shared_topo = topology.clone();
            shared_topo
                .group_members
                .insert("grp-tw".into(), vec!["bo-direct".into()]);
            state.publish_test_topology(shared_topo);
            let shared_picked = select(&state, &cfg, false, false, None).expect("shared primary");
            assert_eq!(shared_picked.node.id, "bo-direct");
            assert!(shared_picked.is_active_route_entry);
            assert_eq!(
                shared_picked.group_selections,
                vec![("TW Main".to_string(), "🇧🇴玻利维亚".to_string())]
            );

            let _ = std::fs::remove_dir_all(&tmp_dir);
        }
    }

    #[test]
    fn issue8_witness_prefers_low_latency_stable_over_461ms_jitter_and_excludes_failed_or_cooling() {
        let mk_node = |id: &str, sub: &str, server: &str, region: &str| -> ProxyNode {
            let mut n = ProxyNode::default();
            n.id = id.into();
            n.sub_id = sub.into();
            n.name = id.into();
            n.enabled = true;
            n.region_code = region.into();
            n.server = server.into();
            n.port = 443;
            n
        };
        let now_utc = Utc::now();
        let fresh_ts = (now_utc - chrono::Duration::minutes(5)).to_rfc3339();
        let stale_ts = (now_utc - chrono::Duration::days(3)).to_rfc3339();
        let mk_snap = |id: &str, ok: bool, lat: f64, ts: &str| -> catcloud_core::models::ProbeSnapshot {
            catcloud_core::models::ProbeSnapshot {
                node_id: id.into(),
                tested_at: ts.into(),
                ok,
                latency_ms: Some(lat),
                up_mbps: Some(20.0),
                down_mbps: Some(20.0),
                google_clean: Some(true),
                ..Default::default()
            }
        };

        let primary = mk_node("p-01", "sub-a", "entry-p.example.com", "TW");
        let jittery_461 = mk_node("w-461", "sub-b", "entry-j.example.com", "BO");
        let stable_tw = mk_node("w-85", "sub-b", "entry-s.example.com", "TW");
        let failed_peer = mk_node("w-fail", "sub-b", "entry-f.example.com", "HK");
        let cooling_peer = mk_node("w-cool", "sub-b", "entry-c.example.com", "SG");
        let stale_peer = mk_node("w-stale", "sub-b", "entry-old.example.com", "JP");

        let mut snaps = HashMap::new();
        snaps.insert("w-461".into(), mk_snap("w-461", true, 461.0, &fresh_ts));
        snaps.insert("w-85".into(), mk_snap("w-85", true, 85.0, &fresh_ts));
        snaps.insert("w-fail".into(), mk_snap("w-fail", false, 60.0, &fresh_ts));
        snaps.insert("w-cool".into(), mk_snap("w-cool", true, 50.0, &fresh_ts));
        snaps.insert("w-stale".into(), mk_snap("w-stale", true, 75.0, &stale_ts));

        let now_inst = Instant::now();
        let mut pool = NodeHealthPool::new();
        pool.record_session_storm_failure("w-cool", now_inst);

        let candidates = [&primary, &jittery_461, &stable_tw, &failed_peer, &cooling_peer, &stale_peer];
        for cursor in 0..4 {
            let picked = pick_independent_witness_from_pool_with_health(
                &primary,
                &candidates,
                &snaps,
                Some(&pool),
                now_inst,
                Some(now_utc),
                cursor,
            )
            .expect("must pick stable low-latency witness");
            assert_eq!(
                picked.id, "w-85",
                "cursor={cursor}: 85ms fresh TW must beat 461ms BO, stale JP, cooling SG, and failed HK"
            );
        }

        // Known-failed peer alone MUST NOT be picked as healthy witness.
        let failed_only = [&primary, &failed_peer];
        assert!(
            pick_independent_witness_from_pool_with_health(
                &primary,
                &failed_only,
                &snaps,
                Some(&pool),
                now_inst,
                Some(now_utc),
                0,
            )
            .is_none()
        );
    }
}
