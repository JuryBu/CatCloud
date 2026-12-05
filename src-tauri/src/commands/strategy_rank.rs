use std::collections::HashMap;
use std::collections::HashSet;
use std::time::Instant;
use catcloud_core::core_adapter::TrafficTick;
use catcloud_core::models::MultiGroup;
use catcloud_core::models::MultiGroupMode;
use catcloud_core::models::NodeSummary;
use catcloud_core::models::ProbeSnapshot;
use catcloud_core::models::ProxyNode;
use catcloud_core::strategy::evaluator::evaluate_group_candidates_with_runtime;
use catcloud_core::strategy::health_pool::NodeHealthPool;
use catcloud_core::strategy::health_pool::RuntimeDualHealth;

use crate::commands::state::CachedRealtimeMetrics;

/// Return whether `group` intentionally selects from all enabled nodes when
/// `group.member_node_ids` is empty (`ConditionalPool` or explicit `dynamic_filter`).
/// Static / independent-routing groups with empty `member_node_ids` must never silently
/// fall back to the full node pool.
pub(crate) fn group_uses_all_enabled_nodes_when_members_empty(group: &MultiGroup) -> bool {
    matches!(group.mode, MultiGroupMode::ConditionalPool) || group.dynamic_filter.is_some()
}

/// Return whether `node_id` is an enabled, valid member of `group`.
/// When `group.member_node_ids` is non-empty, the node MUST appear in `member_node_ids`.
/// When `group.member_node_ids` is empty, only dynamic/conditional pools match all enabled nodes;
/// empty static or independent-routing groups strictly return `false`.
pub(crate) fn is_valid_group_member(group: &MultiGroup, node_id: &str, nodes: &[ProxyNode]) -> bool {
    let trimmed = node_id.trim();
    if trimmed.is_empty() {
        return false;
    }
    if group.member_node_ids.is_empty() {
        if !group_uses_all_enabled_nodes_when_members_empty(group) {
            return false;
        }
    } else if !group.member_node_ids.iter().any(|id| id == trimmed) {
        return false;
    }
    nodes.iter().any(|n| n.id == trimmed && n.enabled)
}


/// Count distinct enabled nodes eligible inside `group`.
pub fn count_enabled_group_members(group: &MultiGroup, nodes: &[ProxyNode]) -> usize {
    let mut seen = std::collections::HashSet::new();
    if !group.member_node_ids.is_empty() {
        for mid in &group.member_node_ids {
            if let Some(n) = nodes.iter().find(|n| &n.id == mid && n.enabled) {
                seen.insert(n.id.as_str());
            }
        }
    } else if group_uses_all_enabled_nodes_when_members_empty(group) {
        for n in nodes.iter().filter(|n| n.enabled) {
            seen.insert(n.id.as_str());
        }
    }
    seen.len()
}


/// Lightweight equivalent of `count_enabled_group_members` operating on `NodeSummary` rows
/// without deserializing `raw_json`.
pub fn count_enabled_group_members_from_summaries(
    group: &MultiGroup,
    nodes: &[NodeSummary],
) -> usize {
    let mut seen = std::collections::HashSet::new();
    if !group.member_node_ids.is_empty() {
        for mid in &group.member_node_ids {
            if let Some(n) = nodes.iter().find(|n| &n.id == mid && n.enabled) {
                seen.insert(n.id.as_str());
            }
        }
    } else if group_uses_all_enabled_nodes_when_members_empty(group) {
        for n in nodes.iter().filter(|n| n.enabled) {
            seen.insert(n.id.as_str());
        }
    }
    seen.len()
}


/// Resolve the consecutive failure threshold for runtime watchdog failover (`>= 2`).
pub fn group_watchdog_failure_threshold(group: &MultiGroup) -> u32 {
    group
        .trigger_rules
        .iter()
        .map(|r| r.consecutive_failures)
        .min()
        .unwrap_or(2)
        .max(2)
}


/// Resolve the displayable active node for `group`, strictly rejecting ghost `active_node_id`
/// values that have been removed from `group.member_node_ids`.
pub fn resolve_valid_group_active_node<'a>(
    group: &MultiGroup,
    nodes: &'a [ProxyNode],
) -> Option<&'a ProxyNode> {
    if !group.member_node_ids.is_empty() {
        if let Some(active_id) = group
            .active_node_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if group.member_node_ids.iter().any(|m| m == active_id) {
                if let Some(node) = nodes.iter().find(|n| n.id == active_id && n.enabled) {
                    return Some(node);
                }
            }
        }
        return group
            .member_node_ids
            .iter()
            .filter_map(|id| nodes.iter().find(|n| &n.id == id && n.enabled))
            .next()
            .or_else(|| {
                group
                    .member_node_ids
                    .iter()
                    .filter_map(|id| nodes.iter().find(|n| &n.id == id))
                    .next()
            });
    }

    if !group_uses_all_enabled_nodes_when_members_empty(group) {
        return None;
    }

    if let Some(active_id) = group
        .active_node_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(node) = nodes.iter().find(|n| n.id == active_id && n.enabled) {
            return Some(node);
        }
    }
    nodes
        .iter()
        .find(|n| n.enabled)
        .or_else(|| nodes.first())
}


/// Pick the best enabled member node in `group` according to `evaluate_group_candidates`:
/// 1. Highest-scoring healthy candidate (`healthy_candidates`);
/// 2. Highest-scoring `ok` gate-passing candidate (`gate_passed`);
/// 3. Highest-scoring gate-passing candidate when static `hard_gates` are configured;
/// 4. When all members are rejected by `hard_gates` (`gate_passed` empty), keep honoring
///    `evaluate_group_candidates`'s descending score ranking (`gate_rejected`) — preferring
///    `ok` candidates first, then probed/score-distinguished candidates — instead of blindly
///    picking `member_node_ids[0]`;
/// 5. Finally fall back to the next enabled member in group order.
pub fn pick_best_group_candidate(
    group: &MultiGroup,
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    exclude_node_id: Option<&str>,
) -> Option<String> {
    pick_best_group_candidate_with_runtime(
        group,
        nodes,
        snaps,
        exclude_node_id,
        None,
        Instant::now(),
    )
}


/// Return `true` when `snap` explicitly failed an AI/Google/IP-risk check required by
/// `group.hard_gates` or protected by `FallbackPolicy::StrictCircuitBreak`.
/// Unprobed (`None`) fields are never blocked so unprobed pools and legacy ranking stay intact.
pub(crate) fn is_explicitly_google_or_gemini_restricted(
    group: &MultiGroup,
    snap: Option<&ProbeSnapshot>,
) -> bool {
    let Some(snap) = snap else {
        return false;
    };
    let google_bad = snap.google_clean == Some(false);
    let gemini_bad = snap.unlocked_sites.get("gemini") == Some(&false);
    let claude_bad = snap.unlocked_sites.get("claude") == Some(&false);
    let chatgpt_bad = snap.unlocked_sites.get("chatgpt") == Some(&false);
    let windsurf_bad = snap.unlocked_sites.get("windsurf") == Some(&false);
    let proxy_risk_bad = snap.ip_risk_level.as_deref() == Some("proxy_risk");

    if !(google_bad || gemini_bad || claude_bad || chatgpt_bad || windsurf_bad || proxy_risk_bad) {
        return false;
    }
    let gates_lower: Vec<String> = group
        .hard_gates
        .iter()
        .map(|g| g.to_ascii_lowercase())
        .collect();
    let requires_google = gates_lower.iter().any(|g| g.contains("google_clean"));
    let requires_gemini = gates_lower.iter().any(|g| {
        g.contains("gemini")
            || g.contains("ai_studio")
            || g.contains("google_ai")
            || g.contains("antigravity")
    });
    let requires_claude = gates_lower
        .iter()
        .any(|g| g.contains("claude") || g.contains("anthropic"));
    let requires_chatgpt = gates_lower
        .iter()
        .any(|g| g.contains("chatgpt") || g.contains("openai") || g.contains("codex"));
    let requires_windsurf = gates_lower
        .iter()
        .any(|g| g.contains("windsurf") || g.contains("codeium") || g.contains("devin"));
    let requires_ip_clean = gates_lower
        .iter()
        .any(|g| g.contains("ip_clean") || g.contains("ip_risk"));
    let has_ai_or_ip_gate = requires_google
        || requires_gemini
        || requires_claude
        || requires_chatgpt
        || requires_windsurf
        || requires_ip_clean;

    if (requires_google && google_bad)
        || (requires_gemini && gemini_bad)
        || (requires_claude && claude_bad)
        || (requires_chatgpt && chatgpt_bad)
        || (requires_windsurf && windsurf_bad)
        || (has_ai_or_ip_gate && proxy_risk_bad)
    {
        return true;
    }
    group.fallback_policy == catcloud_core::models::FallbackPolicy::StrictCircuitBreak
        && (google_bad || gemini_bad || proxy_risk_bad)
}

/// Soft preference filter for Tier 1-5 fallback: avoid selecting explicitly Google-dirty,
/// AI-restricted (Gemini/Claude/ChatGPT), or high-risk proxy IP nodes whenever any clean
/// candidate is still available.
pub(in crate::commands) fn is_softly_google_or_gemini_restricted(snap: Option<&ProbeSnapshot>) -> bool {
    snap.is_some_and(|s| {
        s.google_clean == Some(false)
            || s.unlocked_sites.get("gemini") == Some(&false)
            || s.unlocked_sites.get("claude") == Some(&false)
            || s.unlocked_sites.get("chatgpt") == Some(&false)
            || s.ip_risk_level.as_deref() == Some("proxy_risk")
    })
}

/// Classify a node's Google/AI purity tier for outer-layer candidate selection:
/// - `0` (Tier 0 — Clean): not currently Google-dirty / AI-restricted / `proxy_risk`, and
///   `recent_google_dirty_count == 0` (unprobed `None` snapshots also stay Tier 0 so unprobed
///   pools preserve legacy semantics without being misclassified as Tier 2).
/// - `1` (Tier 1 — Intermittent dirty history): not currently restricted, but has confirmed
///   Google dirty incidents within the last 24 hours (`recent_google_dirty_count > 0`).
/// - `2` (Tier 2 — Currently dirty or restricted): `google_clean == Some(false)`, confirmed
///   Gemini/Claude/ChatGPT denial, or `ip_risk_level == "proxy_risk"`.
pub(crate) fn google_purity_tier(snap: Option<&ProbeSnapshot>) -> u8 {
    let Some(s) = snap else {
        return 0;
    };
    if is_softly_google_or_gemini_restricted(Some(s)) {
        return 2;
    }
    if s.recent_google_dirty_count > 0 {
        return 1;
    }
    0
}

/// Strictly pick the highest-ranked group backup that is NOT known to be Google-dirty,
/// AI-restricted, or `proxy_risk` (excludes Tier 2, keeping Tier 0 strictly ahead of Tier 1
/// across reachable candidates). Used by one-click "switch to clean node" and account-guard
/// risk failover so known-dirty high-throughput nodes can NEVER beat clean nodes or masquerade
/// as clean fallbacks.
pub(crate) fn pick_strictly_clean_group_candidates_with_runtime(
    group: &MultiGroup,
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    exclude_node_id: Option<&str>,
    cooldowns: &HashSet<String>,
    health_pool: Option<&NodeHealthPool>,
    now: Instant,
    max_candidates: usize,
) -> Vec<String> {
    if max_candidates == 0 {
        return Vec::new();
    }
    let ranked = pick_group_candidates_with_cooldown_and_runtime(
        group,
        nodes,
        snaps,
        exclude_node_id,
        cooldowns,
        health_pool,
        now,
        nodes.len().max(max_candidates),
    );
    ranked
        .into_iter()
        .filter(|id| google_purity_tier(snaps.get(id)) < 2)
        .take(max_candidates)
        .collect()
}

pub fn pick_best_group_candidate_with_runtime(
    group: &MultiGroup,
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    exclude_node_id: Option<&str>,
    health_pool: Option<&NodeHealthPool>,
    now: Instant,
) -> Option<String> {
    let excluded = exclude_node_id.map(str::trim).filter(|s| !s.is_empty());
    let allowed = |id: &str| excluded != Some(id) && is_valid_group_member(group, id, nodes);
    let fallback_allowed = |id: &str| {
        allowed(id) && !is_explicitly_google_or_gemini_restricted(group, snaps.get(id))
    };

    if let Ok(report) = evaluate_group_candidates_with_runtime(group, nodes, snaps, health_pool, now)
    {
        // Outer-layer purity stratification for reachable gate-passing candidates (`Tier 0 > Tier 1 > Tier 2`):
        // as long as ANY reachable gate-passing Tier 0 candidate exists, a whitewashed Tier 1 node
        // with higher throughput or fresher speedtest can NEVER displace it.
        for target_tier in [0u8, 1u8, 2u8] {
            if let Some(best) = report.healthy_candidates.iter().find(|c| {
                c.ok && fallback_allowed(&c.node_id)
                    && google_purity_tier(snaps.get(&c.node_id)) == target_tier
            }) {
                return Some(best.node_id.clone());
            }
            if let Some(best) = report.gate_passed.iter().find(|c| {
                c.ok && fallback_allowed(&c.node_id)
                    && google_purity_tier(snaps.get(&c.node_id)) == target_tier
            }) {
                return Some(best.node_id.clone());
            }
        }
        if !group.hard_gates.is_empty() || health_pool.is_some() {
            for target_tier in [0u8, 1u8, 2u8] {
                if let Some(best) = report.gate_passed.iter().find(|c| {
                    fallback_allowed(&c.node_id)
                        && google_purity_tier(snaps.get(&c.node_id)) == target_tier
                }) {
                    return Some(best.node_id.clone());
                }
            }
        }
        // Fallback when all candidates failed hard gates (e.g. unprobed `keepalive_ok == 1`):
        // never re-admit nodes explicitly proven Google-dirty or Gemini-restricted against the
        // group's gates/circuit-break policy, and prefer Tier 0 > Tier 1 > Tier 2.
        for target_tier in [0u8, 1u8, 2u8] {
            if let Some(best) = report.gate_rejected.iter().find(|c| {
                c.ok && fallback_allowed(&c.node_id)
                    && google_purity_tier(snaps.get(&c.node_id)) == target_tier
            }) {
                return Some(best.node_id.clone());
            }
        }
        let allowed_rejected: Vec<_> = report
            .gate_rejected
            .iter()
            .filter(|c| fallback_allowed(&c.node_id))
            .collect();
        for target_tier in [0u8, 1u8, 2u8] {
            if let Some(best) = allowed_rejected.iter().find(|c| {
                snaps.contains_key(&c.node_id)
                    && c.score.is_finite()
                    && google_purity_tier(snaps.get(&c.node_id)) == target_tier
            }) {
                return Some(best.node_id.clone());
            }
        }
        if let (Some(first), Some(last)) = (allowed_rejected.first(), allowed_rejected.last()) {
            if first.score.is_finite()
                && (!last.score.is_finite() || (first.score - last.score).abs() > 1e-9)
            {
                for target_tier in [0u8, 1u8, 2u8] {
                    if let Some(best) = allowed_rejected.iter().find(|c| {
                        c.score.is_finite()
                            && google_purity_tier(snaps.get(&c.node_id)) == target_tier
                    }) {
                        return Some(best.node_id.clone());
                    }
                }
            }
        }
    }

    let mut enabled_members: Vec<&str> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    if !group.member_node_ids.is_empty() {
        for mid in &group.member_node_ids {
            if let Some(n) = nodes.iter().find(|n| &n.id == mid && n.enabled) {
                if seen.insert(n.id.as_str()) {
                    enabled_members.push(n.id.as_str());
                }
            }
        }
    } else if group_uses_all_enabled_nodes_when_members_empty(group) {
        for n in nodes.iter().filter(|n| n.enabled) {
            if seen.insert(n.id.as_str()) {
                enabled_members.push(n.id.as_str());
            }
        }
    }

    if enabled_members.is_empty() {
        return None;
    }

    let start_idx = excluded
        .and_then(|ex| enabled_members.iter().position(|&id| id == ex))
        .map(|idx| (idx + 1) % enabled_members.len())
        .unwrap_or(0);
    for target_tier in [0u8, 1u8, 2u8] {
        for offset in 0..enabled_members.len() {
            let id = enabled_members[(start_idx + offset) % enabled_members.len()];
            if !fallback_allowed(id) {
                continue;
            }
            if google_purity_tier(snaps.get(id)) != target_tier {
                continue;
            }
            return Some(id.to_string());
        }
    }
    None
}


/// Default sliding window (10 s) for high-throughput failover suppression.
pub(crate) const WATCHDOG_HIGH_THROUGHPUT_WINDOW_MS: i64 = 10_000;

/// Default throughput guard threshold (256 KiB/s) protecting active uploads/downloads.
pub(crate) const WATCHDOG_HIGH_THROUGHPUT_THRESHOLD_BPS: u64 = 256 * 1024;


/// Return `true` when active transfer throughput meets or exceeds `threshold_bps`, checking both
/// the cached real-time rate and the peak rate within `window_ms` of `now_ms` inside
/// `recent_ticks` (so minimizing/hiding the GUI window, which zeroes `cached` on quiet ticks,
/// never disables active transfer protection).
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn is_high_throughput_active(
    cached: &CachedRealtimeMetrics,
    recent_ticks: &[TrafficTick],
    now_ms: i64,
    window_ms: i64,
    threshold_bps: u64,
) -> bool {
    if cached.up_bps.max(cached.down_bps) >= threshold_bps {
        return true;
    }
    let cutoff_ms = now_ms.saturating_sub(window_ms.max(0));
    let upper_ms = now_ms.saturating_add(5_000);
    for tick in recent_ticks {
        if tick.timestamp_ms >= cutoff_ms && tick.timestamp_ms <= upper_ms {
            if tick.up.max(tick.down) >= threshold_bps {
                return true;
            }
        }
    }
    false
}


fn collect_ranked_group_candidates(
    group: &MultiGroup,
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    active_node_id: Option<&str>,
    cooldown_node_ids: &HashSet<String>,
    health_pool: Option<&NodeHealthPool>,
    now: Instant,
    exclude_pool_cooldowns: bool,
    max_candidates: usize,
) -> Vec<String> {
    if max_candidates == 0 {
        return Vec::new();
    }
    let active_trimmed = active_node_id.map(str::trim).filter(|s| !s.is_empty());
    let allowed = |id: &str| {
        active_trimmed != Some(id)
            && !cooldown_node_ids.contains(id)
            && !(exclude_pool_cooldowns && health_pool.is_some_and(|p| p.is_in_cooldown(id, now)))
            && is_valid_group_member(group, id, nodes)
    };
    let fallback_allowed = |id: &str| {
        allowed(id) && !is_explicitly_google_or_gemini_restricted(group, snaps.get(id))
    };

    let mut out: Vec<String> = Vec::with_capacity(max_candidates);
    let mut seen: HashSet<String> = HashSet::new();
    let mut push_candidate = |id: &str, fallback_only: bool| -> bool {
        if out.len() >= max_candidates {
            return true;
        }
        let ok = if fallback_only {
            fallback_allowed(id)
        } else {
            allowed(id)
        };
        if ok && seen.insert(id.to_string()) {
            out.push(id.to_string());
        }
        out.len() >= max_candidates
    };

    if let Ok(report) = evaluate_group_candidates_with_runtime(group, nodes, snaps, health_pool, now)
    {
        // Outer-layer purity stratification (`Tier 0 > Tier 1 > Tier 2`) across reachable
        // gate-passing candidates (`healthy_candidates` -> `gate_passed` with `c.ok`).
        for target_tier in [0u8, 1u8, 2u8] {
            for c in report.healthy_candidates.iter().filter(|c| c.ok) {
                if google_purity_tier(snaps.get(&c.node_id)) != target_tier {
                    continue;
                }
                if push_candidate(&c.node_id, true) {
                    return out;
                }
            }
            for c in report.gate_passed.iter().filter(|c| c.ok) {
                if google_purity_tier(snaps.get(&c.node_id)) != target_tier {
                    continue;
                }
                if push_candidate(&c.node_id, true) {
                    return out;
                }
            }
        }
        // Remaining gate-passing candidates when static hard gates are configured
        // or a runtime health pool is active (preserving shortest-cooldown fallback order).
        if !group.hard_gates.is_empty() || health_pool.is_some() {
            for target_tier in [0u8, 1u8, 2u8] {
                for c in &report.gate_passed {
                    if google_purity_tier(snaps.get(&c.node_id)) != target_tier {
                        continue;
                    }
                    if push_candidate(&c.node_id, true) {
                        return out;
                    }
                }
            }
        }
        // Gate-rejected candidates preserving ok -> probed finite score -> distinct score order,
        // strictly stratified by `Tier 0 > Tier 1 > Tier 2` while excluding explicit gate violations.
        for target_tier in [0u8, 1u8, 2u8] {
            for c in report.gate_rejected.iter().filter(|c| c.ok) {
                if google_purity_tier(snaps.get(&c.node_id)) != target_tier {
                    continue;
                }
                if push_candidate(&c.node_id, true) {
                    return out;
                }
            }
        }
        let allowed_rejected: Vec<_> = report
            .gate_rejected
            .iter()
            .filter(|c| fallback_allowed(&c.node_id))
            .collect();
        for target_tier in [0u8, 1u8, 2u8] {
            for c in allowed_rejected
                .iter()
                .filter(|c| snaps.contains_key(&c.node_id) && c.score.is_finite())
            {
                if google_purity_tier(snaps.get(&c.node_id)) != target_tier {
                    continue;
                }
                if push_candidate(&c.node_id, true) {
                    return out;
                }
            }
        }
        if let (Some(first), Some(last)) = (allowed_rejected.first(), allowed_rejected.last()) {
            if first.score.is_finite()
                && (!last.score.is_finite() || (first.score - last.score).abs() > 1e-9)
            {
                for target_tier in [0u8, 1u8, 2u8] {
                    for c in &allowed_rejected {
                        if !c.score.is_finite() {
                            continue;
                        }
                        if google_purity_tier(snaps.get(&c.node_id)) != target_tier {
                            continue;
                        }
                        if push_candidate(&c.node_id, true) {
                            return out;
                        }
                    }
                }
            }
        }
    }

    // Fallback to enabled member order starting right after `active_node_id`, respecting explicit
    // Google/Gemini gate restrictions and stratifying by `Tier 0 > Tier 1 > Tier 2`.
    let mut enabled_members: Vec<&str> = Vec::new();
    let mut member_seen: HashSet<&str> = HashSet::new();
    if !group.member_node_ids.is_empty() {
        for mid in &group.member_node_ids {
            if let Some(n) = nodes.iter().find(|n| &n.id == mid && n.enabled) {
                if member_seen.insert(n.id.as_str()) {
                    enabled_members.push(n.id.as_str());
                }
            }
        }
    } else if group_uses_all_enabled_nodes_when_members_empty(group) {
        for n in nodes.iter().filter(|n| n.enabled) {
            if member_seen.insert(n.id.as_str()) {
                enabled_members.push(n.id.as_str());
            }
        }
    }

    if enabled_members.is_empty() {
        return out;
    }

    let start_idx = active_trimmed
        .and_then(|aid| enabled_members.iter().position(|&id| id == aid))
        .map(|idx| (idx + 1) % enabled_members.len())
        .unwrap_or(0);
    for target_tier in [0u8, 1u8, 2u8] {
        for offset in 0..enabled_members.len() {
            let id = enabled_members[(start_idx + offset) % enabled_members.len()];
            if google_purity_tier(snaps.get(id)) != target_tier {
                continue;
            }
            if push_candidate(id, true) {
                return out;
            }
        }
    }

    out
}


/// Rank up to `max_candidates` backup nodes for watchdog failover using the same 5-tier priority
/// order as `pick_best_group_candidate`, excluding both `active_node_id` and nodes currently in
/// `cooldown_node_ids` or active runtime cooldown in `health_pool`. If every non-active member is
/// in cooldown, relaxes the cooldown filter as a last resort while still excluding `active_node_id`.
pub(crate) fn pick_group_candidates_with_cooldown_and_runtime(
    group: &MultiGroup,
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    active_node_id: Option<&str>,
    cooldown_node_ids: &HashSet<String>,
    health_pool: Option<&NodeHealthPool>,
    now: Instant,
    max_candidates: usize,
) -> Vec<String> {
    let ranked = collect_ranked_group_candidates(
        group,
        nodes,
        snaps,
        active_node_id,
        cooldown_node_ids,
        health_pool,
        now,
        true,
        max_candidates,
    );
    if !ranked.is_empty() {
        return ranked;
    }
    let has_any_cooldown = !cooldown_node_ids.is_empty()
        || health_pool.is_some_and(|p| !p.is_empty());
    if !has_any_cooldown {
        return ranked;
    }
    let empty = HashSet::new();
    collect_ranked_group_candidates(
        group,
        nodes,
        snaps,
        active_node_id,
        &empty,
        health_pool,
        now,
        false,
        max_candidates,
    )
}


#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn pick_group_candidates_with_cooldown(
    group: &MultiGroup,
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    active_node_id: Option<&str>,
    cooldown_node_ids: &HashSet<String>,
    max_candidates: usize,
) -> Vec<String> {
    pick_group_candidates_with_cooldown_and_runtime(
        group,
        nodes,
        snaps,
        active_node_id,
        cooldown_node_ids,
        None,
        Instant::now(),
        max_candidates,
    )
}


/// Sanitize a group's `active_node_id`: when `!group.member_node_ids.is_empty()` and
/// `group.active_node_id` is missing, removed from `member_node_ids`, or disabled, replace it
/// with the highest-scoring gate-passing candidate via `evaluate_group_candidates_with_runtime`
/// (falling back to the first enabled member, or `None` if no enabled member exists).
/// Returns `true` if `group.active_node_id` was modified.
pub fn sanitize_group_active_node(
    group: &mut MultiGroup,
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
) -> bool {
    sanitize_group_active_node_with_runtime(group, nodes, snaps, None, Instant::now())
}


pub fn sanitize_group_active_node_with_runtime(
    group: &mut MultiGroup,
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    health_pool: Option<&NodeHealthPool>,
    now: Instant,
) -> bool {
    if !group.member_node_ids.is_empty() {
        let current_valid = group
            .active_node_id
            .as_deref()
            .is_some_and(|id| is_valid_group_member(group, id, nodes));
        if current_valid {
            return false;
        }
        let next = pick_best_group_candidate_with_runtime(group, nodes, snaps, None, health_pool, now);
        let mut modified = false;
        if group.active_node_id != next {
            group.active_node_id = next.clone();
            modified = true;
        }
        if next.is_none()
            && group.fallback_policy == catcloud_core::models::FallbackPolicy::StrictCircuitBreak
            && nodes.iter().any(|n| {
                is_valid_group_member(group, &n.id, nodes)
                    && is_explicitly_google_or_gemini_restricted(group, snaps.get(&n.id))
            })
            && group.state != catcloud_core::models::MultiGroupState::CircuitOpen
        {
            group.state = catcloud_core::models::MultiGroupState::CircuitOpen;
            modified = true;
        }
        return modified;
    }

    // Even for dynamic/empty-member groups, clear stale references to deleted or disabled nodes.
    if let Some(active_id) = group.active_node_id.as_deref() {
        if !is_valid_group_member(group, active_id, nodes) {
            let next =
                pick_best_group_candidate_with_runtime(group, nodes, snaps, None, health_pool, now);
            if group.active_node_id != next {
                group.active_node_id = next;
                return true;
            }
        }
    }
    false
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::commands) struct ReconcileSwitchDecision {
    pub(in crate::commands) from_node_id: Option<String>,
    pub(in crate::commands) from_node_name: String,
    pub(in crate::commands) to_node_id: String,
    pub(in crate::commands) to_node_name: String,
    pub(in crate::commands) reason: String,
}


/// Pure strategy reconciler for a multi-group:
/// 1. Always clears ghost/invalid `active_node_id` via `sanitize_group_active_node_with_runtime`.
/// 2. For `StickyBest` / `ConditionalPool` groups, if the current active node is unprobed,
///    failed/disconnected, or violates hard gates while a gate-passing healthy candidate exists,
///    switches to the top-ranked candidate.
/// 3. Respects sticky user choice: if the current active node is already in-group, probed,
///    connected, and passes all hard gates, leaves it untouched to prevent IP drift.
#[cfg_attr(not(test), allow(dead_code))]
pub(in crate::commands) fn reconcile_group_best_node_in_memory(
    group: &mut MultiGroup,
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
) -> Option<ReconcileSwitchDecision> {
    reconcile_group_best_node_in_memory_with_runtime(group, nodes, snaps, None, Instant::now())
}


pub(in crate::commands) fn reconcile_group_best_node_in_memory_with_runtime(
    group: &mut MultiGroup,
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    health_pool: Option<&NodeHealthPool>,
    now: Instant,
) -> Option<ReconcileSwitchDecision> {
    let prev_id = group.active_node_id.clone();
    let prev_name = prev_id
        .as_deref()
        .and_then(|id| nodes.iter().find(|n| n.id == id))
        .map(|n| n.name.clone())
        .or_else(|| prev_id.clone())
        .unwrap_or_else(|| "未选定".to_string());

    let current_valid = prev_id
        .as_deref()
        .is_some_and(|id| is_valid_group_member(group, id, nodes));

    if !current_valid {
        sanitize_group_active_node_with_runtime(group, nodes, snaps, health_pool, now);
        if let Some(to_id) = group.active_node_id.clone() {
            if prev_id.as_deref() != Some(to_id.as_str()) {
                let to_name = nodes
                    .iter()
                    .find(|n| n.id == to_id)
                    .map(|n| n.name.clone())
                    .unwrap_or_else(|| to_id.clone());
                return Some(ReconcileSwitchDecision {
                    from_node_id: prev_id,
                    from_node_name: prev_name,
                    to_node_id: to_id,
                    to_node_name: to_name,
                    reason: "原节点已不在本组或已停用，已自动切换至最优候选节点".to_string(),
                });
            }
        }
        return None;
    }

    if !matches!(
        group.mode,
        MultiGroupMode::StickyBest | MultiGroupMode::ConditionalPool
    ) {
        return None;
    }

    let cur_id = prev_id.as_deref()?;
    let Ok(report) =
        evaluate_group_candidates_with_runtime(group, nodes, snaps, health_pool, now)
    else {
        return None;
    };

    let best = [0u8, 1u8, 2u8]
        .into_iter()
        .find_map(|target_tier| {
            report
                .healthy_candidates
                .iter()
                .find(|c| {
                    c.ok && is_valid_group_member(group, &c.node_id, nodes)
                        && !is_explicitly_google_or_gemini_restricted(group, snaps.get(&c.node_id))
                        && google_purity_tier(snaps.get(&c.node_id)) == target_tier
                })
                .or_else(|| {
                    report.gate_passed.iter().find(|c| {
                        c.ok && is_valid_group_member(group, &c.node_id, nodes)
                            && !is_explicitly_google_or_gemini_restricted(
                                group,
                                snaps.get(&c.node_id),
                            )
                            && google_purity_tier(snaps.get(&c.node_id)) == target_tier
                    })
                })
        })
        .or_else(|| {
            [0u8, 1u8, 2u8].into_iter().find_map(|target_tier| {
                report.gate_rejected.iter().find(|c| {
                    c.ok && is_valid_group_member(group, &c.node_id, nodes)
                        && !is_explicitly_google_or_gemini_restricted(group, snaps.get(&c.node_id))
                        && google_purity_tier(snaps.get(&c.node_id)) == target_tier
                })
            })
        })?;

    if best.node_id == cur_id {
        return None;
    }

    let cur_snap = snaps.get(cur_id);
    let cur_runtime_healthy = health_pool
        .and_then(|p| p.get(cur_id))
        .is_some_and(|h| {
            h.last_health == Some(RuntimeDualHealth::FullHealthy) && !h.is_in_cooldown(now)
        });
    let assessment = report.active_assessment.as_ref();
    let cur_tier = google_purity_tier(cur_snap);
    let best_tier = google_purity_tier(snaps.get(&best.node_id));
    let cur_is_explicitly_restricted = is_explicitly_google_or_gemini_restricted(group, cur_snap);
    // Core-start / reconcile protection: when the active node is a valid enabled member that is
    // not failed and not explicitly Google/AI/proxy-risk restricted at Tier 0, NEVER downgrade
    // it to a Tier 1 (intermittent dirty history) or Tier 2 node merely due to triggered rules
    // (such as stale upload throughput) or non-purity hard-gate/score gaps.
    let block_tier0_downgrade = cur_tier == 0 && !cur_is_explicitly_restricted && best_tier > 0;

    let reason = if cur_snap.is_none() && !cur_runtime_healthy {
        "当前节点尚未测速，已自动选用组内最优合格节点"
    } else if assessment.map_or(cur_snap.is_some_and(|s| !s.ok), |a| a.is_disconnected) {
        "当前节点测速未通过，已自动切换至组内最优健康节点"
    } else if best.passed_hard_gates
        && assessment.is_some_and(|a| !a.passed_hard_gates)
        && !block_tier0_downgrade
    {
        "当前节点未满足本组硬性门禁条件，已自动切换至达标最优节点"
    } else if best.meets_thresholds
        && assessment.is_some_and(|a| a.any_rule_triggered)
        && !block_tier0_downgrade
    {
        "当前节点已触发本组自动切换条件，已切换至达标最优节点"
    } else {
        // Current active node is in-group, probed, healthy, passes all hard gates (or is a clean
        // Tier 0 node protected from downgrading onto Tier 1/2), and triggers no permissible
        // switch rules: preserve sticky selection to avoid IP drift.
        return None;
    };

    group.active_node_id = Some(best.node_id.clone());
    Some(ReconcileSwitchDecision {
        from_node_id: prev_id,
        from_node_name: prev_name,
        to_node_id: best.node_id.clone(),
        to_node_name: best.node_name.clone(),
        reason: reason.to_string(),
    })
}


pub(in crate::commands) fn validate_group_hard_gates(hard_gates: &[String]) -> Result<(), String> {
    for (idx, gate) in hard_gates.iter().enumerate() {
        let trimmed = gate.trim();
        if trimmed.is_empty() {
            continue;
        }
        catcloud_core::strategy::formula::validate_formula(trimmed).map_err(|e| {
            format!(
                "分组第 {} 条硬门禁表达式无效（{trimmed}）：{e}",
                idx + 1
            )
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use catcloud_core::models::TriggerRule;

    fn mk_node(id: &str, name: &str) -> ProxyNode {
        ProxyNode {
            id: id.to_string(),
            sub_id: "sub-1".to_string(),
            name: name.to_string(),
            region_code: "TW".to_string(),
            enabled: true,
            multiplier: 1.0,
            ..Default::default()
        }
    }

    #[test]
    fn google_purity_tier_distinguishes_clean_intermittent_and_currently_dirty() {
        assert_eq!(google_purity_tier(None), 0);

        let t0 = ProbeSnapshot {
            node_id: "tw-04".into(),
            ok: true,
            google_clean: Some(true),
            recent_google_dirty_count: 0,
            ..Default::default()
        };
        assert_eq!(google_purity_tier(Some(&t0)), 0);

        let t1 = ProbeSnapshot {
            node_id: "home-10".into(),
            ok: true,
            google_clean: Some(true),
            recent_google_dirty_count: 3,
            ..Default::default()
        };
        assert_eq!(google_purity_tier(Some(&t1)), 1);

        let t2_google = ProbeSnapshot {
            node_id: "dirty-now".into(),
            ok: true,
            google_clean: Some(false),
            recent_google_dirty_count: 0,
            ..Default::default()
        };
        assert_eq!(google_purity_tier(Some(&t2_google)), 2);

        let mut t2_gemini = t0.clone();
        t2_gemini.unlocked_sites.insert("gemini".into(), false);
        assert_eq!(google_purity_tier(Some(&t2_gemini)), 2);

        let mut t2_proxy_risk = t0;
        t2_proxy_risk.ip_risk_level = Some("proxy_risk".into());
        assert_eq!(google_purity_tier(Some(&t2_proxy_risk)), 2);
    }

    #[test]
    fn core_start_protection_and_outer_tier_ranking_prevent_whitewashed_node_hijack() {
        // Reproduces the 20:04 incident:
        // - Active `台湾 04`: stale upload 1.21 Mbps (< 2.0 trigger rule), 0 Google dirty incidents (Tier 0)
        // - Whitewashed `家宽10`: high upload 59.5 Mbps, currently google_clean=true, but 3 confirmed
        //   Google dirty incidents in the last 24 hours (Tier 1).
        let nodes = vec![mk_node("tw-04", "台湾 04"), mk_node("home-10", "家宽10")];

        let mut snap_tw04 = ProbeSnapshot {
            node_id: "tw-04".into(),
            tested_at: "2026-12-04T11:00:00Z".into(),
            ok: true,
            latency_ms: Some(58.0),
            up_mbps: Some(1.21),
            down_mbps: Some(45.0),
            google_clean: Some(true),
            recent_google_dirty_count: 0,
            ..Default::default()
        };
        snap_tw04.unlocked_sites.insert("gemini".into(), true);

        let mut snap_home10_washed = ProbeSnapshot {
            node_id: "home-10".into(),
            tested_at: "2026-12-04T12:04:00Z".into(),
            ok: true,
            latency_ms: Some(42.0),
            up_mbps: Some(59.5),
            down_mbps: Some(210.0),
            google_clean: Some(true),
            recent_google_dirty_count: 3,
            last_google_dirty_at: Some("2026-12-04T10:30:00Z".into()),
            ..Default::default()
        };
        snap_home10_washed
            .unlocked_sites
            .insert("gemini".into(), true);

        let mut snaps = HashMap::new();
        snaps.insert("tw-04".into(), snap_tw04.clone());
        snaps.insert("home-10".into(), snap_home10_washed.clone());

        let base_group = MultiGroup {
            id: "g-ai-tw".into(),
            name: "台湾 AI 组".into(),
            mode: MultiGroupMode::StickyBest,
            hard_gates: vec![
                "google_clean == 1".into(),
                "site_unlocked(\"gemini\") == 1".into(),
            ],
            trigger_rules: vec![TriggerRule {
                expr: "up_mbps < 2.0".into(),
                consecutive_failures: 2,
                bypass_cooldown_on_disconnect: true,
            }],
            member_node_ids: vec!["tw-04".into(), "home-10".into()],
            active_node_id: Some("tw-04".into()),
            ..Default::default()
        };

        // 1. Reconcile on core start MUST keep clean Tier-0 `台湾 04` despite `up_mbps = 1.21 < 2.0`.
        let mut group_trigger = base_group.clone();
        let dec = reconcile_group_best_node_in_memory(&mut group_trigger, &nodes, &snaps);
        assert!(
            dec.is_none(),
            "reconcile must NOT switch Tier-0 台湾 04 to whitewashed Tier-1 家宽10, got {dec:?}"
        );
        assert_eq!(group_trigger.active_node_id.as_deref(), Some("tw-04"));

        // 2. Even when an upload hard gate (`up_mbps >= 2.0`) fails on `台湾 04`, core-start
        //    protection still refuses to downgrade a clean Tier-0 active node onto a Tier-1 node.
        let mut group_up_gate = base_group.clone();
        group_up_gate.hard_gates.push("up_mbps >= 2.0".into());
        let dec_gate = reconcile_group_best_node_in_memory(&mut group_up_gate, &nodes, &snaps);
        assert!(
            dec_gate.is_none(),
            "reconcile must NOT downgrade clean Tier-0 台湾 04 to Tier-1 家宽10 on non-purity gate, got {dec_gate:?}"
        );
        assert_eq!(group_up_gate.active_node_id.as_deref(), Some("tw-04"));

        // 3. Outer-layer ranking in `pick_best_group_candidate`, `collect_ranked_group_candidates`,
        //    and `pick_strictly_clean_group_candidates_with_runtime` strictly prefers Tier-0 `台湾 04`
        //    over faster whitewashed Tier-1 `家宽10`.
        assert_eq!(
            pick_best_group_candidate(&base_group, &nodes, &snaps, None).as_deref(),
            Some("tw-04")
        );
        let ranked = pick_group_candidates_with_cooldown(
            &base_group,
            &nodes,
            &snaps,
            None,
            &HashSet::new(),
            4,
        );
        assert_eq!(ranked, vec!["tw-04".to_string(), "home-10".to_string()]);
        let strictly_clean = pick_strictly_clean_group_candidates_with_runtime(
            &base_group,
            &nodes,
            &snaps,
            None,
            &HashSet::new(),
            None,
            Instant::now(),
            4,
        );
        assert_eq!(
            strictly_clean,
            vec!["tw-04".to_string(), "home-10".to_string()]
        );

        // 4. Control proof: if `家宽10` had 0 dirty history (old pre-fix blind behavior / genuinely
        //    clean Tier-0 node), reconcile DOES switch from slow `台湾 04` to fast `家宽10`.
        let mut snaps_both_tier0 = snaps.clone();
        snaps_both_tier0
            .get_mut("home-10")
            .unwrap()
            .recent_google_dirty_count = 0;
        let mut group_control = base_group.clone();
        let dec_control =
            reconcile_group_best_node_in_memory(&mut group_control, &nodes, &snaps_both_tier0)
                .expect("genuinely clean Tier-0 fast node must still win when trigger rule fires");
        assert_eq!(dec_control.to_node_id, "home-10");
        assert_eq!(group_control.active_node_id.as_deref(), Some("home-10"));

        // 5. Safety escape hatch: if active `台湾 04` actually disconnects (`ok = false`),
        //    reconcile MUST still fail over to reachable `家宽10`.
        let mut snaps_tw04_down = snaps;
        snaps_tw04_down.get_mut("tw-04").unwrap().ok = false;
        let mut group_down = base_group;
        let dec_down =
            reconcile_group_best_node_in_memory(&mut group_down, &nodes, &snaps_tw04_down)
                .expect("disconnected active node must still fail over to reachable backup");
        assert_eq!(dec_down.to_node_id, "home-10");
        assert_eq!(group_down.active_node_id.as_deref(), Some("home-10"));
    }

    #[test]
    fn empty_static_group_never_falls_back_to_all_nodes_while_dynamic_pool_still_works() {
        let nodes = vec![mk_node("n1", "阿根廷 01"), mk_node("n2", "台湾 02")];
        let summaries: Vec<NodeSummary> = nodes
            .iter()
            .map(|n| NodeSummary {
                id: n.id.clone(),
                sub_id: n.sub_id.clone(),
                name: n.name.clone(),
                region_code: n.region_code.clone(),
                enabled: n.enabled,
                multiplier: n.multiplier,
                ..Default::default()
            })
            .collect();
        let snaps = HashMap::new();

        // 1. Empty static / independent-routing groups (StickyBest & LoadBalance, no dynamic_filter)
        //    must NEVER treat global nodes as members or fall back to the first node in DB.
        for (mode, active_id) in [
            (MultiGroupMode::StickyBest, None),
            (MultiGroupMode::StickyBest, Some("n1".to_string())),
            (MultiGroupMode::LoadBalanceConsistentHash, None),
            (MultiGroupMode::LoadBalanceRoundRobin, Some("n1".to_string())),
        ] {
            let mut empty_static = MultiGroup {
                id: "g-empty-static".into(),
                name: "空独立分流组".into(),
                mode,
                member_node_ids: Vec::new(),
                dynamic_filter: None,
                active_node_id: active_id.clone(),
                independent_routing: true,
                ..Default::default()
            };
            assert!(!group_uses_all_enabled_nodes_when_members_empty(&empty_static));
            assert!(!is_valid_group_member(&empty_static, "n1", &nodes));
            assert!(!is_valid_group_member(&empty_static, "n2", &nodes));
            assert!(resolve_valid_group_active_node(&empty_static, &nodes).is_none());
            assert_eq!(count_enabled_group_members(&empty_static, &nodes), 0);
            assert_eq!(
                count_enabled_group_members_from_summaries(&empty_static, &summaries),
                0
            );
            assert!(pick_best_group_candidate(&empty_static, &nodes, &snaps, None).is_none());
            assert!(
                pick_group_candidates_with_cooldown(
                    &empty_static,
                    &nodes,
                    &snaps,
                    None,
                    &HashSet::new(),
                    4,
                )
                .is_empty()
            );

            let sanitized = sanitize_group_active_node(&mut empty_static, &nodes, &snaps);
            assert_eq!(sanitized, active_id.is_some());
            assert_eq!(empty_static.active_node_id, None);
        }

        // 2. ConditionalPool with empty member_node_ids still operates on all enabled nodes.
        let cond_pool = MultiGroup {
            id: "g-cond".into(),
            name: "条件池".into(),
            mode: MultiGroupMode::ConditionalPool,
            member_node_ids: Vec::new(),
            dynamic_filter: None,
            active_node_id: Some("n2".into()),
            ..Default::default()
        };
        assert!(group_uses_all_enabled_nodes_when_members_empty(&cond_pool));
        assert!(is_valid_group_member(&cond_pool, "n1", &nodes));
        assert!(is_valid_group_member(&cond_pool, "n2", &nodes));
        assert_eq!(
            resolve_valid_group_active_node(&cond_pool, &nodes).map(|n| n.id.as_str()),
            Some("n2")
        );
        assert_eq!(count_enabled_group_members(&cond_pool, &nodes), 2);
        assert_eq!(
            count_enabled_group_members_from_summaries(&cond_pool, &summaries),
            2
        );
        assert!(pick_best_group_candidate(&cond_pool, &nodes, &snaps, None).is_some());

        // 3. StickyBest with explicit dynamic_filter and empty member_node_ids still works.
        let dynamic_filtered = MultiGroup {
            id: "g-dyn".into(),
            name: "动态筛选组".into(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: Vec::new(),
            dynamic_filter: Some(catcloud_core::models::DynamicFilterSpec::default()),
            active_node_id: None,
            ..Default::default()
        };
        assert!(group_uses_all_enabled_nodes_when_members_empty(
            &dynamic_filtered
        ));
        assert!(is_valid_group_member(&dynamic_filtered, "n1", &nodes));
        assert_eq!(
            resolve_valid_group_active_node(&dynamic_filtered, &nodes).map(|n| n.id.as_str()),
            Some("n1")
        );
        assert_eq!(count_enabled_group_members(&dynamic_filtered, &nodes), 2);
        assert!(pick_best_group_candidate(&dynamic_filtered, &nodes, &snaps, None).is_some());
    }
}

