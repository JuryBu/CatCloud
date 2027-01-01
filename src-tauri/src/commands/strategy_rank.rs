use std::collections::HashMap;
use std::collections::HashSet;
use std::time::Instant;
use catcloud_core::core_adapter::TrafficTick;
use catcloud_core::models::ChainFrontResilienceIndex;
use catcloud_core::models::MultiGroup;
use catcloud_core::models::MultiGroupMode;
use catcloud_core::models::NodeSummary;
use catcloud_core::models::ProbeSnapshot;
use catcloud_core::models::ProxyNode;
use catcloud_core::models::SubscriptionRecord;
use catcloud_core::models::SubscriptionUnavailableReason;
use catcloud_core::models::collect_broken_chain_node_ids;
use catcloud_core::models::collect_chain_nodes_blocked_by_unavailable_subs;
use catcloud_core::models::collect_unavailable_subscription_ids;
use catcloud_core::models::node_instability_tier;
use chrono::{DateTime, Utc};
use catcloud_core::strategy::evaluator::TriggerRuleHit;
use catcloud_core::strategy::evaluator::build_eval_context_for_probe;
use catcloud_core::strategy::evaluator::evaluate_group_candidates_with_runtime_and_subs_and_groups;
use catcloud_core::strategy::formula::EvalContext;
use catcloud_core::strategy::formula::FormulaExpr;
use catcloud_core::strategy::health_pool::NodeHealthPool;
use catcloud_core::strategy::health_pool::RuntimeDualHealth;

use crate::commands::state::CachedRealtimeMetrics;

/// Extract single-argument string literals from calls like `fn_name("arg")` or `fn_name('arg')`
/// inside a formula expression. Used to detect unmeasured per-probe/site metrics without altering
/// upstream formula evaluation semantics.
fn extract_formula_call_string_args(expr: &str, fn_name: &str) -> Vec<String> {
    let mut args = Vec::new();
    let bytes = expr.as_bytes();
    let needle = fn_name.as_bytes();
    let mut i = 0usize;
    while i + needle.len() < bytes.len() {
        let matched = bytes[i..].starts_with(needle)
            && (i == 0
                || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'));
        if !matched {
            i += 1;
            continue;
        }
        let mut j = i + needle.len();
        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        if j >= bytes.len() || bytes[j] != b'(' {
            i += 1;
            continue;
        }
        j += 1;
        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        if j >= bytes.len() || (bytes[j] != b'"' && bytes[j] != b'\'') {
            i = j;
            continue;
        }
        let quote = bytes[j];
        j += 1;
        let start = j;
        while j < bytes.len() && bytes[j] != quote {
            j += 1;
        }
        if j < bytes.len() && j > start {
            if let Ok(arg) = std::str::from_utf8(&bytes[start..j]) {
                let trimmed = arg.trim();
                if !trimmed.is_empty() {
                    args.push(trimmed.to_string());
                }
            }
            i = j + 1;
        } else {
            break;
        }
    }
    args
}

fn has_measured_unlocked_site(snap: &ProbeSnapshot, site_name: &str) -> bool {
    let trimmed = site_name.trim();
    let contains_ci = |target: &str| {
        snap.unlocked_sites
            .keys()
            .any(|k| k.eq_ignore_ascii_case(target))
    };
    if contains_ci(trimmed) {
        return true;
    }
    let aliases: &[&str] = match trimmed.to_ascii_lowercase().as_str() {
        "google_ai" => &["gemini", "gemini_aistudio"],
        "gemini" => &["gemini_aistudio", "google_ai"],
        "gemini_aistudio" => &["gemini", "google_ai"],
        _ => &[],
    };
    aliases.iter().any(|alias| contains_ci(alias))
}

fn has_positive_finite(value: Option<f64>) -> bool {
    value.is_some_and(|v| v.is_finite() && v > 0.0)
}

/// Build an evaluation context for a reachable (`snap.ok == true`) active node where *missing /
/// unmeasured* fields (such as cleared or untested `up_mbps == None`, `down_mbps == None`,
/// `keepalive_60s_ok == None`, untested `google_clean`/`ip_clean`/`site_unlocked`) are treated
/// optimistically, while every *measured* value (including explicit `Some(false)` or a real
/// positive slow throughput like `up_mbps = Some(1.21)`) is preserved verbatim.
fn build_optimistic_missing_metric_context(
    group: &MultiGroup,
    node: &ProxyNode,
    snap: &ProbeSnapshot,
    expr: &str,
) -> EvalContext {
    const OPTIMISTIC_UNMEASURED_MBPS: f64 = 1_000_000.0;
    const OPTIMISTIC_UNMEASURED_PING_MS: f64 = 1.0;

    let primary_id = group
        .primary_probe_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let mut ctx = build_eval_context_for_probe(node, Some(snap), primary_id);
    // Active reachability is already verified from `snap.ok` and runtime health before calling
    // this helper; never let a failed throughput `primary_probe_id` masquerade as `ok == false`.
    ctx.ok = snap.ok;

    // Check freshness against the already-filtered `ctx` (which strips latest-failed backfilled
    // historical rates) so a live active node whose latest upload probe failed is treated as
    // having unmeasured fresh throughput rather than `0.0 < threshold`.
    let has_measured_up = ctx.up_mbps.is_finite() && ctx.up_mbps > 0.0;
    if !has_measured_up {
        ctx.up_mbps = OPTIMISTIC_UNMEASURED_MBPS;
    }

    let has_measured_down = ctx.down_mbps.is_finite() && ctx.down_mbps > 0.0;
    if !has_measured_down {
        ctx.down_mbps = OPTIMISTIC_UNMEASURED_MBPS;
    }

    if !has_positive_finite(snap.latency_ms) && !(ctx.ping_ms.is_finite() && ctx.ping_ms > 0.0 && ctx.ping_ms < 9000.0) {
        ctx.ping_ms = OPTIMISTIC_UNMEASURED_PING_MS;
    }

    if snap.keepalive_60s_ok.is_none() {
        ctx.keepalive_ok = true;
    }
    if snap.google_clean.is_none() {
        ctx.google_clean = true;
    }
    if snap.ip_clean.is_none() {
        ctx.ip_clean = true;
    }
    if snap.unlocked_sites.is_empty() {
        ctx.unlocked = true;
    }

    for pid in extract_formula_call_string_args(expr, "probe_up") {
        let measured = ctx.per_probe_up_mbps.get(&pid).copied();
        if !has_positive_finite(measured) {
            if !has_measured_up {
                ctx.per_probe_up_mbps.insert(pid, OPTIMISTIC_UNMEASURED_MBPS);
            } else {
                // Remove zero/non-positive placeholder so formula lookup falls back to positive `ctx.up_mbps`.
                ctx.per_probe_up_mbps.remove(&pid);
            }
        }
    }
    for pid in extract_formula_call_string_args(expr, "probe_down") {
        let measured = ctx.per_probe_down_mbps.get(&pid).copied();
        if !has_positive_finite(measured) {
            if !has_measured_down {
                ctx.per_probe_down_mbps.insert(pid, OPTIMISTIC_UNMEASURED_MBPS);
            } else {
                ctx.per_probe_down_mbps.remove(&pid);
            }
        }
    }
    for pid in extract_formula_call_string_args(expr, "probe_ping") {
        let measured = snap.per_probe_ping_ms.get(&pid).copied();
        if !has_positive_finite(measured) && !has_positive_finite(snap.latency_ms) {
            ctx.per_probe_ping_ms.insert(pid, OPTIMISTIC_UNMEASURED_PING_MS);
        }
    }
    for pid in extract_formula_call_string_args(expr, "probe_ok") {
        if !snap.per_probe_ok.contains_key(&pid) {
            ctx.per_probe_ok.insert(pid, true);
        }
    }
    for site in extract_formula_call_string_args(expr, "site_unlocked") {
        if !has_measured_unlocked_site(snap, &site) {
            ctx.unlocked_sites.insert(site, true);
        }
    }

    ctx
}

fn active_has_measured_hard_gate_failure(
    group: &MultiGroup,
    node: &ProxyNode,
    snap: &ProbeSnapshot,
    failed_gates: &[String],
) -> bool {
    for raw_gate in failed_gates {
        let trimmed = raw_gate.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(parsed) = FormulaExpr::parse(trimmed) else {
            return true;
        };
        let ctx = build_optimistic_missing_metric_context(group, node, snap, trimmed);
        match parsed.eval_bool(&ctx) {
            Ok(false) => return true,
            Ok(true) => continue,
            Err(_) => return true,
        }
    }
    false
}

fn active_has_measured_trigger_rule_hit(
    group: &MultiGroup,
    node: &ProxyNode,
    snap: &ProbeSnapshot,
    triggered_rules: &[TriggerRuleHit],
) -> bool {
    for hit in triggered_rules.iter().filter(|r| r.triggered) {
        let trimmed = hit.expr.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(parsed) = FormulaExpr::parse(trimmed) else {
            return true;
        };
        let ctx = build_optimistic_missing_metric_context(group, node, snap, trimmed);
        match parsed.eval_bool(&ctx) {
            Ok(true) => return true,
            Ok(false) => continue,
            Err(_) => return true,
        }
    }
    false
}

/// Return whether `group` intentionally selects from all enabled nodes when
/// `group.member_node_ids` is empty (`ConditionalPool` or explicit `dynamic_filter`).
/// Static / independent-routing groups with empty `member_node_ids` must never silently
/// fall back to the full node pool.
pub(crate) fn group_uses_all_enabled_nodes_when_members_empty(group: &MultiGroup) -> bool {
    group.mode != MultiGroupMode::Manual
        && (matches!(group.mode, MultiGroupMode::ConditionalPool)
            || group.dynamic_filter.is_some())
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
    let gemini_bad = snap.is_gemini_hard_restricted();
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
        || (requires_gemini && (gemini_bad || google_bad))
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
            || s.is_gemini_hard_restricted()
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
fn group_requires_windsurf_gate(group: &MultiGroup) -> bool {
    group.hard_gates.iter().any(|g| {
        let lower = g.to_ascii_lowercase();
        lower.contains("windsurf")
    })
}

fn is_l1_green_stale_24h_with_windsurf(snap: Option<&ProbeSnapshot>, include_windsurf: bool) -> bool {
    const STALE_SECS: i64 = 24 * 60 * 60;
    const FUTURE_SKEW_SECS: i64 = 5 * 60;
    let Some(s) = snap else {
        return false;
    };
    if s.per_probe_tested_at.is_empty() {
        return false;
    }
    let now = chrono::Utc::now();
    let mut keys: Vec<&'static str> = Vec::with_capacity(5);
    if s.google_clean == Some(true) {
        keys.push("builtin_google_cn");
    }
    if s.unlocked_sites.get("gemini") == Some(&true) || s.is_gemini_web_sorry_captcha_only() {
        keys.push("builtin_unlock_gemini");
    }
    if s.unlocked_sites.get("claude") == Some(&true) {
        keys.push("builtin_unlock_claude");
    }
    if s.unlocked_sites.get("chatgpt") == Some(&true) {
        keys.push("builtin_unlock_chatgpt");
    }
    if include_windsurf && s.unlocked_sites.get("windsurf") == Some(&true) {
        keys.push("builtin_unlock_windsurf");
    }
    if keys.is_empty() {
        return false;
    }
    let mut oldest: Option<chrono::DateTime<chrono::Utc>> = None;
    for pid in keys {
        // When `per_probe_tested_at` is non-empty, ANY claimed positive L1 field missing its
        // own probe timestamp (e.g. legacy cached `google_clean=true` alongside a freshly run
        // single probe) MUST be treated as stale rather than skipped.
        let Some(raw) = s.per_probe_tested_at.get(pid) else {
            return true;
        };
        let Ok(parsed) = chrono::DateTime::parse_from_rfc3339(raw.trim()) else {
            return true;
        };
        let utc = parsed.with_timezone(&chrono::Utc);
        if utc.signed_duration_since(now) > chrono::Duration::seconds(FUTURE_SKEW_SECS) {
            return true;
        }
        oldest = Some(match oldest {
            Some(cur) if cur <= utc => cur,
            _ => utc,
        });
    }
    oldest.is_some_and(|ts| now.signed_duration_since(ts).num_seconds() >= STALE_SECS)
}

/// Return `true` when `snap` carries positive core Google/AI L1 results whose recorded per-probe
/// L1 timestamps are >= 24 hours old, unparseable, significantly in the future (> 5 minutes), or
/// missing from a non-empty `per_probe_tested_at` map (e.g. only fresh L0 `builtin_latency` ran).
/// Excludes `windsurf` by default so background account-guard refreshes (Google + Gemini/Claude/
/// ChatGPT) are never falsely aged out by an older historical Windsurf check.
pub(crate) fn is_l1_green_stale_24h(snap: Option<&ProbeSnapshot>) -> bool {
    is_l1_green_stale_24h_with_windsurf(snap, false)
}

/// Stratify Tier-0 candidates by L1 verification freshness within the same `(purity, transport,
/// instability, bucket)` stratum so freshly verified nodes strictly beat >24h stale cached green
/// nodes, and verified nodes strictly beat never-L1-probed (L0-only) nodes:
/// - `0`: Has positive L1 evidence (`google_clean == Some(true)` or unlocked AI) verified within 24h
///   (or legacy snapshot with empty `per_probe_tested_at`).
/// - `1`: Has positive L1 evidence, but L1 timestamps are >= 24h stale / missing / invalid.
/// - `2`: No positive L1 evidence at all (L0-only / unprobed).
pub(crate) fn l1_freshness_tier_for_group(snap: Option<&ProbeSnapshot>, group: &MultiGroup) -> u8 {
    let Some(s) = snap else {
        return 2;
    };
    let include_windsurf = group_requires_windsurf_gate(group);
    let has_positive_l1 = s.google_clean == Some(true)
        || s.unlocked_sites.get("gemini") == Some(&true)
        || s.is_gemini_web_sorry_captcha_only()
        || s.unlocked_sites.get("claude") == Some(&true)
        || s.unlocked_sites.get("chatgpt") == Some(&true)
        || (include_windsurf && s.unlocked_sites.get("windsurf") == Some(&true));
    if !has_positive_l1 {
        return 2;
    }
    if is_l1_green_stale_24h_with_windsurf(Some(s), include_windsurf) {
        1
    } else {
        0
    }
}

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
    pick_strictly_clean_group_candidates_with_runtime_and_subs_and_groups(
        group,
        nodes,
        snaps,
        exclude_node_id,
        cooldowns,
        health_pool,
        now,
        max_candidates,
        None,
        None,
        None,
        Utc::now(),
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn pick_strictly_clean_group_candidates_with_runtime_and_subs_and_groups(
    group: &MultiGroup,
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    exclude_node_id: Option<&str>,
    cooldowns: &HashSet<String>,
    health_pool: Option<&NodeHealthPool>,
    now: Instant,
    max_candidates: usize,
    subs: Option<&[SubscriptionRecord]>,
    all_nodes: Option<&[ProxyNode]>,
    all_groups: Option<&[MultiGroup]>,
    now_utc: DateTime<Utc>,
) -> Vec<String> {
    if max_candidates == 0 {
        return Vec::new();
    }
    let ranked = pick_group_candidates_with_cooldown_and_runtime_and_subs_and_groups(
        group,
        nodes,
        snaps,
        exclude_node_id,
        cooldowns,
        health_pool,
        now,
        nodes.len().max(max_candidates),
        subs,
        all_nodes,
        all_groups,
        now_utc,
    );
    ranked
        .into_iter()
        .filter(|id| google_purity_tier(snaps.get(id)) < 2)
        .take(max_candidates)
        .collect()
}

pub(in crate::commands) fn effective_node_instability_tier(
    snap: Option<&ProbeSnapshot>,
    health_pool: Option<&NodeHealthPool>,
    node_id: &str,
    now: Instant,
) -> u8 {
    let persisted = node_instability_tier(snap);
    let runtime = health_pool.map_or(0, |p| p.runtime_instability_tier(node_id, now));
    persisted.max(runtime)
}

pub fn pick_best_group_candidate_with_runtime(
    group: &MultiGroup,
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    exclude_node_id: Option<&str>,
    health_pool: Option<&NodeHealthPool>,
    now: Instant,
) -> Option<String> {
    pick_best_group_candidate_with_runtime_and_subs(
        group,
        nodes,
        snaps,
        exclude_node_id,
        health_pool,
        now,
        None,
        None,
        Utc::now(),
    )
}

/// Return ordered `(want_fallback, purity_tier)` passes unifying outer compliance & fallback
/// seat stratification:
/// - When `effective_fallback_split` is active (pool has both primary and fallback members):
///   compliant non-hard-dirty (`purity_tier < 2`) primaries (`0 -> 1`) strictly precede compliant
///   fallbacks (`0 -> 1`), which strictly precede hard-dirty (`purity_tier == 2`) primaries and
///   fallbacks. Thus a compliant `purity_tier == 1` primary is never displaced by a fallback seat,
///   while a healthy fallback seat immediately takes over once every primary is hard-dirty/failed.
/// - When `effective_fallback_split` is false (no fallback seats or all members marked fallback):
///   degrades seamlessly to the legacy `[0, 1, 2]` pass order without deadlocking.
pub(in crate::commands) fn fallback_and_purity_passes(
    effective_fallback_split: bool,
) -> &'static [(bool, u8)] {
    const SPLIT_PASSES: &[(bool, u8)] = &[
        (false, 0),
        (false, 1),
        (true, 0),
        (true, 1),
        (false, 2),
        (true, 2),
    ];
    const PLAIN_PASSES: &[(bool, u8)] = &[(false, 0), (false, 1), (false, 2)];
    if effective_fallback_split {
        SPLIT_PASSES
    } else {
        PLAIN_PASSES
    }
}

pub(in crate::commands) fn group_has_effective_fallback_split_for_nodes(
    group: &MultiGroup,
    nodes: &[ProxyNode],
) -> bool {
    if group.fallback_member_node_ids.is_empty() {
        return false;
    }
    let enabled_pool: HashSet<&str> = nodes
        .iter()
        .filter(|n| n.enabled && is_valid_group_member(group, &n.id, nodes))
        .map(|n| n.id.as_str())
        .collect();
    group.has_effective_fallback_split(&enabled_pool)
}

#[allow(clippy::too_many_arguments)]
pub fn pick_best_group_candidate_with_runtime_and_subs(
    group: &MultiGroup,
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    exclude_node_id: Option<&str>,
    health_pool: Option<&NodeHealthPool>,
    now: Instant,
    subs: Option<&[SubscriptionRecord]>,
    all_nodes: Option<&[ProxyNode]>,
    now_utc: DateTime<Utc>,
) -> Option<String> {
    pick_best_group_candidate_with_runtime_and_subs_and_groups(
        group,
        nodes,
        snaps,
        exclude_node_id,
        health_pool,
        now,
        subs,
        all_nodes,
        None,
        now_utc,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn pick_best_group_candidate_with_runtime_and_subs_and_groups(
    group: &MultiGroup,
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    exclude_node_id: Option<&str>,
    health_pool: Option<&NodeHealthPool>,
    now: Instant,
    subs: Option<&[SubscriptionRecord]>,
    all_nodes: Option<&[ProxyNode]>,
    all_groups: Option<&[MultiGroup]>,
    now_utc: DateTime<Utc>,
) -> Option<String> {
    let excluded = exclude_node_id.map(str::trim).filter(|s| !s.is_empty());
    let node_udp_only: HashMap<&str, bool> = nodes
        .iter()
        .map(|n| (n.id.as_str(), n.is_udp_only_transport()))
        .collect();
    let is_udp_only = |id: &str| node_udp_only.get(id).copied().unwrap_or(false);
    let node_chained: HashMap<&str, bool> = nodes
        .iter()
        .map(|n| (n.id.as_str(), n.has_effective_chain_dialer()))
        .collect();
    let chain_resilience = all_groups.map(|gs| {
        ChainFrontResilienceIndex::build(all_nodes.unwrap_or(nodes), gs, subs, now_utc)
    });
    let is_demoted_chain = |id: &str| {
        let has_chain = node_chained.get(id).copied().unwrap_or(false);
        chain_resilience
            .as_ref()
            .map_or(has_chain, |idx| idx.is_single_front_demoted_by_id(id, has_chain))
    };
    let effective_fallback_split = group_has_effective_fallback_split_for_nodes(group, nodes);
    let fallback_matches = |id: &str, want_fallback: bool| {
        !effective_fallback_split || group.is_fallback_member(id) == want_fallback
    };
    let passes = fallback_and_purity_passes(effective_fallback_split);
    let allowed = |id: &str| excluded != Some(id) && is_valid_group_member(group, id, nodes);
    let fallback_allowed = |id: &str| {
        allowed(id) && !is_explicitly_google_or_gemini_restricted(group, snaps.get(id))
    };

    if let Ok(report) = evaluate_group_candidates_with_runtime_and_subs_and_groups(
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
        for &(want_fallback, target_tier) in passes {
            for want_udp_only in [false, true] {
                for target_instability in [0u8, 1u8] {
                    let freshness_passes: &[u8] = if target_tier == 0 { &[0, 1, 2] } else { &[0] };
                    let captcha_passes: &[bool] =
                        if target_tier == 0 { &[false, true] } else { &[false] };
                    for &want_freshness in freshness_passes {
                        for &want_web_captcha in captcha_passes {
                            for want_chained in [false, true] {
                                if let Some(best) = report.healthy_candidates.iter().find(|c| {
                                    let snap = snaps.get(&c.node_id);
                                    c.ok && fallback_allowed(&c.node_id)
                                        && fallback_matches(&c.node_id, want_fallback)
                                        && google_purity_tier(snap) == target_tier
                                        && is_udp_only(&c.node_id) == want_udp_only
                                        && effective_node_instability_tier(
                                            snap,
                                            health_pool,
                                            &c.node_id,
                                            now,
                                        ) == target_instability
                                        && (target_tier != 0
                                            || (l1_freshness_tier_for_group(snap, group)
                                                == want_freshness
                                                && snap.is_some_and(
                                                    ProbeSnapshot::is_gemini_web_sorry_captcha_any,
                                                ) == want_web_captcha))
                                        && is_demoted_chain(&c.node_id) == want_chained
                                }) {
                                    return Some(best.node_id.clone());
                                }
                            }
                        }
                    }
                    for &want_freshness in freshness_passes {
                        for &want_web_captcha in captcha_passes {
                            for want_chained in [false, true] {
                                if let Some(best) = report.gate_passed.iter().find(|c| {
                                    let snap = snaps.get(&c.node_id);
                                    c.ok && fallback_allowed(&c.node_id)
                                        && fallback_matches(&c.node_id, want_fallback)
                                        && google_purity_tier(snap) == target_tier
                                        && is_udp_only(&c.node_id) == want_udp_only
                                        && effective_node_instability_tier(
                                            snap,
                                            health_pool,
                                            &c.node_id,
                                            now,
                                        ) == target_instability
                                        && (target_tier != 0
                                            || (l1_freshness_tier_for_group(snap, group)
                                                == want_freshness
                                                && snap.is_some_and(
                                                    ProbeSnapshot::is_gemini_web_sorry_captcha_any,
                                                ) == want_web_captcha))
                                        && is_demoted_chain(&c.node_id) == want_chained
                                }) {
                                    return Some(best.node_id.clone());
                                }
                            }
                        }
                    }
                }
            }
        }
        if !group.hard_gates.is_empty() || health_pool.is_some() {
            for &(want_fallback, target_tier) in passes {
                let captcha_passes: &[bool] =
                    if target_tier == 0 { &[false, true] } else { &[false] };
                for &want_web_captcha in captcha_passes {
                    for want_udp_only in [false, true] {
                        for target_instability in [0u8, 1u8] {
                            for want_chained in [false, true] {
                                if let Some(best) = report.gate_passed.iter().find(|c| {
                                    let snap = snaps.get(&c.node_id);
                                    fallback_allowed(&c.node_id)
                                        && fallback_matches(&c.node_id, want_fallback)
                                        && google_purity_tier(snap) == target_tier
                                        && (target_tier != 0
                                            || snap.is_some_and(
                                                ProbeSnapshot::is_gemini_web_sorry_captcha_any,
                                            ) == want_web_captcha)
                                        && is_udp_only(&c.node_id) == want_udp_only
                                        && effective_node_instability_tier(
                                            snap,
                                            health_pool,
                                            &c.node_id,
                                            now,
                                        ) == target_instability
                                        && is_demoted_chain(&c.node_id) == want_chained
                                }) {
                                    return Some(best.node_id.clone());
                                }
                            }
                        }
                    }
                }
            }
        }
        for &(want_fallback, target_tier) in passes {
            for want_udp_only in [false, true] {
                for target_instability in [0u8, 1u8] {
                    let freshness_passes: &[u8] = if target_tier == 0 { &[0, 1, 2] } else { &[0] };
                    let captcha_passes: &[bool] =
                        if target_tier == 0 { &[false, true] } else { &[false] };
                    for &want_freshness in freshness_passes {
                        for &want_web_captcha in captcha_passes {
                            for want_chained in [false, true] {
                                if let Some(best) = report.gate_rejected.iter().find(|c| {
                                    let snap = snaps.get(&c.node_id);
                                    c.ok && fallback_allowed(&c.node_id)
                                        && fallback_matches(&c.node_id, want_fallback)
                                        && google_purity_tier(snap) == target_tier
                                        && is_udp_only(&c.node_id) == want_udp_only
                                        && effective_node_instability_tier(
                                            snap,
                                            health_pool,
                                            &c.node_id,
                                            now,
                                        ) == target_instability
                                        && (target_tier != 0
                                            || (l1_freshness_tier_for_group(snap, group)
                                                == want_freshness
                                                && snap.is_some_and(
                                                    ProbeSnapshot::is_gemini_web_sorry_captcha_any,
                                                ) == want_web_captcha))
                                        && is_demoted_chain(&c.node_id) == want_chained
                                }) {
                                    return Some(best.node_id.clone());
                                }
                            }
                        }
                    }
                }
            }
        }
        let allowed_rejected: Vec<_> = report
            .gate_rejected
            .iter()
            .filter(|c| fallback_allowed(&c.node_id))
            .collect();
        for &(want_fallback, target_tier) in passes {
            for want_udp_only in [false, true] {
                for target_instability in [0u8, 1u8] {
                    for want_chained in [false, true] {
                        if let Some(best) = allowed_rejected.iter().find(|c| {
                            let snap = snaps.get(&c.node_id);
                            snap.is_some_and(ProbeSnapshot::has_real_probe_data)
                                && c.score.is_finite()
                                && fallback_matches(&c.node_id, want_fallback)
                                && google_purity_tier(snap) == target_tier
                                && is_udp_only(&c.node_id) == want_udp_only
                                && effective_node_instability_tier(snap, health_pool, &c.node_id, now)
                                    == target_instability
                                && is_demoted_chain(&c.node_id) == want_chained
                        }) {
                            return Some(best.node_id.clone());
                        }
                    }
                }
            }
        }
        if let (Some(first), Some(last)) = (allowed_rejected.first(), allowed_rejected.last()) {
            if first.score.is_finite()
                && (!last.score.is_finite() || (first.score - last.score).abs() > 1e-9)
            {
                for &(want_fallback, target_tier) in passes {
                    for want_udp_only in [false, true] {
                        for target_instability in [0u8, 1u8] {
                            for want_chained in [false, true] {
                                if let Some(best) = allowed_rejected.iter().find(|c| {
                                    let snap = snaps.get(&c.node_id);
                                    c.score.is_finite()
                                        && fallback_matches(&c.node_id, want_fallback)
                                        && google_purity_tier(snap) == target_tier
                                        && is_udp_only(&c.node_id) == want_udp_only
                                        && effective_node_instability_tier(
                                            snap,
                                            health_pool,
                                            &c.node_id,
                                            now,
                                        ) == target_instability
                                        && is_demoted_chain(&c.node_id) == want_chained
                                }) {
                                    return Some(best.node_id.clone());
                                }
                            }
                        }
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
    for &(want_fallback, target_tier) in passes {
        for want_udp_only in [false, true] {
            for target_instability in [0u8, 1u8] {
                for want_chained in [false, true] {
                    for offset in 0..enabled_members.len() {
                        let id = enabled_members[(start_idx + offset) % enabled_members.len()];
                        if !fallback_allowed(id) || !fallback_matches(id, want_fallback) {
                            continue;
                        }
                        let snap = snaps.get(id);
                        if google_purity_tier(snap) != target_tier
                            || is_udp_only(id) != want_udp_only
                            || effective_node_instability_tier(snap, health_pool, id, now)
                                != target_instability
                            || is_demoted_chain(id) != want_chained
                        {
                            continue;
                        }
                        return Some(id.to_string());
                    }
                }
            }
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


#[allow(clippy::too_many_arguments)]
fn collect_ranked_group_candidates_with_buckets(
    group: &MultiGroup,
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    active_node_id: Option<&str>,
    cooldown_node_ids: &HashSet<String>,
    health_pool: Option<&NodeHealthPool>,
    now: Instant,
    exclude_pool_cooldowns: bool,
    max_candidates: usize,
    subs: Option<&[SubscriptionRecord]>,
    all_nodes: Option<&[ProxyNode]>,
    all_groups: Option<&[MultiGroup]>,
    now_utc: DateTime<Utc>,
) -> Vec<(String, u8)> {
    if max_candidates == 0 {
        return Vec::new();
    }
    let active_trimmed = active_node_id.map(str::trim).filter(|s| !s.is_empty());
    let node_udp_only: HashMap<&str, bool> = nodes
        .iter()
        .map(|n| (n.id.as_str(), n.is_udp_only_transport()))
        .collect();
    let is_udp_only = |id: &str| node_udp_only.get(id).copied().unwrap_or(false);
    let node_chained: HashMap<&str, bool> = nodes
        .iter()
        .map(|n| (n.id.as_str(), n.has_effective_chain_dialer()))
        .collect();
    let chain_resilience = all_groups.map(|gs| {
        ChainFrontResilienceIndex::build(all_nodes.unwrap_or(nodes), gs, subs, now_utc)
    });
    let is_demoted_chain = |id: &str| {
        let has_chain = node_chained.get(id).copied().unwrap_or(false);
        chain_resilience
            .as_ref()
            .map_or(has_chain, |idx| idx.is_single_front_demoted_by_id(id, has_chain))
    };
    let effective_fallback_split = group_has_effective_fallback_split_for_nodes(group, nodes);
    let fallback_matches = |id: &str, want_fallback: bool| {
        !effective_fallback_split || group.is_fallback_member(id) == want_fallback
    };
    let passes = fallback_and_purity_passes(effective_fallback_split);
    let allowed = |id: &str| {
        active_trimmed != Some(id)
            && !cooldown_node_ids.contains(id)
            && !(exclude_pool_cooldowns
                && health_pool.is_some_and(|p| {
                    p.is_in_cooldown(id, now) || p.is_in_l1_stall_cooldown(id, now)
                }))
            && is_valid_group_member(group, id, nodes)
    };
    let fallback_allowed = |id: &str| {
        allowed(id) && !is_explicitly_google_or_gemini_restricted(group, snaps.get(id))
    };

    let mut out: Vec<(String, u8)> = Vec::with_capacity(max_candidates);
    let mut seen: HashSet<String> = HashSet::new();
    let mut push_candidate = |id: &str, fallback_only: bool, bucket: u8| -> bool {
        if out.len() >= max_candidates {
            return true;
        }
        let ok = if fallback_only {
            fallback_allowed(id)
        } else {
            allowed(id)
        };
        if ok && seen.insert(id.to_string()) {
            out.push((id.to_string(), bucket));
        }
        out.len() >= max_candidates
    };

    if let Ok(report) = evaluate_group_candidates_with_runtime_and_subs_and_groups(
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
        for &(want_fallback, target_tier) in passes {
            for want_udp_only in [false, true] {
                for target_instability in [0u8, 1u8] {
                    let freshness_passes: &[u8] = if target_tier == 0 { &[0, 1, 2] } else { &[0] };
                    let captcha_passes: &[bool] =
                        if target_tier == 0 { &[false, true] } else { &[false] };
                    for &want_freshness in freshness_passes {
                        for &want_web_captcha in captcha_passes {
                            for want_chained in [false, true] {
                                for c in report.healthy_candidates.iter().filter(|c| c.ok) {
                                    let snap = snaps.get(&c.node_id);
                                    if !fallback_matches(&c.node_id, want_fallback)
                                        || google_purity_tier(snap) != target_tier
                                        || is_udp_only(&c.node_id) != want_udp_only
                                        || effective_node_instability_tier(
                                            snap,
                                            health_pool,
                                            &c.node_id,
                                            now,
                                        ) != target_instability
                                        || (target_tier == 0
                                            && (l1_freshness_tier_for_group(snap, group)
                                                != want_freshness
                                                || snap.is_some_and(
                                                    ProbeSnapshot::is_gemini_web_sorry_captcha_any,
                                                ) != want_web_captcha))
                                        || is_demoted_chain(&c.node_id) != want_chained
                                    {
                                        continue;
                                    }
                                    if push_candidate(&c.node_id, true, 0) {
                                        return out;
                                    }
                                }
                            }
                        }
                    }
                    for &want_freshness in freshness_passes {
                        for &want_web_captcha in captcha_passes {
                            for want_chained in [false, true] {
                                for c in report.gate_passed.iter().filter(|c| c.ok) {
                                    let snap = snaps.get(&c.node_id);
                                    if !fallback_matches(&c.node_id, want_fallback)
                                        || google_purity_tier(snap) != target_tier
                                        || is_udp_only(&c.node_id) != want_udp_only
                                        || effective_node_instability_tier(
                                            snap,
                                            health_pool,
                                            &c.node_id,
                                            now,
                                        ) != target_instability
                                        || (target_tier == 0
                                            && (l1_freshness_tier_for_group(snap, group)
                                                != want_freshness
                                                || snap.is_some_and(
                                                    ProbeSnapshot::is_gemini_web_sorry_captcha_any,
                                                ) != want_web_captcha))
                                        || is_demoted_chain(&c.node_id) != want_chained
                                    {
                                        continue;
                                    }
                                    if push_candidate(&c.node_id, true, 1) {
                                        return out;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        if !group.hard_gates.is_empty() || health_pool.is_some() {
            for &(want_fallback, target_tier) in passes {
                let captcha_passes: &[bool] =
                    if target_tier == 0 { &[false, true] } else { &[false] };
                for &want_web_captcha in captcha_passes {
                    for want_udp_only in [false, true] {
                        for target_instability in [0u8, 1u8] {
                            for want_chained in [false, true] {
                                for c in &report.gate_passed {
                                    let snap = snaps.get(&c.node_id);
                                    if !fallback_matches(&c.node_id, want_fallback)
                                        || google_purity_tier(snap) != target_tier
                                        || (target_tier == 0
                                            && snap.is_some_and(
                                                ProbeSnapshot::is_gemini_web_sorry_captcha_any,
                                            ) != want_web_captcha)
                                        || is_udp_only(&c.node_id) != want_udp_only
                                        || effective_node_instability_tier(
                                            snap,
                                            health_pool,
                                            &c.node_id,
                                            now,
                                        ) != target_instability
                                        || is_demoted_chain(&c.node_id) != want_chained
                                    {
                                        continue;
                                    }
                                    if push_candidate(&c.node_id, true, 2) {
                                        return out;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        for &(want_fallback, target_tier) in passes {
            for want_udp_only in [false, true] {
                for target_instability in [0u8, 1u8] {
                    let freshness_passes: &[u8] = if target_tier == 0 { &[0, 1, 2] } else { &[0] };
                    let captcha_passes: &[bool] =
                        if target_tier == 0 { &[false, true] } else { &[false] };
                    for &want_freshness in freshness_passes {
                        for &want_web_captcha in captcha_passes {
                            for want_chained in [false, true] {
                                for c in report.gate_rejected.iter().filter(|c| c.ok) {
                                    let snap = snaps.get(&c.node_id);
                                    if !fallback_matches(&c.node_id, want_fallback)
                                        || google_purity_tier(snap) != target_tier
                                        || is_udp_only(&c.node_id) != want_udp_only
                                        || effective_node_instability_tier(
                                            snap,
                                            health_pool,
                                            &c.node_id,
                                            now,
                                        ) != target_instability
                                        || (target_tier == 0
                                            && (l1_freshness_tier_for_group(snap, group)
                                                != want_freshness
                                                || snap.is_some_and(
                                                    ProbeSnapshot::is_gemini_web_sorry_captcha_any,
                                                ) != want_web_captcha))
                                        || is_demoted_chain(&c.node_id) != want_chained
                                    {
                                        continue;
                                    }
                                    if push_candidate(&c.node_id, true, 3) {
                                        return out;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        let allowed_rejected: Vec<_> = report
            .gate_rejected
            .iter()
            .filter(|c| fallback_allowed(&c.node_id))
            .collect();
        for &(want_fallback, target_tier) in passes {
            for want_udp_only in [false, true] {
                for target_instability in [0u8, 1u8] {
                    for want_chained in [false, true] {
                        for c in allowed_rejected.iter().filter(|c| {
                            snaps
                                .get(&c.node_id)
                                .is_some_and(ProbeSnapshot::has_real_probe_data)
                                && c.score.is_finite()
                        }) {
                            let snap = snaps.get(&c.node_id);
                            if !fallback_matches(&c.node_id, want_fallback)
                                || google_purity_tier(snap) != target_tier
                                || is_udp_only(&c.node_id) != want_udp_only
                                || effective_node_instability_tier(snap, health_pool, &c.node_id, now)
                                    != target_instability
                                || is_demoted_chain(&c.node_id) != want_chained
                            {
                                continue;
                            }
                            if push_candidate(&c.node_id, true, 4) {
                                return out;
                            }
                        }
                    }
                }
            }
        }
        if let (Some(first), Some(last)) = (allowed_rejected.first(), allowed_rejected.last()) {
            if first.score.is_finite()
                && (!last.score.is_finite() || (first.score - last.score).abs() > 1e-9)
            {
                for &(want_fallback, target_tier) in passes {
                    for want_udp_only in [false, true] {
                        for target_instability in [0u8, 1u8] {
                            for want_chained in [false, true] {
                                for c in &allowed_rejected {
                                    if !c.score.is_finite() {
                                        continue;
                                    }
                                    let snap = snaps.get(&c.node_id);
                                    if !fallback_matches(&c.node_id, want_fallback)
                                        || google_purity_tier(snap) != target_tier
                                        || is_udp_only(&c.node_id) != want_udp_only
                                        || effective_node_instability_tier(
                                            snap,
                                            health_pool,
                                            &c.node_id,
                                            now,
                                        ) != target_instability
                                        || is_demoted_chain(&c.node_id) != want_chained
                                    {
                                        continue;
                                    }
                                    if push_candidate(&c.node_id, true, 4) {
                                        return out;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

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
    for &(want_fallback, target_tier) in passes {
        for want_udp_only in [false, true] {
            for target_instability in [0u8, 1u8] {
                for want_chained in [false, true] {
                    for offset in 0..enabled_members.len() {
                        let id = enabled_members[(start_idx + offset) % enabled_members.len()];
                        if !fallback_matches(id, want_fallback) {
                            continue;
                        }
                        let snap = snaps.get(id);
                        if google_purity_tier(snap) != target_tier
                            || is_udp_only(id) != want_udp_only
                            || effective_node_instability_tier(snap, health_pool, id, now)
                                != target_instability
                            || is_demoted_chain(id) != want_chained
                        {
                            continue;
                        }
                        if push_candidate(id, true, 5) {
                            return out;
                        }
                    }
                }
            }
        }
    }

    out
}


/// Rank up to `max_candidates` backup nodes for watchdog failover, preserving the exact health/gate
/// stratum bucket (`0..=5`) for each candidate so outer failover prioritization (e.g. provider
/// diversification and pre-acceleration preference) never promotes `gate_rejected` or unhealthy
/// nodes ahead of healthy gate-passing nodes.
#[cfg_attr(not(test), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn pick_group_candidates_with_buckets_and_runtime(
    group: &MultiGroup,
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    active_node_id: Option<&str>,
    cooldown_node_ids: &HashSet<String>,
    health_pool: Option<&NodeHealthPool>,
    now: Instant,
    max_candidates: usize,
) -> Vec<(String, u8)> {
    pick_group_candidates_with_buckets_and_runtime_and_subs(
        group,
        nodes,
        snaps,
        active_node_id,
        cooldown_node_ids,
        health_pool,
        now,
        max_candidates,
        None,
        None,
        Utc::now(),
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn pick_group_candidates_with_buckets_and_runtime_and_subs(
    group: &MultiGroup,
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    active_node_id: Option<&str>,
    cooldown_node_ids: &HashSet<String>,
    health_pool: Option<&NodeHealthPool>,
    now: Instant,
    max_candidates: usize,
    subs: Option<&[SubscriptionRecord]>,
    all_nodes: Option<&[ProxyNode]>,
    now_utc: DateTime<Utc>,
) -> Vec<(String, u8)> {
    pick_group_candidates_with_buckets_and_runtime_and_subs_and_groups(
        group,
        nodes,
        snaps,
        active_node_id,
        cooldown_node_ids,
        health_pool,
        now,
        max_candidates,
        subs,
        all_nodes,
        None,
        now_utc,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn pick_group_candidates_with_buckets_and_runtime_and_subs_and_groups(
    group: &MultiGroup,
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    active_node_id: Option<&str>,
    cooldown_node_ids: &HashSet<String>,
    health_pool: Option<&NodeHealthPool>,
    now: Instant,
    max_candidates: usize,
    subs: Option<&[SubscriptionRecord]>,
    all_nodes: Option<&[ProxyNode]>,
    all_groups: Option<&[MultiGroup]>,
    now_utc: DateTime<Utc>,
) -> Vec<(String, u8)> {
    let ranked = collect_ranked_group_candidates_with_buckets(
        group,
        nodes,
        snaps,
        active_node_id,
        cooldown_node_ids,
        health_pool,
        now,
        true,
        max_candidates,
        subs,
        all_nodes,
        all_groups,
        now_utc,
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
    collect_ranked_group_candidates_with_buckets(
        group,
        nodes,
        snaps,
        active_node_id,
        &empty,
        health_pool,
        now,
        false,
        max_candidates,
        subs,
        all_nodes,
        all_groups,
        now_utc,
    )
}


/// Rank up to `max_candidates` backup nodes for watchdog failover using the same 5-tier priority
/// order as `pick_best_group_candidate`, excluding both `active_node_id` and nodes currently in
/// `cooldown_node_ids` or active runtime cooldown in `health_pool`. If every non-active member is
/// in cooldown, relaxes the cooldown filter as a last resort while still excluding `active_node_id`.
#[cfg_attr(not(test), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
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
    pick_group_candidates_with_cooldown_and_runtime_and_subs(
        group,
        nodes,
        snaps,
        active_node_id,
        cooldown_node_ids,
        health_pool,
        now,
        max_candidates,
        None,
        None,
        Utc::now(),
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn pick_group_candidates_with_cooldown_and_runtime_and_subs(
    group: &MultiGroup,
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    active_node_id: Option<&str>,
    cooldown_node_ids: &HashSet<String>,
    health_pool: Option<&NodeHealthPool>,
    now: Instant,
    max_candidates: usize,
    subs: Option<&[SubscriptionRecord]>,
    all_nodes: Option<&[ProxyNode]>,
    now_utc: DateTime<Utc>,
) -> Vec<String> {
    pick_group_candidates_with_cooldown_and_runtime_and_subs_and_groups(
        group,
        nodes,
        snaps,
        active_node_id,
        cooldown_node_ids,
        health_pool,
        now,
        max_candidates,
        subs,
        all_nodes,
        None,
        now_utc,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn pick_group_candidates_with_cooldown_and_runtime_and_subs_and_groups(
    group: &MultiGroup,
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    active_node_id: Option<&str>,
    cooldown_node_ids: &HashSet<String>,
    health_pool: Option<&NodeHealthPool>,
    now: Instant,
    max_candidates: usize,
    subs: Option<&[SubscriptionRecord]>,
    all_nodes: Option<&[ProxyNode]>,
    all_groups: Option<&[MultiGroup]>,
    now_utc: DateTime<Utc>,
) -> Vec<String> {
    pick_group_candidates_with_buckets_and_runtime_and_subs_and_groups(
        group,
        nodes,
        snaps,
        active_node_id,
        cooldown_node_ids,
        health_pool,
        now,
        max_candidates,
        subs,
        all_nodes,
        all_groups,
        now_utc,
    )
    .into_iter()
    .map(|(id, _)| id)
    .collect()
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


/// Summary of nodes gracefully excluded from healthy auto-selection / guard sweeps because
/// their subscription is exhausted/expired or their explicit chain upstream is missing/broken.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct SelectionExclusionSummary {
    pub(crate) exhausted_sub_nodes: usize,
    pub(crate) expired_sub_nodes: usize,
    pub(crate) broken_chain_nodes: usize,
    pub(crate) all_excluded_fallback: bool,
}

/// Produce a selection-time node view for `group` that gracefully excludes nodes whose owning
/// subscription (or sole chain upstream) is definitively exhausted/expired, or whose explicit
/// `chain_dialer` target is broken/missing, WITHOUT deleting subscriptions or group members.
///
/// Safety net: if every enabled candidate in `group` would be excluded, falls back to the
/// original `nodes` slice (setting `all_excluded_fallback = true`) so the group never degrades
/// into an empty pool.
pub(crate) fn effective_nodes_for_group_selection(
    group: &MultiGroup,
    nodes: &[ProxyNode],
    subs: &[SubscriptionRecord],
    all_groups: &[MultiGroup],
    now_utc: DateTime<Utc>,
) -> (Vec<ProxyNode>, SelectionExclusionSummary) {
    let unavailable_subs = collect_unavailable_subscription_ids(subs, now_utc);
    let broken_chain_ids = collect_broken_chain_node_ids(nodes, all_groups);
    let chain_blocked_by_sub =
        collect_chain_nodes_blocked_by_unavailable_subs(nodes, all_groups, &unavailable_subs);

    if unavailable_subs.is_empty() && broken_chain_ids.is_empty() {
        return (nodes.to_vec(), SelectionExclusionSummary::default());
    }

    let mut summary = SelectionExclusionSummary::default();
    let mut broken_excluded_ids: HashSet<&str> = HashSet::new();
    let mut sub_excluded_ids: HashSet<&str> = HashSet::new();
    let mut healthy_candidate_count = 0usize;

    for node in nodes {
        if !node.enabled || !is_valid_group_member(group, &node.id, nodes) {
            continue;
        }
        if broken_chain_ids.contains(&node.id) {
            summary.broken_chain_nodes += 1;
            broken_excluded_ids.insert(node.id.as_str());
        } else if let Some(&reason) = unavailable_subs
            .get(&node.sub_id)
            .or_else(|| chain_blocked_by_sub.get(&node.id))
        {
            match reason {
                SubscriptionUnavailableReason::Exhausted => summary.exhausted_sub_nodes += 1,
                SubscriptionUnavailableReason::Expired => summary.expired_sub_nodes += 1,
            }
            sub_excluded_ids.insert(node.id.as_str());
        } else {
            healthy_candidate_count += 1;
        }
    }

    if broken_excluded_ids.is_empty() && sub_excluded_ids.is_empty() {
        return (nodes.to_vec(), summary);
    }

    if healthy_candidate_count == 0 {
        summary.all_excluded_fallback = true;
        // Safety net: if non-broken members exist (even from exhausted/expired subs), keep
        // broken-chain landing nodes excluded so they NEVER silently fall back to direct egress!
        if !sub_excluded_ids.is_empty() && !broken_excluded_ids.is_empty() {
            let filtered = nodes
                .iter()
                .map(|node| {
                    if broken_excluded_ids.contains(node.id.as_str()) {
                        let mut cloned = node.clone();
                        cloned.enabled = false;
                        cloned
                    } else {
                        node.clone()
                    }
                })
                .collect();
            return (filtered, summary);
        }
        return (nodes.to_vec(), summary);
    }

    let filtered = nodes
        .iter()
        .map(|node| {
            if broken_excluded_ids.contains(node.id.as_str())
                || sub_excluded_ids.contains(node.id.as_str())
            {
                let mut cloned = node.clone();
                cloned.enabled = false;
                cloned
            } else {
                node.clone()
            }
        })
        .collect();
    (filtered, summary)
}

/// Filter `nodes` for single-node "switch next best" selection, avoiding nodes whose subscription
/// (or sole chain upstream) is exhausted/expired or whose chain dialer is broken. Falls back to
/// non-broken nodes first (then original list) if every enabled node is unavailable.
pub(crate) fn effective_nodes_for_single_selection(
    nodes: &[ProxyNode],
    subs: &[SubscriptionRecord],
    all_groups: &[MultiGroup],
    now_utc: DateTime<Utc>,
) -> Vec<ProxyNode> {
    let unavailable_subs = collect_unavailable_subscription_ids(subs, now_utc);
    let broken_chain_ids = collect_broken_chain_node_ids(nodes, all_groups);
    let chain_blocked_by_sub =
        collect_chain_nodes_blocked_by_unavailable_subs(nodes, all_groups, &unavailable_subs);
    if unavailable_subs.is_empty() && broken_chain_ids.is_empty() {
        return nodes.to_vec();
    }
    let mut broken_ids: HashSet<&str> = HashSet::new();
    let mut sub_ids: HashSet<&str> = HashSet::new();
    let mut healthy_count = 0usize;
    for node in nodes.iter().filter(|n| n.enabled) {
        if broken_chain_ids.contains(&node.id) {
            broken_ids.insert(node.id.as_str());
        } else if unavailable_subs.contains_key(&node.sub_id)
            || chain_blocked_by_sub.contains_key(&node.id)
        {
            sub_ids.insert(node.id.as_str());
        } else {
            healthy_count += 1;
        }
    }
    if healthy_count == 0 {
        if !sub_ids.is_empty() && !broken_ids.is_empty() {
            return nodes
                .iter()
                .map(|n| {
                    let mut c = n.clone();
                    if broken_ids.contains(n.id.as_str()) {
                        c.enabled = false;
                    }
                    c
                })
                .collect();
        }
        return nodes.to_vec();
    }
    nodes
        .iter()
        .map(|n| {
            let mut c = n.clone();
            if broken_ids.contains(n.id.as_str()) || sub_ids.contains(n.id.as_str()) {
                c.enabled = false;
            }
            c
        })
        .collect()
}

/// Explain why a specific active node should be gracefully rotated out when healthy alternatives
/// exist in the same group (returns `None` if the node's subscription and chain upstream are healthy).
pub(crate) fn active_node_unavailable_reason_zh(
    active_node_id: &str,
    nodes: &[ProxyNode],
    subs: &[SubscriptionRecord],
    all_groups: &[MultiGroup],
    now_utc: DateTime<Utc>,
) -> Option<String> {
    let node = nodes.iter().find(|n| n.id == active_node_id)?;
    let unavailable_subs = collect_unavailable_subscription_ids(subs, now_utc);
    let broken_chain_ids = collect_broken_chain_node_ids(nodes, all_groups);
    if broken_chain_ids.contains(&node.id) {
        return Some("链式前置节点已下线或失效（已保留链式意图，自动避让直连）".to_string());
    }
    if let Some(&reason) = unavailable_subs.get(&node.sub_id) {
        let sub_name = subs
            .iter()
            .find(|s| s.id == node.sub_id)
            .map(|s| s.name.as_str())
            .unwrap_or("所属订阅");
        return Some(format!("订阅「{sub_name}」{}，已自动避让", reason.label_zh()));
    }
    let chain_blocked =
        collect_chain_nodes_blocked_by_unavailable_subs(nodes, all_groups, &unavailable_subs);
    if let Some(&reason) = chain_blocked.get(&node.id) {
        return Some(format!(
            "链式前置所属订阅{}，已自动避让",
            reason.label_zh()
        ));
    }
    None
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
    sanitize_group_active_node_with_runtime_and_subs(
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
pub fn sanitize_group_active_node_with_runtime_and_subs(
    group: &mut MultiGroup,
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    health_pool: Option<&NodeHealthPool>,
    now: Instant,
    subs: Option<&[SubscriptionRecord]>,
    all_nodes: Option<&[ProxyNode]>,
    now_utc: DateTime<Utc>,
) -> bool {
    sanitize_group_active_node_with_runtime_and_subs_and_groups(
        group,
        nodes,
        snaps,
        health_pool,
        now,
        subs,
        all_nodes,
        None,
        now_utc,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn sanitize_group_active_node_with_runtime_and_subs_and_groups(
    group: &mut MultiGroup,
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    health_pool: Option<&NodeHealthPool>,
    now: Instant,
    subs: Option<&[SubscriptionRecord]>,
    all_nodes: Option<&[ProxyNode]>,
    all_groups: Option<&[MultiGroup]>,
    now_utc: DateTime<Utc>,
) -> bool {
    if !group.member_node_ids.is_empty() {
        let current_valid = group
            .active_node_id
            .as_deref()
            .is_some_and(|id| is_valid_group_member(group, id, nodes));
        if current_valid {
            return false;
        }
        let next = pick_best_group_candidate_with_runtime_and_subs_and_groups(
            group,
            nodes,
            snaps,
            None,
            health_pool,
            now,
            subs,
            all_nodes,
            all_groups,
            now_utc,
        );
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
            let next = pick_best_group_candidate_with_runtime_and_subs_and_groups(
                group,
                nodes,
                snaps,
                None,
                health_pool,
                now,
                subs,
                all_nodes,
                all_groups,
                now_utc,
            );
            if group.active_node_id != next {
                group.active_node_id = next;
                return true;
            }
        }
    }
    false
}


#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReconcileSwitchDecision {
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


#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn reconcile_group_best_node_in_memory_with_runtime(
    group: &mut MultiGroup,
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    health_pool: Option<&NodeHealthPool>,
    now: Instant,
) -> Option<ReconcileSwitchDecision> {
    reconcile_group_best_node_in_memory_with_runtime_and_subs(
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
pub(crate) fn reconcile_group_best_node_in_memory_with_runtime_and_subs(
    group: &mut MultiGroup,
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    health_pool: Option<&NodeHealthPool>,
    now: Instant,
    subs: Option<&[SubscriptionRecord]>,
    all_nodes: Option<&[ProxyNode]>,
    now_utc: DateTime<Utc>,
) -> Option<ReconcileSwitchDecision> {
    reconcile_group_best_node_in_memory_with_runtime_and_subs_and_groups(
        group,
        nodes,
        snaps,
        health_pool,
        now,
        subs,
        all_nodes,
        None,
        now_utc,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn reconcile_group_best_node_in_memory_with_runtime_and_subs_and_groups(
    group: &mut MultiGroup,
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    health_pool: Option<&NodeHealthPool>,
    now: Instant,
    subs: Option<&[SubscriptionRecord]>,
    all_nodes: Option<&[ProxyNode]>,
    all_groups: Option<&[MultiGroup]>,
    now_utc: DateTime<Utc>,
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
        sanitize_group_active_node_with_runtime_and_subs_and_groups(
            group,
            nodes,
            snaps,
            health_pool,
            now,
            subs,
            all_nodes,
            all_groups,
            now_utc,
        );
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
    let Ok(report) = evaluate_group_candidates_with_runtime_and_subs_and_groups(
        group,
        nodes,
        snaps,
        health_pool,
        now,
        subs,
        all_nodes,
        all_groups,
        now_utc,
    ) else {
        return None;
    };

    let node_udp_only: HashMap<&str, bool> = nodes
        .iter()
        .map(|n| (n.id.as_str(), n.is_udp_only_transport()))
        .collect();
    let is_udp_only = |id: &str| node_udp_only.get(id).copied().unwrap_or(false);
    let node_chained: HashMap<&str, bool> = nodes
        .iter()
        .map(|n| (n.id.as_str(), n.has_effective_chain_dialer()))
        .collect();
    let chain_resilience = all_groups.map(|gs| {
        ChainFrontResilienceIndex::build(all_nodes.unwrap_or(nodes), gs, subs, now_utc)
    });
    let is_demoted_chain = |id: &str| {
        let has_chain = node_chained.get(id).copied().unwrap_or(false);
        chain_resilience
            .as_ref()
            .map_or(has_chain, |idx| idx.is_single_front_demoted_by_id(id, has_chain))
    };
    let effective_fallback_split = group_has_effective_fallback_split_for_nodes(group, nodes);
    let fallback_matches = |id: &str, want_fallback: bool| {
        !effective_fallback_split || group.is_fallback_member(id) == want_fallback
    };
    let passes = fallback_and_purity_passes(effective_fallback_split);

    let best = passes
        .iter()
        .copied()
        .find_map(|(want_fallback, target_tier)| {
            [false, true].into_iter().find_map(|want_udp_only| {
                [0u8, 1u8].into_iter().find_map(|target_instability| {
                    let freshness_passes: &[u8] = if target_tier == 0 { &[0, 1, 2] } else { &[0] };
                    let captcha_passes: &[bool] =
                        if target_tier == 0 { &[false, true] } else { &[false] };
                    freshness_passes
                        .iter()
                        .copied()
                        .find_map(|want_freshness| {
                            captcha_passes.iter().copied().find_map(|want_web_captcha| {
                                [false, true].into_iter().find_map(|want_chained| {
                                    report.healthy_candidates.iter().find(|c| {
                                        let snap = snaps.get(&c.node_id);
                                        c.ok && is_valid_group_member(group, &c.node_id, nodes)
                                            && !health_pool.is_some_and(|p| {
                                                p.is_in_l1_stall_cooldown(&c.node_id, now)
                                            })
                                            && !is_explicitly_google_or_gemini_restricted(
                                                group, snap,
                                            )
                                            && fallback_matches(&c.node_id, want_fallback)
                                            && google_purity_tier(snap) == target_tier
                                            && is_udp_only(&c.node_id) == want_udp_only
                                            && effective_node_instability_tier(
                                                snap,
                                                health_pool,
                                                &c.node_id,
                                                now,
                                            ) == target_instability
                                            && (target_tier != 0
                                                || (l1_freshness_tier_for_group(snap, group)
                                                    == want_freshness
                                                    && snap.is_some_and(
                                                        ProbeSnapshot::is_gemini_web_sorry_captcha_any,
                                                    ) == want_web_captcha))
                                            && is_demoted_chain(&c.node_id) == want_chained
                                    })
                                })
                            })
                        })
                        .or_else(|| {
                            freshness_passes.iter().copied().find_map(|want_freshness| {
                                captcha_passes.iter().copied().find_map(|want_web_captcha| {
                                    [false, true].into_iter().find_map(|want_chained| {
                                        report.gate_passed.iter().find(|c| {
                                            let snap = snaps.get(&c.node_id);
                                            c.ok && is_valid_group_member(group, &c.node_id, nodes)
                                                && !health_pool.is_some_and(|p| {
                                                    p.is_in_l1_stall_cooldown(&c.node_id, now)
                                                })
                                                && !is_explicitly_google_or_gemini_restricted(
                                                    group, snap,
                                                )
                                                && fallback_matches(&c.node_id, want_fallback)
                                                && google_purity_tier(snap) == target_tier
                                                && is_udp_only(&c.node_id) == want_udp_only
                                                && effective_node_instability_tier(
                                                    snap,
                                                    health_pool,
                                                    &c.node_id,
                                                    now,
                                                ) == target_instability
                                                && (target_tier != 0
                                                    || (l1_freshness_tier_for_group(snap, group)
                                                        == want_freshness
                                                        && snap.is_some_and(
                                                            ProbeSnapshot::is_gemini_web_sorry_captcha_any,
                                                        ) == want_web_captcha))
                                                && is_demoted_chain(&c.node_id) == want_chained
                                        })
                                    })
                                })
                            })
                        })
                })
            })
        })
        .or_else(|| {
            passes
                .iter()
                .copied()
                .find_map(|(want_fallback, target_tier)| {
                    [false, true].into_iter().find_map(|want_udp_only| {
                        [0u8, 1u8].into_iter().find_map(|target_instability| {
                            let freshness_passes: &[u8] =
                                if target_tier == 0 { &[0, 1, 2] } else { &[0] };
                            let captcha_passes: &[bool] =
                                if target_tier == 0 { &[false, true] } else { &[false] };
                            freshness_passes.iter().copied().find_map(|want_freshness| {
                                captcha_passes.iter().copied().find_map(|want_web_captcha| {
                                    [false, true].into_iter().find_map(|want_chained| {
                                        report.gate_rejected.iter().find(|c| {
                                            let snap = snaps.get(&c.node_id);
                                            c.ok && is_valid_group_member(group, &c.node_id, nodes)
                                                && !health_pool.is_some_and(|p| {
                                                    p.is_in_l1_stall_cooldown(&c.node_id, now)
                                                })
                                                && !is_explicitly_google_or_gemini_restricted(
                                                    group, snap,
                                                )
                                                && fallback_matches(&c.node_id, want_fallback)
                                                && google_purity_tier(snap) == target_tier
                                                && is_udp_only(&c.node_id) == want_udp_only
                                                && effective_node_instability_tier(
                                                    snap,
                                                    health_pool,
                                                    &c.node_id,
                                                    now,
                                                ) == target_instability
                                                && (target_tier != 0
                                                    || (l1_freshness_tier_for_group(snap, group)
                                                        == want_freshness
                                                        && snap.is_some_and(
                                                            ProbeSnapshot::is_gemini_web_sorry_captcha_any,
                                                        ) == want_web_captcha))
                                                && is_demoted_chain(&c.node_id) == want_chained
                                        })
                                    })
                                })
                            })
                        })
                    })
                })
        })?;

    if best.node_id == cur_id {
        return None;
    }

    let cur_node = nodes.iter().find(|n| n.id == cur_id);
    let cur_snap = snaps.get(cur_id);
    let cur_runtime_health = health_pool.and_then(|p| p.get(cur_id));
    let cur_runtime_healthy = cur_runtime_health.is_some_and(|h| {
        h.last_health == Some(RuntimeDualHealth::FullHealthy) && !h.is_in_cooldown(now)
    });
    let cur_runtime_failed = cur_runtime_health.is_some_and(|h| {
        h.is_in_cooldown(now)
            || h.backoff_stage > 0
            || h.last_health == Some(RuntimeDualHealth::Failed)
    });
    let assessment = report.active_assessment.as_ref();
    let cur_tier = google_purity_tier(cur_snap);
    let best_tier = google_purity_tier(snaps.get(&best.node_id));
    let cur_instability_tier = effective_node_instability_tier(cur_snap, health_pool, cur_id, now);
    let best_instability_tier =
        effective_node_instability_tier(snaps.get(&best.node_id), health_pool, &best.node_id, now);
    let cur_is_explicitly_restricted = is_explicitly_google_or_gemini_restricted(group, cur_snap);
    let cur_is_fallback = effective_fallback_split && group.is_fallback_member(cur_id);
    let best_is_fallback = effective_fallback_split && group.is_fallback_member(&best.node_id);
    let block_tier0_downgrade = cur_tier == 0 && !cur_is_explicitly_restricted && best_tier > 0;
    let block_instability_downgrade =
        cur_instability_tier == 0 && !cur_is_explicitly_restricted && best_instability_tier > 0;
    // Never downgrade a compliant, non-disconnected primary seat onto an in-group fallback seat
    // merely due to non-purity gate/trigger/score gaps.
    let block_fallback_downgrade =
        !cur_is_fallback && best_is_fallback && !cur_is_explicitly_restricted && cur_tier < 2;
    let block_quality_downgrade =
        block_tier0_downgrade || block_instability_downgrade || block_fallback_downgrade;
    let cur_passed_hard_gates = assessment.is_some_and(|a| a.passed_hard_gates);
    let best_matches_gate_level = best.passed_hard_gates || !cur_passed_hard_gates;
    let cur_needs_instability_eviction = cur_instability_tier > 0
        && best_instability_tier == 0
        && best_tier <= cur_tier
        && !block_fallback_downgrade
        && best.ok
        && best_matches_gate_level;
    let cur_has_real_probe = cur_snap.is_some_and(ProbeSnapshot::has_real_probe_data);
    let cur_real_snap = cur_snap.filter(|s| s.has_real_probe_data());
    let cur_is_disconnected =
        cur_runtime_failed || (cur_has_real_probe && cur_snap.is_some_and(|s| !s.ok));

    // When the current active node has a reachable snapshot (`cur_snap.ok`), never hijack it on
    // core-start/reconcile merely because throughput is missing (`up_mbps == None` / `0.0`) or
    // optional probes (`keepalive_60s_ok`, `ip_clean`, etc.) are unmeasured (`None`). Only switch
    // when the node is truly disconnected, explicitly restricted, stuck in `instability_tier == 1`
    // with a stable peer available, or violates a gate/trigger rule backed by real measured metrics.
    let has_measured_gate_failure = match (cur_node, cur_real_snap, assessment) {
        (Some(node), Some(snap), Some(a)) if !a.passed_hard_gates => {
            cur_is_explicitly_restricted
                || active_has_measured_hard_gate_failure(group, node, snap, &a.failed_hard_gates)
        }
        (_, _, Some(a)) => !a.passed_hard_gates,
        _ => false,
    };
    let has_measured_rule_trigger = match (cur_node, cur_real_snap, assessment) {
        (Some(node), Some(snap), Some(a)) if a.any_rule_triggered => {
            active_has_measured_trigger_rule_hit(group, node, snap, &a.triggered_rules)
        }
        (_, _, Some(a)) => a.any_rule_triggered,
        _ => false,
    };

    let reason = if !cur_has_real_probe && !cur_runtime_healthy && !block_quality_downgrade {
        "当前节点尚未测速，已自动选用组内最优合格节点"
    } else if cur_is_disconnected {
        "当前节点测速未通过，已自动切换至组内最优健康节点"
    } else if cur_needs_instability_eviction {
        "当前节点近期发生高并发断流风暴或多次失稳，已自动切换至同纯净度稳态健康节点"
    } else if best.passed_hard_gates && has_measured_gate_failure && !block_quality_downgrade {
        "当前节点未满足本组硬性门禁条件，已自动切换至达标最优节点"
    } else if best.meets_thresholds && has_measured_rule_trigger && !block_quality_downgrade {
        "当前节点已触发本组自动切换条件，已切换至达标最优节点"
    } else {
        // Current active node is in-group, probed, healthy, stable, passes all measured hard gates
        // (or is protected from downgrading onto Tier 1/2 purity or instability Tier 1), and
        // triggers no measured switch rules: preserve sticky selection to avoid IP drift.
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

    #[test]
    fn reconcile_preserves_healthy_tier0_node_with_missing_bandwidth_or_unmeasured_gates() {
        // Reproduces real-device incident:
        // User selected healthy Tier-0 `家宽5` whose upload throughput was cleared (`up_mbps: None`,
        // `per_probe_ok["builtin_upload"] = false`) and `keepalive_60s_ok: None`, while peer
        // `台湾 04 [Home]` is also Tier-0 with measured speed `up_mbps = Some(28.0)`.
        // Starting the core / reconciling MUST NOT hijack `家宽5` onto `台湾 04 [Home]`.
        let mut home5 = mk_node("home-5", "家宽5");
        home5.protocol = "vless".into();
        let mut tw04 = mk_node("tw-04", "台湾 04 [Home]");
        tw04.protocol = "vless".into();
        let nodes = vec![home5, tw04];

        let mut snap_home5 = ProbeSnapshot {
            node_id: "home-5".into(),
            tested_at: "2026-12-06T11:20:00Z".into(),
            ok: true,
            latency_ms: Some(46.0),
            up_mbps: None,
            down_mbps: None,
            google_clean: Some(true),
            keepalive_60s_ok: None,
            recent_google_dirty_count: 0,
            ..Default::default()
        };
        snap_home5.unlocked_sites.insert("gemini".into(), true);
        snap_home5
            .per_probe_ok
            .insert("builtin_latency".into(), true);
        snap_home5
            .per_probe_ok
            .insert("builtin_upload".into(), false);

        let mut snap_tw04 = ProbeSnapshot {
            node_id: "tw-04".into(),
            tested_at: "2026-12-06T11:10:00Z".into(),
            ok: true,
            latency_ms: Some(52.0),
            up_mbps: Some(28.0),
            down_mbps: Some(150.0),
            google_clean: Some(true),
            keepalive_60s_ok: Some(true),
            recent_google_dirty_count: 0,
            ..Default::default()
        };
        snap_tw04.unlocked_sites.insert("gemini".into(), true);
        snap_tw04
            .per_probe_ok
            .insert("builtin_latency".into(), true);
        snap_tw04.per_probe_ok.insert("builtin_upload".into(), true);

        let mut snaps = HashMap::new();
        snaps.insert("home-5".into(), snap_home5.clone());
        snaps.insert("tw-04".into(), snap_tw04.clone());

        let base_group = MultiGroup {
            id: "g-ai".into(),
            name: "AI 主力组".into(),
            mode: MultiGroupMode::StickyBest,
            primary_probe_id: Some("builtin_upload".into()),
            hard_gates: vec![
                "google_clean == 1".into(),
                "site_unlocked(\"gemini\") == 1".into(),
                "keepalive_ok == 1".into(),
                "up_mbps >= 2.0".into(),
            ],
            trigger_rules: vec![
                TriggerRule {
                    expr: "probe_up(\"builtin_upload\") < 2.0".into(),
                    consecutive_failures: 2,
                    bypass_cooldown_on_disconnect: true,
                },
                TriggerRule {
                    expr: "up_mbps < 2.0".into(),
                    consecutive_failures: 2,
                    bypass_cooldown_on_disconnect: true,
                },
            ],
            member_node_ids: vec!["home-5".into(), "tw-04".into()],
            active_node_id: Some("home-5".into()),
            ..Default::default()
        };

        // 1. Healthy Tier-0 `家宽5` with `up_mbps == None` & `keepalive_60s_ok == None` must stay active.
        let mut g_missing_bw = base_group.clone();
        let dec = reconcile_group_best_node_in_memory(&mut g_missing_bw, &nodes, &snaps);
        assert!(
            dec.is_none(),
            "reconcile must NOT hijack healthy Tier-0 node with missing bandwidth, got {dec:?}"
        );
        assert_eq!(g_missing_bw.active_node_id.as_deref(), Some("home-5"));

        // 1b. Healthy Tier-0 `家宽5` whose latest `builtin_upload` failed (`ok=false`) while storage
        //     backfilled historical `25.0 Mbps` MUST STILL stay protected and NOT be hijacked as `0.0 < 2.0`.
        let mut snaps_backfilled_fail = snaps.clone();
        let s_bf = snaps_backfilled_fail.get_mut("home-5").unwrap();
        s_bf.up_mbps = Some(25.0);
        s_bf.per_probe_up_mbps.insert("builtin_upload".into(), 25.0);
        s_bf.per_probe_ok.insert("builtin_upload".into(), false);
        let mut g_bf = base_group.clone();
        let dec_bf = reconcile_group_best_node_in_memory(&mut g_bf, &nodes, &snaps_backfilled_fail);
        assert!(
            dec_bf.is_none(),
            "reconcile must NOT hijack healthy active node with failed upload + backfilled historical rate, got {dec_bf:?}"
        );
        assert_eq!(g_bf.active_node_id.as_deref(), Some("home-5"));

        // 2. Real positive measured low upload (`up_mbps = Some(0.9) < 2.0`, `ok=true`) DOES trigger switch to healthy Tier-0 peer.
        let mut snaps_measured_slow = snaps.clone();
        let s_slow = snaps_measured_slow.get_mut("home-5").unwrap();
        s_slow.up_mbps = Some(0.9);
        s_slow.per_probe_ok.insert("builtin_upload".into(), true);
        s_slow
            .per_probe_up_mbps
            .insert("builtin_upload".into(), 0.9);
        let mut g_measured_slow = base_group.clone();
        let dec_slow =
            reconcile_group_best_node_in_memory(&mut g_measured_slow, &nodes, &snaps_measured_slow)
                .expect("positive measured slow throughput must still trigger switch");
        assert_eq!(dec_slow.to_node_id, "tw-04");
        assert_eq!(g_measured_slow.active_node_id.as_deref(), Some("tw-04"));

        // 3. Explicit Google/AI restriction MUST still switch even when `up_mbps == None`.
        let mut snaps_restricted = snaps.clone();
        snaps_restricted
            .get_mut("home-5")
            .unwrap()
            .google_clean = Some(false);
        let mut g_restricted = base_group.clone();
        let dec_restricted =
            reconcile_group_best_node_in_memory(&mut g_restricted, &nodes, &snaps_restricted)
                .expect("explicit Google restriction must still switch");
        assert_eq!(dec_restricted.to_node_id, "tw-04");

        // 4. Explicit disconnect (`ok == false`) MUST still switch even when `up_mbps == None`.
        let mut snaps_down = snaps;
        snaps_down.get_mut("home-5").unwrap().ok = false;
        let mut g_down = base_group;
        let dec_down = reconcile_group_best_node_in_memory(&mut g_down, &nodes, &snaps_down)
            .expect("disconnected active node must still fail over");
        assert_eq!(dec_down.to_node_id, "tw-04");
    }

    #[test]
    fn candidate_ranking_prefers_healthy_non_udp_over_udp_only_unless_non_udp_unhealthy() {
        let mut hy2_fast = mk_node("hy2-fast", "日本 Hy2 极速");
        hy2_fast.protocol = "hysteria2".into();
        let mut tuic_fast = mk_node("tuic-fast", "香港 TUIC");
        tuic_fast.protocol = "tuic".into();
        let mut vless_ok = mk_node("vless-ok", "台湾 VLESS");
        vless_ok.protocol = "vless".into();
        let mut trojan_cur_down = mk_node("trojan-down", "新加坡 Trojan");
        trojan_cur_down.protocol = "trojan".into();
        let nodes = vec![hy2_fast, tuic_fast, vless_ok, trojan_cur_down];

        let mut snaps = HashMap::new();
        snaps.insert(
            "hy2-fast".into(),
            ProbeSnapshot {
                node_id: "hy2-fast".into(),
                ok: true,
                latency_ms: Some(25.0),
                up_mbps: Some(220.0),
                down_mbps: Some(500.0),
                google_clean: Some(true),
                ..Default::default()
            },
        );
        snaps.insert(
            "tuic-fast".into(),
            ProbeSnapshot {
                node_id: "tuic-fast".into(),
                ok: true,
                latency_ms: Some(30.0),
                up_mbps: Some(180.0),
                down_mbps: Some(400.0),
                google_clean: Some(true),
                ..Default::default()
            },
        );
        snaps.insert(
            "vless-ok".into(),
            ProbeSnapshot {
                node_id: "vless-ok".into(),
                ok: true,
                latency_ms: Some(75.0),
                up_mbps: Some(35.0),
                down_mbps: Some(120.0),
                google_clean: Some(true),
                ..Default::default()
            },
        );
        snaps.insert(
            "trojan-down".into(),
            ProbeSnapshot {
                node_id: "trojan-down".into(),
                ok: false,
                latency_ms: None,
                google_clean: Some(true),
                ..Default::default()
            },
        );

        let base_group = MultiGroup {
            id: "g-udp-pref".into(),
            name: "提速优先组".into(),
            mode: MultiGroupMode::StickyBest,
            hard_gates: vec!["google_clean == 1".into()],
            member_node_ids: vec![
                "hy2-fast".into(),
                "tuic-fast".into(),
                "vless-ok".into(),
                "trojan-down".into(),
            ],
            active_node_id: Some("trojan-down".into()),
            ..Default::default()
        };

        // 1. Even though `hy2-fast` & `tuic-fast` have much higher score, healthy gate-passing
        //    non-UDP `vless-ok` must win in pick_best, ranked backup list, and reconcile failover.
        assert_eq!(
            pick_best_group_candidate(&base_group, &nodes, &snaps, None).as_deref(),
            Some("vless-ok")
        );
        let ranked = pick_group_candidates_with_cooldown(
            &base_group,
            &nodes,
            &snaps,
            Some("trojan-down"),
            &HashSet::new(),
            4,
        );
        assert_eq!(
            ranked,
            vec![
                "vless-ok".to_string(),
                "hy2-fast".to_string(),
                "tuic-fast".to_string(),
            ]
        );
        let mut g_reconcile = base_group.clone();
        let dec = reconcile_group_best_node_in_memory(&mut g_reconcile, &nodes, &snaps)
            .expect("disconnected active node must fail over to non-UDP healthy candidate first");
        assert_eq!(dec.to_node_id, "vless-ok");
        assert_eq!(g_reconcile.active_node_id.as_deref(), Some("vless-ok"));

        // 2. Fallback: if non-UDP `vless-ok` fails hard gate or disconnects, healthy UDP-only
        //    `hy2-fast` is cleanly selected instead of an unhealthy/restricted non-UDP node.
        let mut snaps_non_udp_failed = snaps;
        snaps_non_udp_failed
            .get_mut("vless-ok")
            .unwrap()
            .google_clean = Some(false);
        assert_eq!(
            pick_best_group_candidate(&base_group, &nodes, &snaps_non_udp_failed, None).as_deref(),
            Some("hy2-fast")
        );
        let mut g_fallback = base_group;
        let dec_fb =
            reconcile_group_best_node_in_memory(&mut g_fallback, &nodes, &snaps_non_udp_failed)
                .expect("must fall back to healthy UDP-only when all non-UDP fail gates/health");
        assert_eq!(dec_fb.to_node_id, "hy2-fast");
    }

    #[test]
    fn counterexample2_recent_session_storm_persists_across_cold_restart_and_l0_probe_whitewash() {
        use catcloud_core::models::{
            NodeInstabilityEventKind, ProbeResultRecord, SubscriptionRecord,
        };
        use catcloud_core::storage::Storage;
        use chrono::{Duration as ChronoDuration, Utc};

        // End-to-end SQLite persistence proof (Counterexample 2 — 00:16 TW02[A] storm incident):
        // High-scoring `TW02[A]` (up=21 Mbps, 120ms) suffered a `session_storm` 1h ago, then the
        // app cold-restarts (wiping in-memory `NodeHealthPool`) and runs a single-stream L0 latency
        // probe that succeeds on `TW02[A]`. Both candidate ranking AND `reconcile` MUST still pick
        // stable Tier-0 `TW03` and NEVER revert to Tier-1 `TW02[A]`.
        let mut storage = Storage::open_in_memory().expect("open in-memory sqlite storage");
        storage
            .seed_builtin_probes()
            .expect("seed builtin probe definitions");
        storage
            .upsert_subscription(&SubscriptionRecord {
                id: "sub-tw".to_string(),
                name: "TW Sub".to_string(),
                ..Default::default()
            })
            .expect("insert subscription");

        let mut tw02a = mk_node("tw02a", "TW02[A]");
        tw02a.sub_id = "sub-tw".to_string();
        tw02a.protocol = "anytls".to_string();
        tw02a.server = "198.51.100.2".to_string();
        let mut tw03 = mk_node("tw03", "TW03");
        tw03.sub_id = "sub-tw".to_string();
        tw03.protocol = "anytls".to_string();
        tw03.server = "198.51.100.3".to_string();
        storage.upsert_node(&tw02a).expect("insert tw02a");
        storage.upsert_node(&tw03).expect("insert tw03");
        let nodes = vec![tw02a, tw03];

        let now_utc = Utc::now();
        let baseline_ts = (now_utc - ChronoDuration::hours(2)).to_rfc3339();
        let mut gemini_ok = HashMap::new();
        gemini_ok.insert("gemini".to_string(), true);

        // Seed baseline metrics: `TW02[A]` clearly outscores `TW03` (21M / 120ms vs 8.5M / 145ms).
        for (nid, lat, up, down) in [
            ("tw02a", 120.0, 21.0, 160.0),
            ("tw03", 145.0, 8.5, 90.0),
        ] {
            storage
                .insert_probe_result(&ProbeResultRecord {
                    node_id: nid.to_string(),
                    probe_id: "builtin_latency".to_string(),
                    tested_at: baseline_ts.clone(),
                    ok: true,
                    latency_ms: Some(lat),
                    ..Default::default()
                })
                .expect("insert latency");
            storage
                .insert_probe_result(&ProbeResultRecord {
                    node_id: nid.to_string(),
                    probe_id: "builtin_upload".to_string(),
                    tested_at: baseline_ts.clone(),
                    ok: true,
                    up_mbps: Some(up),
                    ..Default::default()
                })
                .expect("insert upload");
            storage
                .insert_probe_result(&ProbeResultRecord {
                    node_id: nid.to_string(),
                    probe_id: "builtin_download".to_string(),
                    tested_at: baseline_ts.clone(),
                    ok: true,
                    down_mbps: Some(down),
                    ..Default::default()
                })
                .expect("insert download");
            storage
                .insert_probe_result(&ProbeResultRecord {
                    node_id: nid.to_string(),
                    probe_id: "builtin_google_cn".to_string(),
                    tested_at: baseline_ts.clone(),
                    ok: true,
                    google_clean: Some(true),
                    unlocked_map: gemini_ok.clone(),
                    ..Default::default()
                })
                .expect("insert google_cn");
        }

        let base_group = MultiGroup {
            id: "g-ai-tw".to_string(),
            name: "AI主力组".to_string(),
            mode: MultiGroupMode::StickyBest,
            hard_gates: vec![
                "google_clean == 1".to_string(),
                "site_unlocked(\"gemini\") == 1".to_string(),
            ],
            member_node_ids: vec!["tw02a".to_string(), "tw03".to_string()],
            active_node_id: Some("tw02a".to_string()),
            ..Default::default()
        };

        let node_ids = vec!["tw02a".to_string(), "tw03".to_string()];
        // Control baseline BEFORE any storm event: higher-scoring `TW02[A]` wins cleanly.
        let baseline_snaps = storage
            .get_probe_snapshots_batch(&node_ids, None)
            .expect("load baseline snaps");
        assert_eq!(
            pick_best_group_candidate(&base_group, &nodes, &baseline_snaps, None).as_deref(),
            Some("tw02a")
        );

        // 1. Record a confirmed `session_storm` on `TW02[A]` 1 hour ago in SQLite, plus engage
        //    in-memory 900s strong cooldown (which single-stream `reset_node` cannot whitewash).
        storage
            .record_node_instability_event_at(
                "tw02a",
                NodeInstabilityEventKind::SessionStorm,
                "44s 10x failed to create session",
                now_utc - ChronoDuration::hours(1),
            )
            .expect("persist session_storm event");
        let now_inst = Instant::now();
        let mut pre_restart_pool = NodeHealthPool::new();
        pre_restart_pool.record_session_storm_failure("tw02a", now_inst);
        pre_restart_pool.reset_node_at("tw02a", now_inst);
        assert!(
            pre_restart_pool.is_in_cooldown("tw02a", now_inst),
            "routine L0 reset_node must NOT whitewash unexpired storm strong cooldown"
        );

        // 2. Simulate full cold restart (empty in-memory `NodeHealthPool`) + a fresh single-stream
        //    L0 latency probe succeeding on `TW02[A]` (`115ms`, `ok = true`).
        let cold_restart_pool = NodeHealthPool::new();
        storage
            .insert_probe_result(&ProbeResultRecord {
                node_id: "tw02a".to_string(),
                probe_id: "builtin_latency".to_string(),
                tested_at: now_utc.to_rfc3339(),
                ok: true,
                latency_ms: Some(115.0),
                ..Default::default()
            })
            .expect("insert post-restart L0 success probe");

        let snaps = storage
            .get_probe_snapshots_batch(&node_ids, None)
            .expect("load post-restart snaps");
        let snap_tw02a = snaps.get("tw02a").expect("tw02a snap exists");
        assert!(snap_tw02a.ok);
        assert_eq!(snap_tw02a.recent_6h_storm_count, 1);
        assert_eq!(node_instability_tier(Some(snap_tw02a)), 1);
        assert_eq!(node_instability_tier(snaps.get("tw03")), 0);

        // 3. Candidate selection (`pick_best` and ranked backup list) MUST firmly select stable
        //    Tier-0 `TW03` ahead of storm-tainted Tier-1 `TW02[A]`.
        assert_eq!(
            pick_best_group_candidate_with_runtime(
                &base_group,
                &nodes,
                &snaps,
                None,
                Some(&cold_restart_pool),
                now_inst,
            )
            .as_deref(),
            Some("tw03")
        );
        let ranked = pick_group_candidates_with_cooldown_and_runtime(
            &base_group,
            &nodes,
            &snaps,
            None,
            &HashSet::new(),
            Some(&cold_restart_pool),
            now_inst,
            4,
        );
        assert_eq!(ranked, vec!["tw03".to_string(), "tw02a".to_string()]);

        // 4. Symmetric `reconcile` eviction: when starting/reloading on Tier-1 `TW02[A]`,
        //    automatically evict to equal-purity stable Tier-0 `TW03`.
        let mut g_evict = base_group.clone();
        g_evict.active_node_id = Some("tw02a".to_string());
        let evict_dec = reconcile_group_best_node_in_memory_with_runtime(
            &mut g_evict,
            &nodes,
            &snaps,
            Some(&cold_restart_pool),
            now_inst,
        )
        .expect("reconcile MUST evict Tier-1 storm active node TW02[A] to stable Tier-0 TW03");
        assert_eq!(evict_dec.to_node_id, "tw03");
        assert_eq!(g_evict.active_node_id.as_deref(), Some("tw03"));

        // 5. Anti-downgrade guard (`0 -> 1` strictly forbidden): when active is stable Tier-0
        //    `TW03`, even an upload trigger rule (`up_mbps < 10.0`) or upload hard gate
        //    (`up_mbps >= 10.0`) MUST NEVER downgrade `TW03` back onto Tier-1 `TW02[A]`.
        let mut g_hold_trigger = base_group.clone();
        g_hold_trigger.active_node_id = Some("tw03".to_string());
        g_hold_trigger.trigger_rules = vec![TriggerRule {
            expr: "up_mbps < 10.0".to_string(),
            consecutive_failures: 2,
            bypass_cooldown_on_disconnect: true,
        }];
        assert!(
            reconcile_group_best_node_in_memory_with_runtime(
                &mut g_hold_trigger,
                &nodes,
                &snaps,
                Some(&cold_restart_pool),
                now_inst,
            )
            .is_none(),
            "reconcile must NEVER downgrade stable Tier-0 TW03 onto Tier-1 TW02[A] on trigger rule"
        );
        assert_eq!(g_hold_trigger.active_node_id.as_deref(), Some("tw03"));

        let mut g_hold_gate = base_group.clone();
        g_hold_gate.active_node_id = Some("tw03".to_string());
        g_hold_gate.hard_gates.push("up_mbps >= 10.0".to_string());
        assert!(
            reconcile_group_best_node_in_memory_with_runtime(
                &mut g_hold_gate,
                &nodes,
                &snaps,
                Some(&cold_restart_pool),
                now_inst,
            )
            .is_none(),
            "reconcile must NEVER downgrade stable Tier-0 TW03 onto Tier-1 TW02[A] on non-purity gate"
        );
        assert_eq!(g_hold_gate.active_node_id.as_deref(), Some("tw03"));

        // 6. Purity redline still dominates: if `TW03` had intermittent Google dirty history
        //    (purity Tier 1), `reconcile` must NOT evict clean purity Tier-0 `TW02[A]` onto it.
        let mut snaps_dirty_tw03 = snaps;
        snaps_dirty_tw03
            .get_mut("tw03")
            .unwrap()
            .recent_google_dirty_count = 1;
        let mut g_purity_guard = base_group;
        g_purity_guard.active_node_id = Some("tw02a".to_string());
        assert!(
            reconcile_group_best_node_in_memory_with_runtime(
                &mut g_purity_guard,
                &nodes,
                &snaps_dirty_tw03,
                Some(&cold_restart_pool),
                now_inst,
            )
            .is_none(),
            "reconcile must NOT sacrifice Google purity Tier 0 when evicting instability Tier 1"
        );
        assert_eq!(g_purity_guard.active_node_id.as_deref(), Some("tw02a"));
    }

    #[test]
    fn unprobed_clean_strictly_beats_unprobed_storm_and_reconcile_blocks_downgrade() {
        use catcloud_core::models::NodeInstabilityStats;

        let storm_unprobed = mk_node("n-storm", "未测速风暴节点");
        let clean_unprobed = mk_node("n-clean", "未测速干净节点");
        let nodes = vec![storm_unprobed, clean_unprobed];

        let mut snaps = HashMap::new();
        let synth_storm = ProbeSnapshot::synthetic_for_instability(
            "n-storm",
            &NodeInstabilityStats {
                total_24h: 1,
                storm_24h: 1,
                storm_6h: 1,
                last_at: Some("2026-12-06T18:00:00Z".to_string()),
            },
        );
        assert!(!synth_storm.has_real_probe_data());
        assert!(!synth_storm.ok);
        assert_eq!(node_instability_tier(Some(&synth_storm)), 1);
        snaps.insert("n-storm".to_string(), synth_storm);

        let now = Instant::now();
        // Deliberately place `n-storm` ahead of `n-clean` in member order, testing both with and
        // without hard gates so synthetic instability snapshots never masquerade as probed data.
        for hard_gates in [vec![], vec!["google_clean == 1".to_string()]] {
            let mut group = MultiGroup {
                id: "g-unprobed".to_string(),
                name: "冷启未测速组".to_string(),
                mode: MultiGroupMode::StickyBest,
                hard_gates,
                member_node_ids: vec!["n-storm".to_string(), "n-clean".to_string()],
                active_node_id: None,
                ..Default::default()
            };

            assert_eq!(
                pick_best_group_candidate(&group, &nodes, &snaps, None).as_deref(),
                Some("n-clean")
            );
            assert_eq!(
                pick_group_candidates_with_cooldown(&group, &nodes, &snaps, None, &HashSet::new(), 4),
                vec!["n-clean".to_string(), "n-storm".to_string()]
            );
            assert_eq!(
                pick_strictly_clean_group_candidates_with_runtime(
                    &group,
                    &nodes,
                    &snaps,
                    None,
                    &HashSet::new(),
                    None,
                    now,
                    4,
                ),
                vec!["n-clean".to_string(), "n-storm".to_string()]
            );

            assert!(sanitize_group_active_node(&mut group, &nodes, &snaps));
            assert_eq!(group.active_node_id.as_deref(), Some("n-clean"));

            // Reconcile must keep unprobed clean active when peer is an unprobed storm node.
            assert!(
                reconcile_group_best_node_in_memory(&mut group, &nodes, &snaps).is_none(),
                "reconcile must never switch unprobed clean node onto unprobed storm node"
            );
            assert_eq!(group.active_node_id.as_deref(), Some("n-clean"));
        }

        // Reconcile cold-start anti-downgrade: an unprobed clean active node (`None`) MUST NOT be
        // downgraded onto a probed Tier-1 instability storm peer OR a probed Tier-1 Google-dirty peer.
        let base_reconcile_group = MultiGroup {
            id: "g-reconcile-guard".to_string(),
            name: "冷启防降级组".to_string(),
            mode: MultiGroupMode::StickyBest,
            hard_gates: vec!["google_clean == 1".to_string()],
            member_node_ids: vec!["n-storm".to_string(), "n-clean".to_string()],
            active_node_id: Some("n-clean".to_string()),
            ..Default::default()
        };

        let mut snaps_probed_storm = HashMap::new();
        snaps_probed_storm.insert(
            "n-storm".to_string(),
            ProbeSnapshot {
                node_id: "n-storm".to_string(),
                tested_at: "2026-12-06T18:30:00Z".to_string(),
                ok: true,
                latency_ms: Some(40.0),
                up_mbps: Some(50.0),
                down_mbps: Some(200.0),
                google_clean: Some(true),
                recent_instability_count: 1,
                recent_storm_count: 1,
                recent_6h_storm_count: 1,
                ..Default::default()
            },
        );
        let mut g_block_storm = base_reconcile_group.clone();
        assert!(
            reconcile_group_best_node_in_memory(&mut g_block_storm, &nodes, &snaps_probed_storm)
                .is_none(),
            "reconcile must NOT downgrade unprobed clean active node onto Tier-1 storm node"
        );
        assert_eq!(g_block_storm.active_node_id.as_deref(), Some("n-clean"));

        let mut snaps_probed_dirty = HashMap::new();
        snaps_probed_dirty.insert(
            "n-storm".to_string(),
            ProbeSnapshot {
                node_id: "n-storm".to_string(),
                tested_at: "2026-12-06T18:30:00Z".to_string(),
                ok: true,
                latency_ms: Some(40.0),
                up_mbps: Some(50.0),
                google_clean: Some(true),
                recent_google_dirty_count: 2,
                ..Default::default()
            },
        );
        let mut g_block_dirty = base_reconcile_group.clone();
        assert!(
            reconcile_group_best_node_in_memory(&mut g_block_dirty, &nodes, &snaps_probed_dirty)
                .is_none(),
            "reconcile must NOT downgrade unprobed clean active node onto Tier-1 Google-dirty node"
        );
        assert_eq!(g_block_dirty.active_node_id.as_deref(), Some("n-clean"));

        // Control: when the probed peer is clean Tier-0 + stable Tier-0, reconcile DOES promote it.
        let mut snaps_probed_clean = HashMap::new();
        snaps_probed_clean.insert(
            "n-storm".to_string(),
            ProbeSnapshot {
                node_id: "n-storm".to_string(),
                tested_at: "2026-12-06T18:30:00Z".to_string(),
                ok: true,
                latency_ms: Some(40.0),
                up_mbps: Some(50.0),
                google_clean: Some(true),
                ..Default::default()
            },
        );
        let mut g_promote = base_reconcile_group.clone();
        let promote_dec =
            reconcile_group_best_node_in_memory(&mut g_promote, &nodes, &snaps_probed_clean)
                .expect("clean stable Tier-0 probed peer should be promoted over unprobed node");
        assert_eq!(promote_dec.to_node_id, "n-storm");
        assert_eq!(g_promote.active_node_id.as_deref(), Some("n-storm"));

        // Escape hatch: if the unprobed active node actually failed at runtime, reconcile MUST fail over.
        let mut failed_pool = NodeHealthPool::new();
        failed_pool.record_probe_result("n-clean", RuntimeDualHealth::Failed, None, now);
        let mut g_runtime_fail = base_reconcile_group;
        let fail_dec = reconcile_group_best_node_in_memory_with_runtime(
            &mut g_runtime_fail,
            &nodes,
            &snaps_probed_storm,
            Some(&failed_pool),
            now,
        )
        .expect("runtime-failed unprobed active node must fail over to reachable backup");
        assert_eq!(fail_dec.to_node_id, "n-storm");
    }

    #[test]
    fn l1_stall_cooldown_node_is_excluded_from_group_candidates_and_reconcile() {
        let now = Instant::now();
        let nodes = vec![
            mk_node("n-active", "当前节点"),
            mk_node("n-blackhole", "20M-黑洞节点"),
            mk_node("n-healthy", "12M-正常节点"),
        ];
        let mut snaps = HashMap::new();
        for (id, up) in [("n-active", 10.0), ("n-blackhole", 20.0), ("n-healthy", 12.0)] {
            snaps.insert(
                id.to_string(),
                ProbeSnapshot {
                    node_id: id.to_string(),
                    tested_at: "2026-12-09T10:00:00Z".to_string(),
                    ok: true,
                    latency_ms: Some(50.0),
                    up_mbps: Some(up),
                    down_mbps: Some(80.0),
                    google_clean: Some(true),
                    ..Default::default()
                },
            );
        }

        let mut pool = NodeHealthPool::new();
        pool.record_l1_stall_cooldown("n-blackhole", now);
        pool.record_probe_result("n-healthy", RuntimeDualHealth::FullHealthy, Some(50.0), now);

        let group = MultiGroup {
            id: "g-l1".to_string(),
            name: "L1测试组".to_string(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec![
                "n-active".to_string(),
                "n-blackhole".to_string(),
                "n-healthy".to_string(),
            ],
            active_node_id: Some("n-active".to_string()),
            ..Default::default()
        };

        // Even with empty `recently_switched_out` (45s expired), `pick_group_candidates_with_buckets_and_runtime`
        // must exclude `n-blackhole` while its 15m `l1_stall_cooldown` is active.
        let picked = pick_group_candidates_with_buckets_and_runtime(
            &group,
            &nodes,
            &snaps,
            Some("n-active"),
            &HashSet::new(),
            Some(&pool),
            now,
            4,
        );
        let picked_ids: Vec<&str> = picked.iter().map(|(id, _)| id.as_str()).collect();
        assert_eq!(picked_ids, vec!["n-healthy"]);

        // Reconcile on failed active node must also switch to `n-healthy`, never back to `n-blackhole`.
        pool.record_probe_result("n-active", RuntimeDualHealth::Failed, None, now);
        let mut g_reconcile = group;
        let dec = reconcile_group_best_node_in_memory_with_runtime(
            &mut g_reconcile,
            &nodes,
            &snaps,
            Some(&pool),
            now,
        )
        .expect("failed active node should switch to healthy backup");
        assert_eq!(dec.to_node_id, "n-healthy");
    }

    #[test]
    fn subscription_unavailability_and_broken_chain_selection_guard() {
        use catcloud_core::models::ChainDialerTarget;

        let now_utc = chrono::DateTime::parse_from_rfc3339("2026-12-13T06:00:00Z")
            .unwrap()
            .with_timezone(&Utc);

        let mk_sub = |id: &str, name: &str, used: u64, total: u64, exp: Option<&str>| {
            SubscriptionRecord {
                id: id.to_string(),
                name: name.to_string(),
                kind: catcloud_core::models::SubscriptionKind::Url,
                url_or_cmd: "https://example.invalid/sub".to_string(),
                enabled: true,
                traffic_used_bytes: used,
                traffic_total_bytes: total,
                expires_at: exp.map(str::to_string),
                ..Default::default()
            }
        };

        let mut sub_exhausted = mk_sub("sub-exh", "耗尽订阅", 288_010_000, 288_000_000, Some("2027-01-03T00:00:00Z"));
        let sub_expired = mk_sub("sub-exp", "到期订阅", 10_000, 100_000_000, Some("2026-12-13T01:03:00Z"));
        let sub_unknown_total = mk_sub("sub-unk", "无总量订阅", 999_999, 0, Some("not-a-timestamp"));
        let sub_healthy = mk_sub("sub-ok", "健康订阅", 10_000, 500_000_000, Some("2027-03-07T00:00:00Z"));

        assert_eq!(
            sub_exhausted.unavailable_reason_at(now_utc),
            Some(SubscriptionUnavailableReason::Exhausted)
        );
        assert_eq!(
            sub_expired.unavailable_reason_at(now_utc),
            Some(SubscriptionUnavailableReason::Expired)
        );
        // Zero total or malformed expiry MUST NEVER trigger false exclusion.
        assert_eq!(sub_unknown_total.unavailable_reason_at(now_utc), None);
        assert_eq!(sub_healthy.unavailable_reason_at(now_utc), None);

        let mk_sub_node = |id: &str, sub_id: &str, name: &str, chain: Option<ChainDialerTarget>| {
            let mut n = mk_node(id, name);
            n.sub_id = sub_id.to_string();
            n.chain_dialer = chain;
            n
        };

        let n_exhausted = mk_sub_node("n-exh", "sub-exh", "耗尽高速节点", None);
        let n_expired = mk_sub_node("n-exp", "sub-exp", "到期节点", None);
        let n_healthy = mk_sub_node("n-ok", "sub-ok", "健康节点", None);
        let n_broken_chain = mk_sub_node(
            "n-broken",
            "sub-ok",
            "断链家宽",
            Some(ChainDialerTarget::Node {
                node_id: "vanished-front".to_string(),
            }),
        );
        let n_chain_exh_single = mk_sub_node(
            "n-chain-exh-single",
            "sub-ok",
            "单前置耗尽家宽",
            Some(ChainDialerTarget::Node {
                node_id: "front-exh".to_string(),
            }),
        );
        let n_front_exh = mk_sub_node("front-exh", "sub-exh", "耗尽香港前置", None);
        let n_front_ok = mk_sub_node("front-ok", "sub-ok", "健康香港前置", None);
        let n_chain_all_exh_grp = mk_sub_node(
            "n-chain-exh-grp",
            "sub-ok",
            "全耗尽前置池家宽",
            Some(ChainDialerTarget::Group {
                group_id: "g-front-exh".to_string(),
            }),
        );
        let n_chain_mixed_grp = mk_sub_node(
            "n-chain-mixed-grp",
            "sub-ok",
            "跨家前置池家宽",
            Some(ChainDialerTarget::Group {
                group_id: "g-front-mixed".to_string(),
            }),
        );

        let g_front_exh = MultiGroup {
            id: "g-front-exh".to_string(),
            name: "全耗尽前置池".to_string(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec!["front-exh".to_string()],
            active_node_id: Some("front-exh".to_string()),
            ..Default::default()
        };
        let g_front_mixed = MultiGroup {
            id: "g-front-mixed".to_string(),
            name: "跨家前置池".to_string(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec!["front-exh".to_string(), "front-ok".to_string()],
            active_node_id: Some("front-ok".to_string()),
            ..Default::default()
        };
        let mut g_main = MultiGroup {
            id: "g-main".to_string(),
            name: "台湾多选组".to_string(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec![
                "n-exh".to_string(),
                "n-exp".to_string(),
                "n-broken".to_string(),
                "n-chain-exh-single".to_string(),
                "n-chain-exh-grp".to_string(),
                "n-chain-mixed-grp".to_string(),
                "n-ok".to_string(),
            ],
            active_node_id: Some("n-exh".to_string()),
            ..Default::default()
        };

        let nodes = vec![
            n_exhausted,
            n_expired,
            n_healthy,
            n_broken_chain,
            n_chain_exh_single,
            n_front_exh,
            n_front_ok,
            n_chain_all_exh_grp,
            n_chain_mixed_grp,
        ];
        let all_groups = vec![g_front_exh.clone(), g_front_mixed.clone(), g_main.clone()];
        let subs = vec![
            sub_exhausted.clone(),
            sub_expired.clone(),
            sub_unknown_total.clone(),
            sub_healthy.clone(),
        ];

        // Even when exhausted node has the highest historical speed, selection excludes it cleanly.
        let mut snaps = HashMap::new();
        for (id, up) in [
            ("n-exh", 50.0),
            ("n-exp", 45.0),
            ("n-broken", 40.0),
            ("n-chain-exh-single", 38.0),
            ("n-chain-exh-grp", 36.0),
            ("n-chain-mixed-grp", 20.0),
            ("n-ok", 15.0),
        ] {
            snaps.insert(
                id.to_string(),
                ProbeSnapshot {
                    node_id: id.to_string(),
                    tested_at: "2026-12-13T05:00:00Z".to_string(),
                    ok: true,
                    latency_ms: Some(50.0),
                    up_mbps: Some(up),
                    down_mbps: Some(100.0),
                    google_clean: Some(true),
                    ..Default::default()
                },
            );
        }

        let (eff, summary) =
            effective_nodes_for_group_selection(&g_main, &nodes, &subs, &all_groups, now_utc);
        assert!(!summary.all_excluded_fallback);
        assert_eq!(summary.broken_chain_nodes, 1);
        assert_eq!(summary.exhausted_sub_nodes, 3); // n-exh + n-chain-exh-single + n-chain-exh-grp
        assert_eq!(summary.expired_sub_nodes, 1); // n-exp
        // Cross-vendor chain landing still has `front-ok`, so it stays enabled!
        assert!(eff.iter().find(|n| n.id == "n-chain-mixed-grp").unwrap().enabled);
        assert!(eff.iter().find(|n| n.id == "n-ok").unwrap().enabled);
        assert!(!eff.iter().find(|n| n.id == "n-exh").unwrap().enabled);
        assert!(!eff.iter().find(|n| n.id == "n-broken").unwrap().enabled);

        // Reconcile smoothly rotates active node off exhausted subscription onto healthy candidate
        // WITHOUT mutating `g_main.member_node_ids`. Under Stage 48 B2, healthy single-hop `n-ok`
        // ranks ahead of bound chain `n-chain-mixed-grp`, while `n-chain-mixed-grp` remains enabled
        // and immediately serves as the top fallback when `n-ok` is excluded.
        let orig_members = g_main.member_node_ids.clone();
        let dec = reconcile_group_best_node_in_memory(&mut g_main, &eff, &snaps)
            .expect("exhausted active node must gracefully rotate to healthy peer");
        assert_eq!(dec.to_node_id, "n-ok");
        assert_eq!(
            pick_best_group_candidate(&g_main, &eff, &snaps, Some("n-ok")).as_deref(),
            Some("n-chain-mixed-grp"),
            "cross-vendor healthy mixed-front chain must remain selectable as fallback"
        );
        assert_eq!(g_main.member_node_ids, orig_members);

        // Human-readable active unavailable reason checks.
        assert!(active_node_unavailable_reason_zh("n-exh", &nodes, &subs, &all_groups, now_utc)
            .unwrap()
            .contains("流量已用尽"));
        assert!(active_node_unavailable_reason_zh("n-exp", &nodes, &subs, &all_groups, now_utc)
            .unwrap()
            .contains("已到期"));
        assert!(active_node_unavailable_reason_zh("n-broken", &nodes, &subs, &all_groups, now_utc)
            .unwrap()
            .contains("链式前置"));
        assert!(active_node_unavailable_reason_zh("n-chain-exh-single", &nodes, &subs, &all_groups, now_utc)
            .unwrap()
            .contains("流量已用尽"));
        assert!(active_node_unavailable_reason_zh("n-chain-mixed-grp", &nodes, &subs, &all_groups, now_utc).is_none());
        assert!(active_node_unavailable_reason_zh("n-ok", &nodes, &subs, &all_groups, now_utc).is_none());

        // Resetting quota automatically restores the subscription's nodes to healthy selection!
        sub_exhausted.traffic_used_bytes = 0;
        let subs_reset = vec![
            sub_exhausted,
            sub_expired,
            sub_unknown_total,
            sub_healthy,
        ];
        let (eff_after_reset, summary_reset) =
            effective_nodes_for_group_selection(&g_main, &nodes, &subs_reset, &all_groups, now_utc);
        assert_eq!(summary_reset.exhausted_sub_nodes, 0);
        assert!(eff_after_reset.iter().find(|n| n.id == "n-exh").unwrap().enabled);
        assert_eq!(
            pick_best_group_candidate(&g_main, &eff_after_reset, &snaps, None).as_deref(),
            Some("n-exh")
        );

        // Safety fallback: if ALL members are unavailable, restore non-broken members FIRST while
        // keeping broken-chain nodes excluded so they never silently downgrade to direct egress.
        let g_all_bad = MultiGroup {
            id: "g-all-bad".to_string(),
            name: "全失效组".to_string(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec!["n-exp".to_string(), "n-broken".to_string()],
            active_node_id: Some("n-exp".to_string()),
            ..Default::default()
        };
        let (eff_fallback, summary_fb) =
            effective_nodes_for_group_selection(&g_all_bad, &nodes, &subs_reset, &all_groups, now_utc);
        assert!(summary_fb.all_excluded_fallback);
        assert!(eff_fallback.iter().find(|n| n.id == "n-exp").unwrap().enabled);
        assert!(
            !eff_fallback.iter().find(|n| n.id == "n-broken").unwrap().enabled,
            "all-excluded fallback must keep broken-chain node disabled when non-broken member exists"
        );
    }

    #[test]
    fn l1_freshness_respects_transport_stability_and_windsurf_gate_scope() {
        let fresh_ts = (Utc::now() - chrono::Duration::minutes(5)).to_rfc3339();
        let stale_ts = (Utc::now() - chrono::Duration::hours(48)).to_rfc3339();

        // 1. Guard-refreshed node (fresh Google+3AI, stale historical Windsurf) must stay FRESH
        //    for normal groups without a Windsurf gate, and turn STALE only if Windsurf is gated.
        let mut snap_guard_refreshed = ProbeSnapshot {
            node_id: "n-tcp-stale".to_string(),
            tested_at: fresh_ts.clone(),
            ok: true,
            latency_ms: Some(80.0),
            up_mbps: Some(30.0),
            down_mbps: Some(30.0),
            google_clean: Some(true),
            ..Default::default()
        };
        snap_guard_refreshed
            .unlocked_sites
            .insert("gemini".to_string(), true);
        snap_guard_refreshed
            .unlocked_sites
            .insert("windsurf".to_string(), true);
        snap_guard_refreshed
            .per_probe_tested_at
            .insert("builtin_google_cn".to_string(), fresh_ts.clone());
        snap_guard_refreshed
            .per_probe_tested_at
            .insert("builtin_unlock_gemini".to_string(), fresh_ts.clone());
        snap_guard_refreshed
            .per_probe_tested_at
            .insert("builtin_unlock_windsurf".to_string(), stale_ts.clone());

        assert!(
            !is_l1_green_stale_24h(Some(&snap_guard_refreshed)),
            "default guard refresh must not be aged out by unrefreshed windsurf"
        );
        let g_no_ws = MultiGroup {
            id: "g-no-ws".to_string(),
            name: "常规组".to_string(),
            mode: MultiGroupMode::StickyBest,
            ..Default::default()
        };
        let g_with_ws = MultiGroup {
            id: "g-ws".to_string(),
            name: "WS组".to_string(),
            mode: MultiGroupMode::StickyBest,
            hard_gates: vec!["site_unlocked(\"windsurf\") == 1".to_string()],
            ..Default::default()
        };
        assert_eq!(l1_freshness_tier_for_group(Some(&snap_guard_refreshed), &g_no_ws), 0);
        assert_eq!(l1_freshness_tier_for_group(Some(&snap_guard_refreshed), &g_with_ws), 1);

        // 2. Non-empty per_probe_tested_at missing `builtin_google_cn` must NOT be whitewashed
        //    by a fresh single AI probe timestamp.
        let mut snap_missing_google_ts = snap_guard_refreshed.clone();
        snap_missing_google_ts
            .per_probe_tested_at
            .remove("builtin_google_cn");
        assert!(is_l1_green_stale_24h(Some(&snap_missing_google_ts)));

        // 3. Outer stratification invariant: UDP-only fresh node and L0-only unprobed TCP node
        //    must NEVER outrank a stable TCP node with stale (>24h) verified L1, while a fresh
        //    stable TCP node strictly beats the stale stable TCP node.
        let mut n_tcp_stale = ProxyNode::default();
        n_tcp_stale.id = "n-tcp-stale".to_string();
        n_tcp_stale.name = "TCP-旧绿".to_string();
        n_tcp_stale.protocol = "vless".to_string();
        n_tcp_stale.enabled = true;

        let mut n_tcp_l0_only = ProxyNode::default();
        n_tcp_l0_only.id = "n-tcp-l0".to_string();
        n_tcp_l0_only.name = "TCP-仅L0".to_string();
        n_tcp_l0_only.protocol = "vless".to_string();
        n_tcp_l0_only.enabled = true;

        let mut n_udp_fresh = ProxyNode::default();
        n_udp_fresh.id = "n-udp-fresh".to_string();
        n_udp_fresh.name = "UDP-新鲜".to_string();
        n_udp_fresh.protocol = "hysteria2".to_string();
        n_udp_fresh.enabled = true;

        let mut s_tcp_stale = ProbeSnapshot {
            node_id: "n-tcp-stale".to_string(),
            tested_at: fresh_ts.clone(),
            ok: true,
            latency_ms: Some(120.0),
            up_mbps: Some(20.0),
            down_mbps: Some(20.0),
            google_clean: Some(true),
            ..Default::default()
        };
        s_tcp_stale
            .per_probe_tested_at
            .insert("builtin_google_cn".to_string(), stale_ts.clone());

        let mut s_tcp_l0 = ProbeSnapshot {
            node_id: "n-tcp-l0".to_string(),
            tested_at: fresh_ts.clone(),
            ok: true,
            latency_ms: Some(30.0),
            up_mbps: Some(80.0),
            down_mbps: Some(80.0),
            google_clean: None,
            ..Default::default()
        };
        s_tcp_l0
            .per_probe_tested_at
            .insert("builtin_latency".to_string(), fresh_ts.clone());

        let mut s_udp_fresh = ProbeSnapshot {
            node_id: "n-udp-fresh".to_string(),
            tested_at: fresh_ts.clone(),
            ok: true,
            latency_ms: Some(40.0),
            up_mbps: Some(80.0),
            down_mbps: Some(80.0),
            google_clean: Some(true),
            ..Default::default()
        };
        s_udp_fresh
            .per_probe_tested_at
            .insert("builtin_google_cn".to_string(), fresh_ts.clone());

        let nodes = vec![n_tcp_stale.clone(), n_tcp_l0_only, n_udp_fresh];
        let mut snaps = HashMap::new();
        snaps.insert("n-tcp-stale".to_string(), s_tcp_stale);
        snaps.insert("n-tcp-l0".to_string(), s_tcp_l0);
        snaps.insert("n-udp-fresh".to_string(), s_udp_fresh);

        let g = MultiGroup {
            id: "g-strat".to_string(),
            name: "分层组".to_string(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec![
                "n-tcp-stale".to_string(),
                "n-tcp-l0".to_string(),
                "n-udp-fresh".to_string(),
            ],
            ..Default::default()
        };
        assert_eq!(
            pick_best_group_candidate(&g, &nodes, &snaps, None).as_deref(),
            Some("n-tcp-stale"),
            "verified stable TCP node (even >24h stale) must beat both L0-only unprobed TCP and UDP-only fresh node"
        );

        // 4. Gemini-gated non-strict group must hard-exclude a node whose Google check is dirty
        //    even if cached `unlocked_sites["gemini"] == true` and it is the sole member.
        let mut s_google_dirty_gemini_true = ProbeSnapshot {
            node_id: "n-tcp-stale".to_string(),
            tested_at: fresh_ts.clone(),
            ok: true,
            latency_ms: Some(60.0),
            google_clean: Some(false),
            ..Default::default()
        };
        s_google_dirty_gemini_true
            .unlocked_sites
            .insert("gemini".to_string(), true);
        let mut dirty_snaps = HashMap::new();
        dirty_snaps.insert("n-tcp-stale".to_string(), s_google_dirty_gemini_true);
        let g_gemini_only = MultiGroup {
            id: "g-gemini-only".to_string(),
            name: "Gemini单门禁组".to_string(),
            mode: MultiGroupMode::StickyBest,
            hard_gates: vec!["site_unlocked(\"gemini\") == 1".to_string()],
            member_node_ids: vec!["n-tcp-stale".to_string()],
            ..Default::default()
        };
        assert_eq!(
            pick_best_group_candidate(&g_gemini_only, &[n_tcp_stale], &dirty_snaps, None),
            None,
            "Google-dirty node with cached gemini=true must be hard-excluded by Gemini gate"
        );
    }

    #[test]
    fn chained_fallback_places_after_instability_and_preserves_sticky_healthy_chain() {
        use catcloud_core::models::ChainDialerTarget;

        let fresh_ts = Utc::now().to_rfc3339();
        let n_direct_healthy = mk_node("n-direct-ok", "Direct-OK");
        let n_direct_unstable = mk_node("n-direct-instab", "Direct-Instab");
        let mut n_chain_stable = mk_node("n-chain-ok", "Chain-OK");
        n_chain_stable.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: "n-front".to_string(),
        });

        let nodes = vec![
            n_direct_healthy.clone(),
            n_direct_unstable.clone(),
            n_chain_stable.clone(),
        ];

        let mk_snap = |id: &str, up: f64, down: f64, lat: f64, storm_cnt: u32| ProbeSnapshot {
            node_id: id.to_string(),
            tested_at: fresh_ts.clone(),
            ok: true,
            latency_ms: Some(lat),
            up_mbps: Some(up),
            down_mbps: Some(down),
            google_clean: Some(true),
            recent_instability_count: storm_cnt,
            recent_storm_count: storm_cnt,
            recent_6h_storm_count: storm_cnt,
            ..Default::default()
        };
        let mut snaps = HashMap::new();
        snaps.insert("n-direct-ok".into(), mk_snap("n-direct-ok", 20.0, 80.0, 110.0, 0));
        snaps.insert("n-direct-instab".into(), mk_snap("n-direct-instab", 90.0, 300.0, 40.0, 2));
        snaps.insert("n-chain-ok".into(), mk_snap("n-chain-ok", 80.0, 260.0, 50.0, 0));

        // 1. Healthy direct strictly beats higher-score healthy chain.
        let g_both = MultiGroup {
            id: "g-chain-order".into(),
            name: "链式排序组".into(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec![
                "n-direct-ok".into(),
                "n-direct-instab".into(),
                "n-chain-ok".into(),
            ],
            ..Default::default()
        };
        assert_eq!(
            pick_best_group_candidate(&g_both, &nodes, &snaps, None).as_deref(),
            Some("n-direct-ok")
        );

        // 2. Stable chain strictly beats unstable direct (`want_chained` AFTER `target_instability`).
        let g_instab_vs_chain = MultiGroup {
            id: "g-instab-vs-chain".into(),
            name: "稳态链式优先于失稳单跳".into(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec!["n-direct-instab".into(), "n-chain-ok".into()],
            ..Default::default()
        };
        assert_eq!(
            pick_best_group_candidate(&g_instab_vs_chain, &nodes, &snaps, None).as_deref(),
            Some("n-chain-ok")
        );

        // 3. Reconcile preserves sticky healthy active chained node (no unprovoked IP drift).
        let mut g_sticky_chain = MultiGroup {
            active_node_id: Some("n-chain-ok".into()),
            ..g_both
        };
        assert!(
            reconcile_group_best_node_in_memory_with_runtime(
                &mut g_sticky_chain,
                &nodes,
                &snaps,
                None,
                Instant::now(),
            )
            .is_none(),
            "healthy stable active chained node must keep sticky protection on reconcile"
        );
        assert_eq!(g_sticky_chain.active_node_id.as_deref(), Some("n-chain-ok"));
    }

    #[test]
    fn pick_group_candidates_with_cooldown_and_runtime_and_subs_applies_scarcity_penalty() {
        let now_utc = Utc::now();
        let now_inst = Instant::now();
        let gib = 1024u64 * 1024 * 1024;
        let subs = vec![
            SubscriptionRecord {
                id: "sub-scarce".into(),
                name: "Scarce Sub".into(),
                traffic_total_bytes: 100 * gib,
                traffic_used_bytes: 99 * gib,
                enabled: true,
                ..Default::default()
            },
            SubscriptionRecord {
                id: "sub-plenty".into(),
                name: "Plenty Sub".into(),
                traffic_total_bytes: 500 * gib,
                traffic_used_bytes: 50 * gib,
                enabled: true,
                ..Default::default()
            },
        ];
        let mk_node = |id: &str, sub: &str, mult: f64| ProxyNode {
            id: id.into(),
            name: id.into(),
            sub_id: sub.into(),
            protocol: "trojan".into(),
            server: format!("{id}.example.test"),
            port: 443,
            enabled: true,
            multiplier: mult,
            ..Default::default()
        };
        let nodes = vec![
            mk_node("n-active", "sub-plenty", 1.0),
            mk_node("n-scarce-3x", "sub-scarce", 3.0),
            mk_node("n-plenty-1x", "sub-plenty", 1.0),
        ];
        let mk_snap = |id: &str, up: f64, down: f64, lat: f64| ProbeSnapshot {
            node_id: id.into(),
            ok: true,
            latency_ms: Some(lat),
            up_mbps: Some(up),
            down_mbps: Some(down),
            google_clean: Some(true),
            ..Default::default()
        };
        let mut snaps = HashMap::new();
        snaps.insert("n-active".into(), mk_snap("n-active", 20.0, 80.0, 80.0));
        // `n-scarce-3x` has faster raw metrics (raw ~948.7 vs ~788.6) so without `subs` it
        // outranks `n-plenty-1x`, while with `Some(&subs)` the 3x scarcity penalty (~377.6) drops
        // it to ~571.0 behind `n-plenty-1x`.
        snaps.insert("n-scarce-3x".into(), mk_snap("n-scarce-3x", 80.0, 200.0, 50.0));
        snaps.insert("n-plenty-1x".into(), mk_snap("n-plenty-1x", 22.0, 100.0, 80.0));

        let group = MultiGroup {
            id: "g-scarcity-subs".into(),
            name: "稀缺度透传组".into(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec![
                "n-active".into(),
                "n-scarce-3x".into(),
                "n-plenty-1x".into(),
            ],
            active_node_id: Some("n-active".into()),
            ..Default::default()
        };
        let empty_cd = HashSet::new();
        let without_subs = pick_group_candidates_with_cooldown_and_runtime_and_subs(
            &group,
            &nodes,
            &snaps,
            Some("n-active"),
            &empty_cd,
            None,
            now_inst,
            4,
            None,
            None,
            now_utc,
        );
        let with_subs = pick_group_candidates_with_cooldown_and_runtime_and_subs(
            &group,
            &nodes,
            &snaps,
            Some("n-active"),
            &empty_cd,
            None,
            now_inst,
            4,
            Some(&subs),
            Some(&nodes),
            now_utc,
        );
        assert_eq!(without_subs, vec!["n-scarce-3x", "n-plenty-1x"]);
        assert_eq!(with_subs, vec!["n-plenty-1x", "n-scarce-3x"]);
    }

    #[test]
    fn stage48_review_a_unknown_google_clean_sorry_captcha_ranks_behind_clean_and_never_gains_fast_pass() {
        let now_inst = Instant::now();
        let now_utc = Utc::now();
        let tested_at = now_utc.to_rfc3339();
        let mk_node = |id: &str| ProxyNode {
            id: id.into(),
            sub_id: "sub-a".into(),
            name: id.into(),
            protocol: "trojan".into(),
            server: "198.51.100.10".into(),
            port: 443,
            enabled: true,
            ..Default::default()
        };
        let nodes = vec![
            mk_node("n-active"),
            mk_node("n-captcha-unknown"),
            mk_node("n-clean"),
        ];
        let mut snaps = HashMap::new();
        snaps.insert(
            "n-active".into(),
            ProbeSnapshot {
                node_id: "n-active".into(),
                tested_at: tested_at.clone(),
                ok: true,
                latency_ms: Some(120.0),
                up_mbps: Some(10.0),
                down_mbps: Some(50.0),
                google_clean: Some(true),
                ..Default::default()
            },
        );
        let mut clean_sites = HashMap::new();
        clean_sites.insert("gemini".into(), true);
        snaps.insert(
            "n-clean".into(),
            ProbeSnapshot {
                node_id: "n-clean".into(),
                tested_at: tested_at.clone(),
                ok: true,
                latency_ms: Some(140.0),
                up_mbps: Some(25.0),
                down_mbps: Some(100.0),
                google_clean: Some(true),
                unlocked_sites: clean_sites,
                ..Default::default()
            },
        );
        let mut cap_sites = HashMap::new();
        cap_sites.insert("gemini".into(), false);
        let mut cap_detail = HashMap::new();
        cap_detail.insert(
            "builtin_unlock_gemini".into(),
            "semantic_gemini: unlocked=false, reason=gemini_or_antigravity_blocked, app=blocked(status=302,url=true,body=false), app_redirect_kind=sorry_captcha, cloudcode=ok(status=401), google_clean=NONE, yt_gl=TW, cf_loc=TW, ip_risk=clean, flags=[], asn=AS64512"
                .to_string(),
        );
        let cap_snap = ProbeSnapshot {
            node_id: "n-captcha-unknown".into(),
            tested_at,
            ok: true,
            latency_ms: Some(40.0),
            up_mbps: Some(90.0),
            down_mbps: Some(250.0),
            google_clean: Some(true),
            unlocked_sites: cap_sites,
            per_probe_detail: cap_detail,
            ..Default::default()
        };
        assert!(!cap_snap.is_gemini_web_sorry_captcha_only());
        assert!(cap_snap.is_gemini_web_sorry_captcha_any());
        assert!(!cap_snap.is_gemini_hard_restricted());
        snaps.insert("n-captcha-unknown".into(), cap_snap);

        let group = MultiGroup {
            id: "g-captcha-rank".into(),
            name: "验证码不倒挂组".into(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec![
                "n-active".into(),
                "n-captcha-unknown".into(),
                "n-clean".into(),
            ],
            active_node_id: Some("n-active".into()),
            ..Default::default()
        };
        let empty_cd = HashSet::new();
        let ranked = pick_group_candidates_with_cooldown_and_runtime_and_subs(
            &group,
            &nodes,
            &snaps,
            Some("n-active"),
            &empty_cd,
            None,
            now_inst,
            4,
            None,
            None,
            now_utc,
        );
        assert_eq!(ranked, vec!["n-clean", "n-captcha-unknown"]);
    }

    #[test]
    fn stage49_fallback_seat_and_multi_front_pool_ranking_invariants() {
        let now_inst = Instant::now();
        let now_utc = DateTime::parse_from_rfc3339("2027-01-02T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let sub_ok = SubscriptionRecord {
            id: "sub-ok".into(),
            name: "OK".into(),
            traffic_used_bytes: 10,
            traffic_total_bytes: 100,
            ..Default::default()
        };
        let sub_exh = SubscriptionRecord {
            id: "sub-exh".into(),
            name: "EXH".into(),
            traffic_used_bytes: 100,
            traffic_total_bytes: 100,
            ..Default::default()
        };
        let subs = vec![sub_ok, sub_exh];

        let mut f1 = mk_node("f-1", "HK1");
        f1.sub_id = "sub-ok".into();
        let mut f2 = mk_node("f-2", "HK2");
        f2.sub_id = "sub-ok".into();
        let mut f_exh = mk_node("f-exh", "HK-Exh");
        f_exh.sub_id = "sub-exh".into();

        let mut tw_direct = mk_node("tw-direct", "TW-Direct");
        tw_direct.sub_id = "sub-ok".into();

        let mut tw_pooled = mk_node("tw-pooled", "TW-Pooled");
        tw_pooled.sub_id = "sub-ok".into();
        tw_pooled.chain_dialer = Some(catcloud_core::models::ChainDialerTarget::Group {
            group_id: "g-hk-2ok".into(),
        });

        let mut tw_mixed_pool = mk_node("tw-mixed", "TW-Mixed");
        tw_mixed_pool.sub_id = "sub-ok".into();
        tw_mixed_pool.chain_dialer = Some(catcloud_core::models::ChainDialerTarget::Group {
            group_id: "g-hk-1ok-1exh".into(),
        });

        let mut jp_fb = mk_node("jp-fb", "JP-Fallback");
        jp_fb.sub_id = "sub-ok".into();

        let g_hk_2ok = MultiGroup {
            id: "g-hk-2ok".into(),
            name: "HK2".into(),
            member_node_ids: vec!["f-1".into(), "f-2".into()],
            ..Default::default()
        };
        let g_hk_mixed = MultiGroup {
            id: "g-hk-1ok-1exh".into(),
            name: "HKMixed".into(),
            member_node_ids: vec!["f-1".into(), "f-exh".into()],
            ..Default::default()
        };
        let tw_group = MultiGroup {
            id: "g-tw".into(),
            name: "TW".into(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec![
                "tw-direct".into(),
                "tw-pooled".into(),
                "tw-mixed".into(),
                "jp-fb".into(),
            ],
            fallback_member_node_ids: vec!["jp-fb".into()],
            formula_expr: "up_mbps * 10".into(),
            ..Default::default()
        };
        let all_nodes = vec![
            f1,
            f2,
            f_exh,
            tw_direct.clone(),
            tw_pooled.clone(),
            tw_mixed_pool.clone(),
            jp_fb.clone(),
        ];
        let all_groups = vec![g_hk_2ok, g_hk_mixed, tw_group.clone()];
        let group_nodes = vec![tw_direct, tw_pooled, tw_mixed_pool, jp_fb];

        let mk_clean_snap = |id: &str, up: f64, dirty_24h: u32, clean: Option<bool>| ProbeSnapshot {
            node_id: id.into(),
            tested_at: now_utc.to_rfc3339(),
            ok: true,
            latency_ms: Some(60.0),
            up_mbps: Some(up),
            down_mbps: Some(up),
            google_clean: clean,
            yt_gl: Some("TW".into()),
            cf_loc: Some("TW".into()),
            recent_google_dirty_count: dirty_24h,
            ..Default::default()
        };

        // 1. Multi-front pooled chain (2 healthy fronts, 20M) beats direct (12M),
        //    while 1-healthy + 1-exhausted mixed pool (30M) stays demoted behind direct,
        //    and high-speed fallback `jp-fb` (80M) stays strictly behind ALL compliant primaries.
        let mut snaps = HashMap::new();
        snaps.insert("tw-direct".into(), mk_clean_snap("tw-direct", 12.0, 0, Some(true)));
        snaps.insert("tw-pooled".into(), mk_clean_snap("tw-pooled", 20.0, 0, Some(true)));
        snaps.insert("tw-mixed".into(), mk_clean_snap("tw-mixed", 30.0, 0, Some(true)));
        snaps.insert("jp-fb".into(), mk_clean_snap("jp-fb", 80.0, 0, Some(true)));

        let empty_cd = HashSet::new();
        let ranked = pick_group_candidates_with_buckets_and_runtime_and_subs_and_groups(
            &tw_group,
            &group_nodes,
            &snaps,
            None,
            &empty_cd,
            None,
            now_inst,
            10,
            Some(&subs),
            Some(&all_nodes),
            Some(&all_groups),
            now_utc,
        );
        let ranked_ids: Vec<&str> = ranked.iter().map(|(id, _)| id.as_str()).collect();
        assert_eq!(ranked_ids, vec!["tw-pooled", "tw-direct", "tw-mixed", "jp-fb"]);

        // 2. Review A P1-3 counterexample: compliant `purity_tier == 1` primary (flaky 24h, not
        //    currently hard-dirty) MUST still beat `purity_tier == 0` fallback seat;
        //    whereas once ALL primaries become `purity_tier == 2` hard-dirty, healthy fallback takes #1.
        snaps.insert("tw-direct".into(), mk_clean_snap("tw-direct", 12.0, 1, Some(true)));
        snaps.insert("tw-pooled".into(), mk_clean_snap("tw-pooled", 20.0, 1, Some(true)));
        snaps.insert("tw-mixed".into(), mk_clean_snap("tw-mixed", 30.0, 1, Some(true)));
        assert_eq!(
            pick_best_group_candidate_with_runtime_and_subs_and_groups(
                &tw_group,
                &group_nodes,
                &snaps,
                None,
                None,
                now_inst,
                Some(&subs),
                Some(&all_nodes),
                Some(&all_groups),
                now_utc,
            )
            .as_deref(),
            Some("tw-pooled")
        );

        // Now mark all 3 primaries hard-dirty (`google_clean = Some(false)` -> purity_tier == 2).
        snaps.insert("tw-direct".into(), mk_clean_snap("tw-direct", 12.0, 1, Some(false)));
        snaps.insert("tw-pooled".into(), mk_clean_snap("tw-pooled", 20.0, 1, Some(false)));
        snaps.insert("tw-mixed".into(), mk_clean_snap("tw-mixed", 30.0, 1, Some(false)));
        assert_eq!(
            pick_best_group_candidate_with_runtime_and_subs_and_groups(
                &tw_group,
                &group_nodes,
                &snaps,
                None,
                None,
                now_inst,
                Some(&subs),
                Some(&all_nodes),
                Some(&all_groups),
                now_utc,
            )
            .as_deref(),
            Some("jp-fb")
        );

        // 3. All members marked fallback degrades cleanly without deadlocking.
        let mut all_fb_group = tw_group.clone();
        all_fb_group.fallback_member_node_ids = all_fb_group.member_node_ids.clone();
        assert_eq!(
            pick_best_group_candidate_with_runtime_and_subs_and_groups(
                &all_fb_group,
                &group_nodes,
                &snaps,
                None,
                None,
                now_inst,
                Some(&subs),
                Some(&all_nodes),
                Some(&all_groups),
                now_utc,
            )
            .as_deref(),
            Some("jp-fb")
        );
    }
}

