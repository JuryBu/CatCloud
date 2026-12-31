use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use catcloud_core::models::{MultiGroup, ProbeSnapshot, ProxyNode};
use catcloud_core::probe::account_guard::{
    AccountGuardNodeCheckReport, AccountGuardService, AccountGuardVerdict,
    GEMINI_WEB_SORRY_CAPTCHA_REASON_ZH, classify_account_guard_records,
};
use catcloud_core::strategy::{
    NodeHealthPool, RuntimeDualHealth, evaluate_group_candidates_with_runtime,
};
use chrono::{DateTime, Utc};

use crate::commands::{
    self, AccountGuardEventDto, AccountGuardStatusDto, AccountGuardTargetStatusDto,
};

use super::{
    ACCOUNT_GUARD_ALL_DIRTY_BACKOFF_SECS, ACCOUNT_GUARD_BG_DIRTY_RECHECK_LIMIT,
    ACCOUNT_GUARD_CONSECUTIVE_INCONCLUSIVE_SWITCH_THRESHOLD,
    ACCOUNT_GUARD_DIRTY_RECHECK_MIN_AGE_SECS, ACCOUNT_GUARD_FULL_POOL_REFRESH_AGE_SECS,
    ACCOUNT_GUARD_FULL_POOL_SWEEP_MAX, ACCOUNT_GUARD_HISTORY_DIRTY_SWEEP_AGE_SECS,
    ACCOUNT_GUARD_INCONCLUSIVE_BACKOFFS_SECS, ACCOUNT_GUARD_L1_STALL_ALERT_COOLDOWN_SECS,
    ACCOUNT_GUARD_MANUAL_POOL_SWEEP_MAX, ACCOUNT_GUARD_MAX_RECENT_EVENTS, PreSwitchVerifyOutcome,
};

#[derive(Debug, Clone)]
pub(super) struct GuardTargetSpec {
    pub(super) target_kind: &'static str,
    pub(super) group: Option<MultiGroup>,
    pub(super) active_node: ProxyNode,
    pub(super) active_node_id_in_db: Option<String>,
    pub(super) required_services: Vec<AccountGuardService>,
    pub(super) prewarm_candidates: Vec<ProxyNode>,
}

/// Compute the oldest (`min`) timestamp across every required L1 account-guard probe inside
/// `snap.per_probe_tested_at`. Returns `None` if any required service has never been probed,
/// deliberately ignoring top-level `snap.tested_at` (which L0 latency checks overwrite).
pub(crate) fn oldest_required_l1_tested_at(
    snap: Option<&ProbeSnapshot>,
    required_services: &[AccountGuardService],
) -> Option<DateTime<Utc>> {
    let snap = snap?;
    if required_services.is_empty() {
        return None;
    }
    let mut oldest: Option<DateTime<Utc>> = None;
    for svc in required_services {
        let raw = snap.per_probe_tested_at.get(svc.probe_id())?;
        let parsed = DateTime::parse_from_rfc3339(raw.trim())
            .ok()?
            .with_timezone(&Utc);
        oldest = Some(match oldest {
            Some(cur) if cur <= parsed => cur,
            _ => parsed,
        });
    }
    oldest
}

/// Compute the newest (`max`) L1 timestamp across all required services AND any recorded L1
/// unlock/google probes (falling back to top-level `snap.tested_at`), so a node recently flagged
/// `proxy_risk` by any L1 probe (even outside `required_services`) honors the dirty recheck
/// cooldown instead of being immediately re-probed.
pub(crate) fn latest_required_l1_tested_at(
    snap: Option<&ProbeSnapshot>,
    required_services: &[AccountGuardService],
) -> Option<DateTime<Utc>> {
    let snap = snap?;
    let mut newest: Option<DateTime<Utc>> = None;
    let parse_and_merge = |target: &mut Option<DateTime<Utc>>, raw: &str| {
        if let Ok(parsed) = DateTime::parse_from_rfc3339(raw.trim()) {
            let utc = parsed.with_timezone(&Utc);
            *target = Some(match *target {
                Some(cur) if cur >= utc => cur,
                _ => utc,
            });
        }
    };
    for svc in required_services {
        if let Some(raw) = snap.per_probe_tested_at.get(svc.probe_id()) {
            parse_and_merge(&mut newest, raw);
        }
    }
    for (pid, raw) in &snap.per_probe_tested_at {
        if pid == "builtin_google_cn" || pid.starts_with("builtin_unlock_") {
            parse_and_merge(&mut newest, raw);
        }
    }
    if newest.is_none() && !snap.tested_at.trim().is_empty() {
        parse_and_merge(&mut newest, &snap.tested_at);
    }
    newest
}

/// Resolve tiered anti-whitewash cooldown duration (in seconds) for background dirty-node
/// rechecks based on the node's confirmed 24-hour Google dirty incident count:
/// - `0` incidents: `Some(min_age_secs)` (preserves existing 30m default for non-Google / AI-only dirty nodes);
/// - `1` incident: `Some(min_age_secs.max(7200))` (2 hours);
/// - `2` incidents: `Some(min_age_secs.max(21600))` (6 hours);
/// - `>= 3` incidents: `None` (blocks automatic background whitewash rechecks for 24h).
pub(crate) fn stale_dirty_recheck_cooldown_secs(
    recent_google_dirty_count: u32,
    min_age_secs: i64,
) -> Option<i64> {
    let base = min_age_secs.max(60);
    match recent_google_dirty_count {
        0 => Some(base),
        1 => Some(base.max(7_200)),
        2 => Some(base.max(21_600)),
        _ => None,
    }
}

/// Choose the number of independent HTTP/1.1 `www.google.com/` verification passes for L1
/// account-guard checks: nodes with any confirmed Google dirty incident in the last 24 hours
/// are strictly verified with 3 passes (`3`), while clean nodes default to `2`.
pub(crate) fn google_home_passes_for_snapshot(snap: Option<&ProbeSnapshot>) -> usize {
    if snap.is_some_and(|s| s.recent_google_dirty_count > 0) {
        3
    } else {
        2
    }
}

/// Pick up to `limit` enabled group members that are currently flagged dirty/restricted by stale
/// L1 snapshots, applying tiered anti-whitewash cooldowns based on `recent_google_dirty_count`:
/// - When `allow_repeat_offender_fallback == false` (normal background cycles), nodes with
///   `recent_google_dirty_count >= 3` in the past 24 hours are strictly excluded from auto-recheck.
/// - When `allow_repeat_offender_fallback == true` (all-dirty group failover rescue only),
///   `>= 3` repeat-offender nodes may be rechecked once older than `min_age_secs`, ranked strictly
///   behind lower-incident nodes.
#[allow(clippy::too_many_arguments)]
pub(crate) fn pick_stale_dirty_recheck_candidates(
    group: &MultiGroup,
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    required_services: &[AccountGuardService],
    exclude_ids: &HashSet<String>,
    min_age_secs: i64,
    now_utc: DateTime<Utc>,
    limit: usize,
    allow_repeat_offender_fallback: bool,
) -> Vec<ProxyNode> {
    if limit == 0 {
        return Vec::new();
    }
    let fallback_min_secs = min_age_secs.max(60);
    let mut eligible: Vec<(u32, f64, i64, String, ProxyNode)> = Vec::new();
    for node in nodes {
        if !node.enabled || exclude_ids.contains(&node.id) {
            continue;
        }
        if !commands::is_valid_group_member(group, &node.id, nodes) {
            continue;
        }
        let Some(snap) = snaps.get(&node.id) else {
            continue;
        };
        if evaluate_fresh_snapshot_risk(snap, required_services).is_none() {
            continue;
        }
        let Some(cooldown_secs) =
            stale_dirty_recheck_cooldown_secs(snap.recent_google_dirty_count, min_age_secs)
                .or_else(|| allow_repeat_offender_fallback.then_some(fallback_min_secs))
        else {
            continue;
        };
        // Require a parseable timestamp strictly older than the tiered cooldown so freshly
        // flagged dirty records are never immediately whitewashed.
        let mut latest_ts = latest_required_l1_tested_at(Some(snap), required_services);
        if let Some(dirty_raw) = snap.last_google_dirty_at.as_deref() {
            if let Ok(parsed_dirty) = DateTime::parse_from_rfc3339(dirty_raw.trim()) {
                let dirty_utc = parsed_dirty.with_timezone(&Utc);
                latest_ts = Some(match latest_ts {
                    Some(cur) if cur >= dirty_utc => cur,
                    _ => dirty_utc,
                });
            }
        }
        let Some(ts) = latest_ts else {
            continue;
        };
        if now_utc.signed_duration_since(ts) < chrono::Duration::seconds(cooldown_secs) {
            continue;
        }
        let up_mbps = snap
            .up_mbps
            .filter(|v| v.is_finite() && *v > 0.0)
            .unwrap_or(0.0);
        eligible.push((
            snap.recent_google_dirty_count,
            up_mbps,
            ts.timestamp(),
            node.id.clone(),
            node.clone(),
        ));
    }
    eligible.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| b.1.total_cmp(&a.1))
            .then_with(|| a.2.cmp(&b.2))
            .then_with(|| a.3.cmp(&b.3))
    });
    eligible.into_iter().take(limit).map(|(_, _, _, _, n)| n).collect()
}

/// Select standby candidates inside an active multi-group for lightweight background L0/L1
/// inspection (no throughput tests) inside the same short-lived isolated probe core as the active
/// node:
/// - When `prewarm_backup_count == 0`, respects opt-out and only piggybacks at most 1 cooldown-ready
///   stale dirty member.
/// - In `TargetedRetryOrStale` mode, quickly prewarms the top `prewarm_backup_count.max(2)` stale
///   ranked backups + 1 cooldown-ready dirty member so recovery cycles remain fast.
/// - In `FullPeriodic` / `Manual` mode, performs a bounded full-pool sweep (up to
///   `ACCOUNT_GUARD_FULL_POOL_SWEEP_MAX` = 12 candidates per group):
///   1. Unprobed or stale non-dirty members AND members with 24h Google-dirty history whose last
///      L1 verification is `>= 10m` old (so historical dirty nodes are continuously re-verified
///      with strict 3-pass checks BEFORE failover ever happens);
///   2. Up to `ACCOUNT_GUARD_BG_DIRTY_RECHECK_LIMIT` (2) currently-dirty members past their tiered
///      anti-whitewash cooldown (2h / 6h; 3+ repeat offenders remain banned for 24h);
///   3. Remaining non-dirty group members whose oldest required L1 record is `>= 15m` old (oldest
///      first), keeping the entire active candidate pool warm for 0 ms failover fast paths.
#[allow(clippy::too_many_arguments)]
pub(crate) fn select_pool_sweep_candidates(
    group: &MultiGroup,
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    required_services: &[AccountGuardService],
    active_node_id: &str,
    ranked_candidate_ids: &[String],
    mode: GuardCycleMode,
    prewarm_backup_count: u8,
    stale_snapshot_min: u32,
    now_utc: DateTime<Utc>,
) -> Vec<ProxyNode> {
    let mut selected: Vec<ProxyNode> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    seen.insert(active_node_id.to_string());

    let min_dirty_age_secs = i64::from(stale_snapshot_min)
        .saturating_mul(60)
        .max(ACCOUNT_GUARD_DIRTY_RECHECK_MIN_AGE_SECS);

    if prewarm_backup_count == 0 {
        for recheck_node in pick_stale_dirty_recheck_candidates(
            group,
            nodes,
            snaps,
            required_services,
            &seen,
            min_dirty_age_secs,
            now_utc,
            1,
            false,
        ) {
            if seen.insert(recheck_node.id.clone()) {
                selected.push(recheck_node);
            }
        }
        return selected;
    }

    if mode == GuardCycleMode::TargetedRetryOrStale {
        let quick_limit = usize::from(prewarm_backup_count).max(2).min(4);
        let require_google = required_services.contains(&AccountGuardService::GoogleClean);
        for cid in ranked_candidate_ids {
            if selected.len() >= quick_limit {
                break;
            }
            if seen.contains(cid) {
                continue;
            }
            let csnap = snaps.get(cid);
            // Enforce the exact same anti-whitewash guards as FullPeriodic: never pull
            // currently-flagged dirty nodes or >=3 chronic repeat offenders into quick prewarm.
            if csnap.is_some_and(|s| evaluate_fresh_snapshot_risk(s, required_services).is_some()) {
                continue;
            }
            if require_google && csnap.is_some_and(|s| s.recent_google_dirty_count >= 3) {
                continue;
            }
            if !is_l1_snapshot_stale(csnap, required_services, stale_snapshot_min, now_utc) {
                continue;
            }
            if let Some(cnode) = nodes.iter().find(|n| &n.id == cid && n.enabled) {
                seen.insert(cnode.id.clone());
                selected.push(cnode.clone());
            }
        }
        for recheck_node in pick_stale_dirty_recheck_candidates(
            group,
            nodes,
            snaps,
            required_services,
            &seen,
            min_dirty_age_secs,
            now_utc,
            1,
            false,
        ) {
            if seen.insert(recheck_node.id.clone()) {
                selected.push(recheck_node);
            }
        }
        return selected;
    }

    let max_sweep = if mode == GuardCycleMode::Manual {
        ACCOUNT_GUARD_MANUAL_POOL_SWEEP_MAX
    } else {
        ACCOUNT_GUARD_FULL_POOL_SWEEP_MAX
    };
    let rank_pos: HashMap<&str, usize> = ranked_candidate_ids
        .iter()
        .enumerate()
        .map(|(i, id)| (id.as_str(), i))
        .collect();

    // Collect every valid enabled standby member of this group (ranked first, plus any unranked).
    let mut non_dirty_urgent: Vec<(u8, i64, usize, ProxyNode)> = Vec::new();
    let mut non_dirty_refresh: Vec<(i64, usize, ProxyNode)> = Vec::new();
    for node in nodes {
        if !node.enabled || seen.contains(&node.id) {
            continue;
        }
        if !commands::is_valid_group_member(group, &node.id, nodes) {
            continue;
        }
        let snap = snaps.get(&node.id);
        // Currently flagged dirty/restricted members are handled strictly by tiered cooldown below.
        if snap.is_some_and(|s| evaluate_fresh_snapshot_risk(s, required_services).is_some()) {
            continue;
        }
        // Chronic repeat offenders (>= 3 confirmed 24h Google dirty hits) are barred from automatic
        // background whitewashing until their 24h window ages out.
        if required_services.contains(&AccountGuardService::GoogleClean)
            && snap.is_some_and(|s| s.recent_google_dirty_count >= 3)
        {
            continue;
        }

        let pos = rank_pos.get(node.id.as_str()).copied().unwrap_or(usize::MAX);
        let oldest = oldest_required_l1_tested_at(snap, required_services);
        let has_dirty_history = snap.is_some_and(|s| s.recent_google_dirty_count > 0);
        let is_stale = is_l1_snapshot_stale(snap, required_services, stale_snapshot_min, now_utc);
        let age_secs = oldest
            .map(|ts| now_utc.signed_duration_since(ts).num_seconds())
            .unwrap_or(i64::MAX);

        if oldest.is_none() {
            // Priority 0: never L1-probed member in this active candidate group.
            non_dirty_urgent.push((0, i64::MIN, pos, node.clone()));
        } else if has_dirty_history && age_secs >= ACCOUNT_GUARD_HISTORY_DIRTY_SWEEP_AGE_SECS {
            // Priority 1: member with 1-2 recent Google-dirty incidents -> proactively verify with
            // strict 3-pass check every >= 10 minutes so we know BEFORE any failover whether it is
            // currently hijacked.
            non_dirty_urgent.push((1, oldest.map(|t| t.timestamp()).unwrap_or(0), pos, node.clone()));
        } else if is_stale {
            // Priority 2: stale L1 snapshot past `stale_snapshot_min`.
            non_dirty_urgent.push((2, oldest.map(|t| t.timestamp()).unwrap_or(0), pos, node.clone()));
        } else if age_secs >= ACCOUNT_GUARD_FULL_POOL_REFRESH_AGE_SECS {
            // Priority 3: rolling pool freshness refresh (>= 15m old, oldest first).
            non_dirty_refresh.push((oldest.map(|t| t.timestamp()).unwrap_or(0), pos, node.clone()));
        }
    }

    non_dirty_urgent.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
            .then_with(|| a.3.id.cmp(&b.3.id))
    });
    for (_, _, _, node) in non_dirty_urgent {
        if selected.len() >= max_sweep {
            break;
        }
        if seen.insert(node.id.clone()) {
            selected.push(node);
        }
    }

    // Tier 2: cooldown-eligible dirty members (up to 2 per group per sweep).
    if selected.len() < max_sweep {
        let dirty_slots = ACCOUNT_GUARD_BG_DIRTY_RECHECK_LIMIT.min(max_sweep - selected.len());
        for recheck_node in pick_stale_dirty_recheck_candidates(
            group,
            nodes,
            snaps,
            required_services,
            &seen,
            min_dirty_age_secs,
            now_utc,
            dirty_slots,
            false,
        ) {
            if seen.insert(recheck_node.id.clone()) {
                selected.push(recheck_node);
            }
        }
    }

    // Tier 3: rolling freshness refresh for remaining active members >= 15m old.
    if selected.len() < max_sweep {
        non_dirty_refresh.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.2.id.cmp(&b.2.id))
        });
        for (_, _, node) in non_dirty_refresh {
            if selected.len() >= max_sweep {
                break;
            }
            if seen.insert(node.id.clone()) {
                selected.push(node);
            }
        }
    }

    selected
}

/// Count valid enabled standby members in `group` that were excluded from the current sweep batch
/// (`probed_ids`), yet genuinely qualify as healthy, freshly verified clean standbys right now:
/// - `snap.ok == true` (never counts L0-offline dead nodes);
/// - not in `cooldowns` and not marked failed/cooling in `health_pool`;
/// - passes `group.hard_gates` when configured (via real strategy evaluator);
/// - every service in `required_services` holds explicit positive evidence (`Some(true)`), zero 24h
///   Google dirty incidents, zero `proxy_risk`, and all required L1 timestamps are fresh (< `stale_snapshot_min`
///   and not significantly in the future).
pub(crate) fn count_fresh_clean_standby_skipped(
    group: &MultiGroup,
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    required_services: &[AccountGuardService],
    active_node_id: &str,
    probed_ids: &HashSet<&str>,
    cooldowns: &HashSet<String>,
    health_pool: Option<&NodeHealthPool>,
    stale_snapshot_min: u32,
    now_inst: Instant,
    now_utc: DateTime<Utc>,
) -> usize {
    let gate_passed_ids: Option<HashSet<String>> = if !group.hard_gates.is_empty() {
        evaluate_group_candidates_with_runtime(group, nodes, snaps, health_pool, now_inst)
            .ok()
            .map(|report| {
                report
                    .healthy_candidates
                    .into_iter()
                    .chain(report.gate_passed)
                    .map(|c| c.node_id)
                    .collect()
            })
    } else {
        None
    };

    let mut fresh_clean = 0usize;
    for node in nodes {
        if !node.enabled || node.id == active_node_id || probed_ids.contains(node.id.as_str()) {
            continue;
        }
        if cooldowns.contains(&node.id) {
            continue;
        }
        if let Some(pool) = health_pool {
            if let Some(rt) = pool.get(&node.id) {
                if rt.is_in_cooldown(now_inst)
                    || rt.is_in_l1_stall_cooldown(now_inst)
                    || rt.last_health == Some(RuntimeDualHealth::Failed)
                {
                    continue;
                }
            }
        }
        if !commands::is_valid_group_member(group, &node.id, nodes) {
            continue;
        }
        if let Some(ref allowed_ids) = gate_passed_ids {
            if !allowed_ids.contains(&node.id) {
                continue;
            }
        }
        let Some(snap) = snaps.get(&node.id) else {
            continue;
        };
        if !snap.ok {
            continue;
        }
        if evaluate_fresh_snapshot_risk(snap, required_services).is_some() {
            continue;
        }
        if !has_positive_evidence_for_all_services_inner(snap, required_services, false) {
            continue;
        }
        if is_l1_snapshot_stale(Some(snap), required_services, stale_snapshot_min, now_utc) {
            continue;
        }
        fresh_clean += 1;
    }
    fresh_clean
}

/// Count valid enabled standby members in `group` that were excluded from the current sweep batch
/// (`probed_ids`), are fresh & healthy (`snap.ok == true`, zero hard risk, all non-Gemini required
/// services green), and currently carry ONLY a Gemini web `/sorry` CAPTCHA advisory. Kept separate
/// from `count_fresh_clean_standby_skipped` so audit logs never conflate web-CAPTCHA standbys with
/// fully clean standbys.
pub(crate) fn count_fresh_web_captcha_standby_skipped(
    group: &MultiGroup,
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    required_services: &[AccountGuardService],
    active_node_id: &str,
    probed_ids: &HashSet<&str>,
    cooldowns: &HashSet<String>,
    health_pool: Option<&NodeHealthPool>,
    stale_snapshot_min: u32,
    now_inst: Instant,
    now_utc: DateTime<Utc>,
) -> usize {
    if !required_services.contains(&AccountGuardService::Gemini) {
        return 0;
    }
    let gate_passed_ids: Option<HashSet<String>> = if !group.hard_gates.is_empty() {
        evaluate_group_candidates_with_runtime(group, nodes, snaps, health_pool, now_inst)
            .ok()
            .map(|report| {
                report
                    .healthy_candidates
                    .into_iter()
                    .chain(report.gate_passed)
                    .map(|c| c.node_id)
                    .collect()
            })
    } else {
        None
    };

    let mut fresh_captcha = 0usize;
    for node in nodes {
        if !node.enabled || node.id == active_node_id || probed_ids.contains(node.id.as_str()) {
            continue;
        }
        if cooldowns.contains(&node.id) {
            continue;
        }
        if let Some(pool) = health_pool {
            if let Some(rt) = pool.get(&node.id) {
                if rt.is_in_cooldown(now_inst)
                    || rt.is_in_l1_stall_cooldown(now_inst)
                    || rt.last_health == Some(RuntimeDualHealth::Failed)
                {
                    continue;
                }
            }
        }
        if !commands::is_valid_group_member(group, &node.id, nodes) {
            continue;
        }
        if let Some(ref allowed_ids) = gate_passed_ids {
            if !allowed_ids.contains(&node.id) {
                continue;
            }
        }
        let Some(snap) = snaps.get(&node.id) else {
            continue;
        };
        if !snap.ok || !snap.is_gemini_web_sorry_captcha_only() {
            continue;
        }
        if evaluate_fresh_snapshot_risk(snap, required_services).is_some() {
            continue;
        }
        if !has_positive_evidence_for_all_services_inner(snap, required_services, true) {
            continue;
        }
        if is_l1_snapshot_stale(Some(snap), required_services, stale_snapshot_min, now_utc) {
            continue;
        }
        fresh_captcha += 1;
    }
    fresh_captcha
}

fn has_positive_evidence_for_all_services_inner(
    snap: &ProbeSnapshot,
    required_services: &[AccountGuardService],
    allow_gemini_web_sorry_captcha: bool,
) -> bool {
    if required_services.is_empty() || snap.ip_risk_level.as_deref() == Some("proxy_risk") {
        return false;
    }
    for svc in required_services {
        let ok = match svc {
            AccountGuardService::GoogleClean => {
                snap.google_clean == Some(true)
                    && snap.recent_google_dirty_count == 0
                    && snap
                        .yt_gl
                        .as_deref()
                        .is_none_or(|cc| !catcloud_core::probe::is_blocked_country(cc))
            }
            AccountGuardService::Gemini => {
                snap.unlocked_sites.get("gemini") == Some(&true)
                    || (allow_gemini_web_sorry_captcha && snap.is_gemini_web_sorry_captcha_only())
            }
            AccountGuardService::Claude => snap.unlocked_sites.get("claude") == Some(&true),
            AccountGuardService::ChatGpt => snap.unlocked_sites.get("chatgpt") == Some(&true),
            AccountGuardService::Windsurf => snap.unlocked_sites.get("windsurf") == Some(&true),
        };
        if !ok {
            return false;
        }
    }
    true
}

/// Build an authoritative target status strictly from the target's own current active node and its
/// cached `ProbeSnapshot` when a `TargetedRetryOrStale` cycle skips re-probing a fresh target
/// (`!was_selected`). Guarantees:
/// - Switching back to a group still pointing at the same dirty node NEVER drops `risk_alert`;
/// - Switching onto a freshly prewarmed clean node IMMEDIATELY transitions `risk_alert -> protected`;
/// - Missing positive evidence never fabricates `protected` (falls back to `inconclusive`).
pub(super) fn build_target_status_from_cached_snapshot(
    target: &GuardTargetSpec,
    snap: Option<&ProbeSnapshot>,
    display_name: &str,
    stale_snapshot_min: u32,
    now_utc: DateTime<Utc>,
) -> AccountGuardTargetStatusDto {
    let checked_services: Vec<String> = target
        .required_services
        .iter()
        .map(|s| s.as_str().to_string())
        .collect();
    let exit_country = snap.and_then(|s| s.yt_gl.clone().or_else(|| s.cf_loc.clone()));
    let ip_risk_level = snap.and_then(|s| s.ip_risk_level.clone());
    let checked_at = snap
        .and_then(|s| oldest_required_l1_tested_at(Some(s), &target.required_services))
        .map(|ts| ts.to_rfc3339())
        .or_else(|| {
            snap.map(|s| s.tested_at.trim().to_string())
                .filter(|s| !s.is_empty())
        });

    if let Some(s) = snap {
        if let Some(reasons) = evaluate_fresh_snapshot_risk(s, &target.required_services) {
            let mut failed_services = Vec::new();
            for svc in &target.required_services {
                let bad = match svc {
                    AccountGuardService::GoogleClean => {
                        s.google_clean == Some(false)
                            || s.yt_gl
                                .as_deref()
                                .is_some_and(catcloud_core::probe::is_blocked_country)
                    }
                    AccountGuardService::Gemini => s.is_gemini_hard_restricted(),
                    AccountGuardService::Claude => s.unlocked_sites.get("claude") == Some(&false),
                    AccountGuardService::ChatGpt => s.unlocked_sites.get("chatgpt") == Some(&false),
                    AccountGuardService::Windsurf => {
                        s.unlocked_sites.get("windsurf") == Some(&false)
                    }
                };
                if bad {
                    failed_services.push(svc.as_str().to_string());
                }
            }
            return AccountGuardTargetStatusDto {
                target_kind: target.target_kind.to_string(),
                group_id: target.group.as_ref().map(|g| g.id.clone()),
                group_name: target.group.as_ref().map(|g| g.name.clone()),
                node_id: Some(target.active_node.id.clone()),
                node_name: Some(display_name.to_string()),
                state: "risk_alert".to_string(),
                exit_country,
                ip_risk_level,
                checked_services,
                failed_services,
                reasons,
                checked_at,
                last_switched_from: None,
                last_switched_to: None,
                closed_connections: 0,
            };
        }
        let web_captcha_only = target
            .required_services
            .contains(&AccountGuardService::Gemini)
            && s.is_gemini_web_sorry_captcha_only();
        if s.ok
            && has_positive_evidence_for_all_services_inner(s, &target.required_services, true)
            && !is_l1_snapshot_stale(Some(s), &target.required_services, stale_snapshot_min, now_utc)
        {
            return AccountGuardTargetStatusDto {
                target_kind: target.target_kind.to_string(),
                group_id: target.group.as_ref().map(|g| g.id.clone()),
                group_name: target.group.as_ref().map(|g| g.name.clone()),
                node_id: Some(target.active_node.id.clone()),
                node_name: Some(display_name.to_string()),
                state: "protected".to_string(),
                exit_country,
                ip_risk_level,
                checked_services,
                failed_services: Vec::new(),
                reasons: if web_captcha_only {
                    vec![GEMINI_WEB_SORRY_CAPTCHA_REASON_ZH.to_string()]
                } else {
                    Vec::new()
                },
                checked_at,
                last_switched_from: None,
                last_switched_to: None,
                closed_connections: 0,
            };
        }
    }

    AccountGuardTargetStatusDto {
        target_kind: target.target_kind.to_string(),
        group_id: target.group.as_ref().map(|g| g.id.clone()),
        group_name: target.group.as_ref().map(|g| g.name.clone()),
        node_id: Some(target.active_node.id.clone()),
        node_name: Some(display_name.to_string()),
        state: "inconclusive".to_string(),
        exit_country,
        ip_risk_level,
        checked_services,
        failed_services: Vec::new(),
        reasons: vec!["缓存状态待复核".to_string()],
        checked_at,
        last_switched_from: None,
        last_switched_to: None,
        closed_connections: 0,
    }
}

/// Return `true` when `snap` lacks any required L1 check, carries a timestamp significantly in the
/// future (> 5 minutes ahead of `now`), or its oldest required L1 record is at least
/// `stale_snapshot_min` minutes old.
pub(crate) fn is_l1_snapshot_stale(
    snap: Option<&ProbeSnapshot>,
    required_services: &[AccountGuardService],
    stale_snapshot_min: u32,
    now: DateTime<Utc>,
) -> bool {
    const FUTURE_CLOCK_SKEW_SECS: i64 = 5 * 60;
    let Some(oldest) = oldest_required_l1_tested_at(snap, required_services) else {
        return true;
    };
    if oldest.signed_duration_since(now).num_seconds() > FUTURE_CLOCK_SKEW_SECS {
        return true;
    }
    // Also reject any single required service timestamp significantly in the future.
    if let Some(s) = snap {
        for svc in required_services {
            if let Some(raw) = s.per_probe_tested_at.get(svc.probe_id()) {
                if let Ok(parsed) = DateTime::parse_from_rfc3339(raw.trim()) {
                    if parsed.with_timezone(&Utc).signed_duration_since(now).num_seconds()
                        > FUTURE_CLOCK_SKEW_SECS
                    {
                        return true;
                    }
                }
            }
        }
    }
    let threshold = chrono::Duration::minutes(stale_snapshot_min.clamp(5, 1440) as i64);
    now.signed_duration_since(oldest) >= threshold
}

/// Evaluate whether a still-fresh cached `ProbeSnapshot` already proves explicit account risk
/// for `required_services`.
pub(crate) fn evaluate_fresh_snapshot_risk(
    snap: &ProbeSnapshot,
    required_services: &[AccountGuardService],
) -> Option<Vec<String>> {
    let mut reasons = Vec::new();
    if snap.ip_risk_level.as_deref() == Some("proxy_risk") {
        reasons.push("多源 IP 风险库判定为高危代理/滥用 IP".to_string());
    }
    if let Some(gl) = snap
        .yt_gl
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if catcloud_core::probe::is_blocked_country(gl) {
            reasons.push(format!("YouTube 地区定位落入受限国家/地区（{gl}）"));
        }
    }
    for svc in required_services {
        match svc {
            AccountGuardService::GoogleClean => {
                if snap.google_clean == Some(false) {
                    reasons.push("Google 地区纯净度检测未通过（存在送中或风控限制）".to_string());
                }
            }
            AccountGuardService::Gemini => {
                if snap.is_gemini_hard_restricted() {
                    reasons.push("Gemini 地区访问受限".to_string());
                }
            }
            AccountGuardService::Claude => {
                if snap.unlocked_sites.get("claude") == Some(&false) {
                    reasons.push("Claude 地区访问受限".to_string());
                }
            }
            AccountGuardService::ChatGpt => {
                if snap.unlocked_sites.get("chatgpt") == Some(&false) {
                    reasons.push("ChatGPT 地区访问受限".to_string());
                }
            }
            AccountGuardService::Windsurf => {
                if snap.unlocked_sites.get("windsurf") == Some(&false) {
                    reasons.push("Windsurf 地区访问受限".to_string());
                }
            }
        }
    }
    if reasons.is_empty() {
        None
    } else {
        Some(reasons)
    }
}

pub(super) fn state_severity(state: &str) -> u8 {
    match state {
        "risk_alert" => 6,
        "switched" => 5,
        "checking" => 4,
        "inconclusive" => 3,
        "protected" => 2,
        "idle" => 1,
        _ => 0,
    }
}

pub(crate) fn aggregate_overall_guard_state(
    enabled: bool,
    running: bool,
    targets: &[AccountGuardTargetStatusDto],
) -> String {
    if !enabled {
        return "disabled".to_string();
    }
    if running {
        return "checking".to_string();
    }
    targets
        .iter()
        .max_by_key(|t| state_severity(&t.state))
        .map(|t| t.state.clone())
        .unwrap_or_else(|| "idle".to_string())
}

pub(super) fn active_signature_for_targets(targets: &[GuardTargetSpec]) -> Vec<(String, String)> {
    targets
        .iter()
        .map(|t| {
            let scope = t
                .group
                .as_ref()
                .map(|g| g.id.clone())
                .unwrap_or_else(|| "__single__".to_string());
            (scope, t.active_node.id.clone())
        })
        .collect()
}

pub(super) fn push_recent_event(events: &mut Vec<AccountGuardEventDto>, event: AccountGuardEventDto) {
    events.insert(0, event);
    if events.len() > ACCOUNT_GUARD_MAX_RECENT_EVENTS {
        events.truncate(ACCOUNT_GUARD_MAX_RECENT_EVENTS);
    }
}

pub(super) fn push_unique_service(vec: &mut Vec<AccountGuardService>, svc: AccountGuardService) {
    if !vec.contains(&svc) {
        vec.push(svc);
    }
}

pub(super) fn build_target_status_from_verdict(
    target: &GuardTargetSpec,
    verdict: &AccountGuardVerdict,
    override_state: Option<&str>,
    switched_from: Option<String>,
    switched_to: Option<String>,
    closed_connections: usize,
) -> AccountGuardTargetStatusDto {
    let (default_state, exit_country, ip_risk_level, checked_services, failed_services, reasons, checked_at) =
        match verdict {
            AccountGuardVerdict::Clean {
                exit_country,
                ip_risk_level,
                checked_services,
                checked_at,
            } => (
                "protected",
                exit_country.clone(),
                ip_risk_level.clone(),
                checked_services.clone(),
                Vec::new(),
                Vec::new(),
                Some(checked_at.clone()),
            ),
            AccountGuardVerdict::RiskDetected {
                reasons,
                failed_services,
                exit_country,
                ip_risk_level,
                checked_services,
                checked_at,
            } => (
                "risk_alert",
                exit_country.clone(),
                ip_risk_level.clone(),
                checked_services.clone(),
                failed_services.clone(),
                reasons.clone(),
                Some(checked_at.clone()),
            ),
            AccountGuardVerdict::Inconclusive {
                reasons,
                exit_country,
                ip_risk_level,
                checked_services,
                checked_at,
            } => (
                "inconclusive",
                exit_country.clone(),
                ip_risk_level.clone(),
                checked_services.clone(),
                Vec::new(),
                reasons.clone(),
                Some(checked_at.clone()),
            ),
        };
    AccountGuardTargetStatusDto {
        target_kind: target.target_kind.to_string(),
        group_id: target.group.as_ref().map(|g| g.id.clone()),
        group_name: target.group.as_ref().map(|g| g.name.clone()),
        node_id: Some(target.active_node.id.clone()),
        node_name: Some(target.active_node.name.clone()),
        state: override_state.unwrap_or(default_state).to_string(),
        exit_country,
        ip_risk_level,
        checked_services,
        failed_services,
        reasons,
        checked_at,
        last_switched_from: switched_from,
        last_switched_to: switched_to,
        closed_connections,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GuardCycleMode {
    Manual,
    FullPeriodic,
    TargetedRetryOrStale,
}

pub(super) struct GuardCycleOutcome {
    pub(super) status: AccountGuardStatusDto,
    pub(super) covered_all_targets: bool,
}

/// Decide whether an active-node account-guard check outcome represents a channel-wide L1 TLS
/// stall/blackhole (eligible to accumulate toward `L1StallBlackhole` failover) vs. a localized
/// single-provider timeout (e.g. an airport's Claude unlock relay timing out while Google, Gemini,
/// ChatGPT, and Windsurf all pass cleanly):
/// - `None` (isolated probe failed/returned no report) -> `true` (channel-level L1 failure).
/// - `Clean` or `RiskDetected` -> `false` (conclusive verdict, not an L1 timeout stall).
/// - `Inconclusive`:
///   - If `GoogleClean` is required and did NOT pass with `ok && google_clean == Some(true)` -> `true`.
///   - If at least one non-Google AI service is required and ZERO required AI services passed -> `true`.
///   - Otherwise (`GoogleClean` passed cleanly AND at least one core AI service passed cleanly,
///     leaving only a partial third-party timeout) -> `false`.
const BLOCKED_PROJECTED_EXIT_COUNTRIES: &[&str] =
    &["CN", "HK", "MO", "RU", "BY", "KP", "IR", "SY", "CU"];

fn is_blocked_projected_country(cc: &str) -> bool {
    let trimmed = cc.trim();
    BLOCKED_PROJECTED_EXIT_COUNTRIES
        .iter()
        .any(|blocked| trimmed.eq_ignore_ascii_case(blocked))
}

fn verdict_checked_at(verdict: &AccountGuardVerdict) -> String {
    match verdict {
        AccountGuardVerdict::Clean { checked_at, .. }
        | AccountGuardVerdict::RiskDetected { checked_at, .. }
        | AccountGuardVerdict::Inconclusive { checked_at, .. } => checked_at.clone(),
    }
}

fn with_checked_at(mut verdict: AccountGuardVerdict, ts: String) -> AccountGuardVerdict {
    if ts.is_empty() {
        return verdict;
    }
    match &mut verdict {
        AccountGuardVerdict::Clean { checked_at, .. }
        | AccountGuardVerdict::RiskDetected { checked_at, .. }
        | AccountGuardVerdict::Inconclusive { checked_at, .. } => *checked_at = ts,
    }
    verdict
}

/// Pure per-group verdict projection over a shared single-probe [`AccountGuardNodeCheckReport`]:
/// - Keeps one probe per physical node while isolating each consuming group to its own
///   `required_services`.
/// - Node-level global IP risk (`ip_risk_level == "proxy_risk"`) and authoritative blocked exit
///   country (`yt_gl` in CN/HK/...) remain cross-group risks.
/// - Per-service failures or timeouts belonging ONLY to another group's services NEVER cause
///   this group to fail over, stall, or trigger `StrictCircuitBreak -> REJECT`.
/// - Missing records for any service in `required_services` produce `Inconclusive`, never false
///   `Clean`.
pub(crate) fn project_report_verdict_for_services(
    report: &AccountGuardNodeCheckReport,
    required_services: &[AccountGuardService],
) -> AccountGuardVerdict {
    let orig_checked_at = verdict_checked_at(&report.verdict);
    let has_l1_records = report
        .records
        .iter()
        .any(|r| r.probe_id == "builtin_google_cn" || r.probe_id.starts_with("builtin_unlock_"));

    if has_l1_records {
        if required_services.is_empty() {
            let projected = classify_account_guard_records(
                &report.records,
                &[],
                report.verdict.exit_country(),
                report.verdict.ip_risk_level(),
            );
            return match projected {
                AccountGuardVerdict::RiskDetected { .. } => {
                    with_checked_at(projected, orig_checked_at)
                }
                _ => AccountGuardVerdict::Inconclusive {
                    reasons: vec!["未配置本组所需保号验净服务".to_string()],
                    exit_country: report.verdict.exit_country().map(str::to_string),
                    ip_risk_level: report.verdict.ip_risk_level().map(str::to_string),
                    checked_services: Vec::new(),
                    checked_at: orig_checked_at,
                },
            };
        }
        let projected = classify_account_guard_records(
            &report.records,
            required_services,
            report.verdict.exit_country(),
            report.verdict.ip_risk_level(),
        );
        return with_checked_at(projected, orig_checked_at);
    }

    // Fallback projection for synthetic reports carrying only a top-level `verdict` and no L1 records.
    let req_tokens: Vec<String> = required_services
        .iter()
        .map(|s| s.as_str().to_string())
        .collect();
    let exit_country = report.verdict.exit_country().map(str::to_string);
    let ip_risk_level = report.verdict.ip_risk_level().map(str::to_string);
    let has_global_ip_risk = ip_risk_level.as_deref() == Some("proxy_risk");
    let has_blocked_exit = exit_country
        .as_deref()
        .is_some_and(is_blocked_projected_country);

    match &report.verdict {
        AccountGuardVerdict::Clean {
            checked_services, ..
        } => {
            if has_global_ip_risk || has_blocked_exit {
                let mut reasons = Vec::new();
                if has_global_ip_risk {
                    reasons.push("多源 IP 风险库判定当前出口为高危代理/滥用 IP".to_string());
                }
                if let Some(ref cc) = exit_country
                    && is_blocked_projected_country(cc)
                {
                    reasons.push(format!("当前出口 IP 归属受限国家/地区（{cc}）"));
                }
                return AccountGuardVerdict::RiskDetected {
                    reasons,
                    failed_services: Vec::new(),
                    exit_country,
                    ip_risk_level,
                    checked_services: req_tokens,
                    checked_at: orig_checked_at,
                };
            }
            let covered = !required_services.is_empty()
                && required_services
                    .iter()
                    .all(|s| checked_services.iter().any(|cs| cs == s.as_str()));
            if covered {
                AccountGuardVerdict::Clean {
                    exit_country,
                    ip_risk_level,
                    checked_services: req_tokens,
                    checked_at: orig_checked_at,
                }
            } else {
                AccountGuardVerdict::Inconclusive {
                    reasons: vec!["缺少本组必需服务的本轮验净记录".to_string()],
                    exit_country,
                    ip_risk_level,
                    checked_services: req_tokens,
                    checked_at: orig_checked_at,
                }
            }
        }
        AccountGuardVerdict::RiskDetected {
            reasons,
            failed_services,
            checked_services,
            ..
        } => {
            let matched_failed: Vec<String> = failed_services
                .iter()
                .filter(|fs| required_services.iter().any(|rs| rs.as_str() == fs.as_str()))
                .cloned()
                .collect();
            let covered = !required_services.is_empty()
                && required_services
                    .iter()
                    .all(|s| checked_services.iter().any(|cs| cs == s.as_str()));
            // P1-3 guard: a soft web-only Gemini `/sorry` verdict whose original probe only tested
            // a subset of `required_services` MUST NOT masquerade as covering missing services
            // (e.g. Claude) on another group; surface `Inconclusive` so the caller reprobes.
            if catcloud_core::probe::is_verdict_gemini_web_sorry_captcha_only(&report.verdict)
                && !covered
            {
                return AccountGuardVerdict::Inconclusive {
                    reasons: vec!["缺少本组必需服务的本轮验净记录".to_string()],
                    exit_country,
                    ip_risk_level,
                    checked_services: req_tokens,
                    checked_at: orig_checked_at,
                };
            }
            let global_risk_applies =
                has_global_ip_risk || has_blocked_exit || failed_services.is_empty();
            if global_risk_applies || !matched_failed.is_empty() {
                return AccountGuardVerdict::RiskDetected {
                    reasons: reasons.clone(),
                    failed_services: matched_failed,
                    exit_country,
                    ip_risk_level,
                    checked_services: req_tokens,
                    checked_at: orig_checked_at,
                };
            }
            if covered {
                AccountGuardVerdict::Clean {
                    exit_country,
                    ip_risk_level,
                    checked_services: req_tokens,
                    checked_at: orig_checked_at,
                }
            } else {
                AccountGuardVerdict::Inconclusive {
                    reasons: vec!["缺少本组必需服务的本轮验净记录".to_string()],
                    exit_country,
                    ip_risk_level,
                    checked_services: req_tokens,
                    checked_at: orig_checked_at,
                }
            }
        }
        AccountGuardVerdict::Inconclusive { reasons, .. } => AccountGuardVerdict::Inconclusive {
            reasons: reasons.clone(),
            exit_country,
            ip_risk_level,
            checked_services: req_tokens,
            checked_at: orig_checked_at,
        },
    }
}

pub(super) fn report_indicates_channel_l1_stall(
    report: Option<&AccountGuardNodeCheckReport>,
    required_services: &[AccountGuardService],
) -> bool {
    let Some(report) = report else {
        return true;
    };
    let projected = project_report_verdict_for_services(report, required_services);
    if !matches!(projected, AccountGuardVerdict::Inconclusive { .. }) {
        return false;
    }
    if required_services.is_empty() {
        return true;
    }
    let google_required = required_services.contains(&AccountGuardService::GoogleClean);
    let google_passed = report.records.iter().any(|r| {
        r.probe_id == AccountGuardService::GoogleClean.probe_id()
            && r.ok
            && r.google_clean == Some(true)
    });
    if google_required && !google_passed {
        return true;
    }
    let ai_required_count = required_services
        .iter()
        .filter(|&&svc| svc != AccountGuardService::GoogleClean)
        .count();
    if ai_required_count > 0 {
        let ai_passed_count = required_services
            .iter()
            .filter(|&&svc| {
                svc != AccountGuardService::GoogleClean
                    && report.records.iter().any(|r| {
                        r.probe_id == svc.probe_id()
                            && (r.ok
                                || (svc == AccountGuardService::Gemini
                                    && r.detail.as_deref().is_some_and(
                                        catcloud_core::probe::is_gemini_web_sorry_captcha_only,
                                    )))
                    })
            })
            .count();
        if ai_passed_count == 0 {
            return true;
        }
    }
    false
}

const DEFAULT_STALL_SCOPE: &str = "__default__";

const ACCOUNT_GUARD_UNSETTLED_RISK_LOG_DEDUP_SECS: u64 = 1800;

#[derive(Default)]
pub(super) struct GuardBackoffTracker {
    standby_warnings: HashMap<String, Vec<(String, String)>>,
    /// Per-(group_id, node_id) cooldown timestamps for soft Gemini web `/sorry` standby notices,
    /// immune to rolling sweep subset drift and cross-group stagger ping-pong.
    standby_captcha_logs: HashMap<(String, String), Instant>,
    pub(super) inconclusive_counts: HashMap<String, usize>,
    pub(super) scope_inconclusive_counts: HashMap<(String, String), usize>,
    pub(super) l1_stall_counts: HashMap<(String, String), usize>,
    pub(super) inconclusive_until: HashMap<String, Instant>,
    pub(super) scope_inconclusive_until: HashMap<(String, String), Instant>,
    pub(super) all_dirty_group_until: HashMap<String, Instant>,
    pub(super) last_l1_stall_alert_at: HashMap<(String, String), Instant>,
    /// Independent 15-minute throttle for round-1 `L1VerifyOnlyAlert` fast-verify wakes so a
    /// rejected/untriggered verify wake never consumes the legacy `last_l1_stall_alert_at` budget.
    pub(super) last_l1_verify_only_at: HashMap<(String, String), Instant>,
    last_unsettled_risk_log: HashMap<String, (String, Instant)>,
    unsettled_risk_alert: bool,
    pending_recheck_summary: bool,
}

#[cfg(test)]
#[test]
fn identical_standby_warnings_do_not_hide_new_or_active_risks() {
    let mut guard = GuardBackoffTracker::default();
    let sample = || vec![("backup".to_string(), "service-a".to_string())];
    assert!(guard.changed_standby_warning("pool", sample(), false));
    assert!(!guard.changed_standby_warning("pool", sample(), false));
    assert!(guard.changed_standby_warning("pool", sample(), true));
    assert!(guard.changed_standby_warning("pool", sample(), false));
    assert!(guard.changed_standby_warning("pool", vec![("backup".into(), "service-b".into())], false));
    assert!(guard.changed_standby_warning("pool", Vec::new(), false));
    assert!(guard.changed_standby_warning("pool", sample(), false));
}

impl GuardBackoffTracker {
    pub(super) fn changed_standby_warning(
        &mut self,
        group: &str,
        mut services: Vec<(String, String)>,
        always_report: bool,
    ) -> bool {
        if services.is_empty() || always_report {
            self.standby_warnings.remove(group);
            return true;
        }
        services.sort_unstable();
        if self.standby_warnings.get(group) == Some(&services) {
            return false;
        }
        if self.standby_warnings.len() >= 256 {
            self.standby_warnings.clear();
        }
        self.standby_warnings.insert(group.to_owned(), services);
        true
    }

    pub(super) fn should_log_standby_captcha(
        &mut self,
        group: &str,
        node_ids: &[String],
        manual: bool,
        now: Instant,
    ) -> bool {
        if node_ids.is_empty() {
            return false;
        }
        let ttl = Duration::from_secs(ACCOUNT_GUARD_UNSETTLED_RISK_LOG_DEDUP_SECS);
        self.standby_captcha_logs
            .retain(|_, prev_at| now.saturating_duration_since(*prev_at) < ttl);

        let has_uncooled = manual
            || node_ids.iter().any(|nid| {
                !self
                    .standby_captcha_logs
                    .contains_key(&(group.to_owned(), nid.clone()))
            });
        if !has_uncooled {
            return false;
        }
        if self.standby_captcha_logs.len() >= 512 {
            self.standby_captcha_logs.clear();
        }
        for nid in node_ids {
            self.standby_captcha_logs
                .insert((group.to_owned(), nid.clone()), now);
        }
        true
    }

    pub(super) fn clear_backoffs_only(&mut self) {
        self.standby_warnings.clear();
        self.standby_captcha_logs.clear();
        self.inconclusive_counts.clear();
        self.scope_inconclusive_counts.clear();
        self.l1_stall_counts.clear();
        self.inconclusive_until.clear();
        self.scope_inconclusive_until.clear();
        self.all_dirty_group_until.clear();
        self.last_l1_stall_alert_at.clear();
        self.last_l1_verify_only_at.clear();
        self.last_unsettled_risk_log.clear();
    }

    pub(super) fn is_same_unsettled_risk_log_cooling(
        &self,
        scope_id: &str,
        fingerprint: &str,
        manual: bool,
        now: Instant,
    ) -> bool {
        if manual {
            return false;
        }
        self.last_unsettled_risk_log
            .get(scope_id)
            .is_some_and(|(prev_fp, prev_at)| {
                prev_fp == fingerprint
                    && now.saturating_duration_since(*prev_at)
                        < Duration::from_secs(ACCOUNT_GUARD_UNSETTLED_RISK_LOG_DEDUP_SECS)
            })
    }

    pub(super) fn record_unsettled_risk_log(
        &mut self,
        scope_id: &str,
        fingerprint: String,
        now: Instant,
    ) {
        if self.last_unsettled_risk_log.len() >= 256 {
            self.last_unsettled_risk_log.clear();
        }
        self.last_unsettled_risk_log
            .insert(scope_id.to_string(), (fingerprint, now));
    }

    pub(super) fn clear_unsettled_risk_log(&mut self, scope_id: &str) {
        self.last_unsettled_risk_log.remove(scope_id);
    }

    pub(super) fn has_unsettled_risk_alert(&self) -> bool {
        self.unsettled_risk_alert
    }

    pub(super) fn set_unsettled_risk_alert(&mut self, active: bool) {
        self.unsettled_risk_alert = active;
    }

    pub(super) fn has_pending_recheck_summary(&self) -> bool {
        self.pending_recheck_summary
    }

    pub(super) fn set_pending_recheck_summary(&mut self, pending: bool) {
        self.pending_recheck_summary = pending;
    }

    pub(super) fn clear_node(&mut self, node_id: &str) {
        self.inconclusive_counts.remove(node_id);
        self.scope_inconclusive_counts
            .retain(|(_, nid), _| nid != node_id);
        self.l1_stall_counts.retain(|(_, nid), _| nid != node_id);
        self.inconclusive_until.remove(node_id);
        self.scope_inconclusive_until
            .retain(|(_, nid), _| nid != node_id);
        self.last_l1_stall_alert_at
            .retain(|(_, nid), _| nid != node_id);
        self.last_l1_verify_only_at
            .retain(|(_, nid), _| nid != node_id);
    }

    pub(super) fn prune_inactive(&mut self, active_node_ids: &HashSet<&str>) {
        self.inconclusive_counts
            .retain(|nid, _| active_node_ids.contains(nid.as_str()));
        self.scope_inconclusive_counts
            .retain(|(_, nid), _| active_node_ids.contains(nid.as_str()));
        self.l1_stall_counts
            .retain(|(_, nid), _| active_node_ids.contains(nid.as_str()));
        self.inconclusive_until
            .retain(|nid, _| active_node_ids.contains(nid.as_str()));
        self.scope_inconclusive_until
            .retain(|(_, nid), _| active_node_ids.contains(nid.as_str()));
        self.last_l1_stall_alert_at
            .retain(|(_, nid), _| active_node_ids.contains(nid.as_str()));
        self.last_l1_verify_only_at
            .retain(|(_, nid), _| active_node_ids.contains(nid.as_str()));
    }

    pub(super) fn prune_inactive_scopes(&mut self, active_scopes: &HashSet<(&str, &str)>) {
        self.scope_inconclusive_counts
            .retain(|(scope, nid), _| active_scopes.contains(&(scope.as_str(), nid.as_str())));
        self.scope_inconclusive_until
            .retain(|(scope, nid), _| active_scopes.contains(&(scope.as_str(), nid.as_str())));
        self.l1_stall_counts
            .retain(|(scope, nid), _| active_scopes.contains(&(scope.as_str(), nid.as_str())));
        self.last_l1_stall_alert_at
            .retain(|(scope, nid), _| active_scopes.contains(&(scope.as_str(), nid.as_str())));
        self.last_l1_verify_only_at
            .retain(|(scope, nid), _| active_scopes.contains(&(scope.as_str(), nid.as_str())));
        let active_scope_ids: HashSet<&str> = active_scopes.iter().map(|(s, _)| *s).collect();
        self.last_unsettled_risk_log
            .retain(|scope, _| active_scope_ids.contains(scope.as_str()));
    }

    pub(super) fn inconclusive_count(&self, node_id: &str) -> usize {
        self.inconclusive_counts.get(node_id).copied().unwrap_or(0)
    }

    pub(super) fn inconclusive_count_for_scope(&self, scope_id: &str, node_id: &str) -> usize {
        self.scope_inconclusive_counts
            .get(&(scope_id.to_string(), node_id.to_string()))
            .copied()
            .unwrap_or_else(|| self.inconclusive_count(node_id))
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn l1_stall_count(&self, node_id: &str) -> usize {
        self.l1_stall_count_for_scope(DEFAULT_STALL_SCOPE, node_id)
    }

    pub(super) fn l1_stall_count_for_scope(&self, scope_id: &str, node_id: &str) -> usize {
        self.l1_stall_counts
            .get(&(scope_id.to_string(), node_id.to_string()))
            .copied()
            .unwrap_or(0)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn can_emit_l1_stall_alert(&self, node_id: &str, now: Instant) -> bool {
        self.can_emit_l1_stall_alert_for_scope(DEFAULT_STALL_SCOPE, node_id, now)
    }

    pub(super) fn can_emit_l1_stall_alert_for_scope(
        &self,
        scope_id: &str,
        node_id: &str,
        now: Instant,
    ) -> bool {
        self.can_emit_l1_stall_alert_for_scope_with_min(
            scope_id,
            node_id,
            ACCOUNT_GUARD_CONSECUTIVE_INCONCLUSIVE_SWITCH_THRESHOLD,
            now,
        )
    }

    pub(super) fn can_emit_l1_stall_alert_for_scope_with_min(
        &self,
        scope_id: &str,
        node_id: &str,
        min_stall_rounds: usize,
        now: Instant,
    ) -> bool {
        if self.l1_stall_count_for_scope(scope_id, node_id) < min_stall_rounds.max(1) {
            return false;
        }
        self.last_l1_stall_alert_at
            .get(&(scope_id.to_string(), node_id.to_string()))
            .is_none_or(|prev| {
                now.saturating_duration_since(*prev)
                    >= Duration::from_secs(ACCOUNT_GUARD_L1_STALL_ALERT_COOLDOWN_SECS)
            })
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn mark_l1_stall_alert_emitted(&mut self, node_id: &str, now: Instant) {
        self.mark_l1_stall_alert_emitted_for_scope(DEFAULT_STALL_SCOPE, node_id, now);
    }

    pub(super) fn mark_l1_stall_alert_emitted_for_scope(
        &mut self,
        scope_id: &str,
        node_id: &str,
        now: Instant,
    ) {
        self.last_l1_stall_alert_at
            .insert((scope_id.to_string(), node_id.to_string()), now);
    }

    pub(super) fn can_emit_l1_verify_only_for_scope(
        &self,
        scope_id: &str,
        node_id: &str,
        now: Instant,
    ) -> bool {
        let key = (scope_id.to_string(), node_id.to_string());
        let legacy_cooling = self.last_l1_stall_alert_at.get(&key).is_some_and(|prev| {
            now.saturating_duration_since(*prev)
                < Duration::from_secs(ACCOUNT_GUARD_L1_STALL_ALERT_COOLDOWN_SECS)
        });
        if legacy_cooling {
            return false;
        }
        self.last_l1_verify_only_at.get(&key).is_none_or(|prev| {
            now.saturating_duration_since(*prev)
                >= Duration::from_secs(ACCOUNT_GUARD_L1_STALL_ALERT_COOLDOWN_SECS)
        })
    }

    pub(super) fn mark_l1_verify_only_emitted_for_scope(
        &mut self,
        scope_id: &str,
        node_id: &str,
        now: Instant,
    ) {
        self.last_l1_verify_only_at
            .insert((scope_id.to_string(), node_id.to_string()), now);
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn record_inconclusive(&mut self, node_id: &str, now: Instant) -> Duration {
        let dur = self.record_inconclusive_backoff_only(node_id, now);
        self.record_l1_stall_round_for_scope(DEFAULT_STALL_SCOPE, node_id);
        dur
    }

    /// Advance the `120s -> 300s -> 600s` inconclusive retry backoff for `node_id` without
    /// mutating per-scope L1 stall streaks.
    pub(super) fn record_inconclusive_backoff_only(
        &mut self,
        node_id: &str,
        now: Instant,
    ) -> Duration {
        let count = self.inconclusive_counts.entry(node_id.to_string()).or_insert(0);
        let idx = (*count).min(ACCOUNT_GUARD_INCONCLUSIVE_BACKOFFS_SECS.len() - 1);
        let dur = Duration::from_secs(ACCOUNT_GUARD_INCONCLUSIVE_BACKOFFS_SECS[idx]);
        *count = count.saturating_add(1);
        self.inconclusive_until.insert(node_id.to_string(), now + dur);
        dur
    }

    pub(super) fn record_l1_stall_round_for_scope(
        &mut self,
        scope_id: &str,
        node_id: &str,
    ) -> usize {
        let entry = self
            .l1_stall_counts
            .entry((scope_id.to_string(), node_id.to_string()))
            .or_insert(0);
        *entry = entry.saturating_add(1);
        *entry
    }

    pub(super) fn clear_l1_stall_count_for_scope(&mut self, scope_id: &str, node_id: &str) {
        self.l1_stall_counts
            .remove(&(scope_id.to_string(), node_id.to_string()));
    }

    /// Clear only the per-node inconclusive retry backoff (`inconclusive_counts` /
    /// `inconclusive_until`), preserving per-scope L1 stall counters for sibling scopes.
    pub(super) fn clear_inconclusive_backoff_only(&mut self, node_id: &str) {
        self.inconclusive_counts.remove(node_id);
        self.inconclusive_until.remove(node_id);
    }

    /// Advance the `120s -> 300s -> 600s` inconclusive retry backoff strictly for `(scope_id, node_id)`
    /// so a timeout on service B in one group never forces an A-only group sharing the same node
    /// into retry backoff.
    pub(super) fn record_inconclusive_backoff_for_scope(
        &mut self,
        scope_id: &str,
        node_id: &str,
        now: Instant,
    ) -> Duration {
        let key = (scope_id.to_string(), node_id.to_string());
        let count = self.scope_inconclusive_counts.entry(key.clone()).or_insert(0);
        let idx = (*count).min(ACCOUNT_GUARD_INCONCLUSIVE_BACKOFFS_SECS.len() - 1);
        let dur = Duration::from_secs(ACCOUNT_GUARD_INCONCLUSIVE_BACKOFFS_SECS[idx]);
        *count = count.saturating_add(1);
        self.scope_inconclusive_until.insert(key, now + dur);
        dur
    }

    /// Clear retry backoff strictly for `(scope_id, node_id)`.
    pub(super) fn clear_inconclusive_backoff_for_scope(&mut self, scope_id: &str, node_id: &str) {
        let key = (scope_id.to_string(), node_id.to_string());
        self.scope_inconclusive_counts.remove(&key);
        self.scope_inconclusive_until.remove(&key);
    }

    /// Clear retry backoff and L1 stall state strictly for `(scope_id, node_id)`,
    /// leaving sibling scopes that still use `node_id` untouched.
    pub(super) fn clear_scope_node(&mut self, scope_id: &str, node_id: &str) {
        self.clear_inconclusive_backoff_for_scope(scope_id, node_id);
        let key = (scope_id.to_string(), node_id.to_string());
        self.l1_stall_counts.remove(&key);
        self.last_l1_stall_alert_at.remove(&key);
        self.last_l1_verify_only_at.remove(&key);
        let still_tracked_elsewhere = self
            .scope_inconclusive_until
            .keys()
            .any(|(_, nid)| nid == node_id);
        if !still_tracked_elsewhere {
            self.clear_inconclusive_backoff_only(node_id);
        }
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn record_inconclusive_with_stall_flag(
        &mut self,
        node_id: &str,
        now: Instant,
        is_channel_l1_stall: bool,
    ) -> Duration {
        let dur = self.record_inconclusive_backoff_only(node_id, now);
        if is_channel_l1_stall {
            self.record_l1_stall_round_for_scope(DEFAULT_STALL_SCOPE, node_id);
        } else {
            self.clear_l1_stall_count_for_scope(DEFAULT_STALL_SCOPE, node_id);
        }
        dur
    }

    pub(super) fn is_node_in_inconclusive_backoff(&self, node_id: &str, now: Instant) -> bool {
        self.inconclusive_until
            .get(node_id)
            .is_some_and(|until| now < *until)
    }

    pub(super) fn is_scope_node_in_inconclusive_backoff(
        &self,
        scope_id: &str,
        node_id: &str,
        now: Instant,
    ) -> bool {
        let key = (scope_id.to_string(), node_id.to_string());
        if let Some(until) = self.scope_inconclusive_until.get(&key) {
            return now < *until;
        }
        self.is_node_in_inconclusive_backoff(node_id, now)
    }

    pub(super) fn is_node_inconclusive_retry_due(&self, node_id: &str, now: Instant) -> bool {
        self.inconclusive_until
            .get(node_id)
            .is_some_and(|until| *until <= now)
    }

    pub(super) fn is_scope_node_inconclusive_retry_due(
        &self,
        scope_id: &str,
        node_id: &str,
        now: Instant,
    ) -> bool {
        let key = (scope_id.to_string(), node_id.to_string());
        if let Some(until) = self.scope_inconclusive_until.get(&key) {
            return *until <= now;
        }
        self.is_node_inconclusive_retry_due(node_id, now)
    }

    #[cfg(test)]
    pub(super) fn has_due_inconclusive_retry(&self, active_node_ids: &HashSet<&str>, now: Instant) -> bool {
        self.inconclusive_until
            .iter()
            .any(|(nid, until)| active_node_ids.contains(nid.as_str()) && *until <= now)
            || self
                .scope_inconclusive_until
                .iter()
                .any(|((_, nid), until)| active_node_ids.contains(nid.as_str()) && *until <= now)
    }

    pub(super) fn has_due_inconclusive_retry_for_scopes(
        &self,
        active_scopes: &HashSet<(&str, &str)>,
        now: Instant,
    ) -> bool {
        let active_nodes: HashSet<&str> = active_scopes.iter().map(|(_, n)| *n).collect();
        self.scope_inconclusive_until
            .iter()
            .any(|((s, n), until)| active_scopes.contains(&(s.as_str(), n.as_str())) && *until <= now)
            || self
                .inconclusive_until
                .iter()
                .any(|(nid, until)| active_nodes.contains(nid.as_str()) && *until <= now)
    }

    #[cfg(test)]
    pub(super) fn next_inconclusive_retry_at(
        &self,
        active_node_ids: &HashSet<&str>,
        now: Instant,
    ) -> Option<Instant> {
        self.inconclusive_until
            .iter()
            .filter(|(nid, until)| active_node_ids.contains(nid.as_str()) && **until > now)
            .map(|(_, until)| *until)
            .chain(
                self.scope_inconclusive_until
                    .iter()
                    .filter(|((_, nid), until)| {
                        active_node_ids.contains(nid.as_str()) && **until > now
                    })
                    .map(|(_, until)| *until),
            )
            .min()
    }

    pub(super) fn next_inconclusive_retry_at_for_scopes(
        &self,
        active_scopes: &HashSet<(&str, &str)>,
        now: Instant,
    ) -> Option<Instant> {
        let active_nodes: HashSet<&str> = active_scopes.iter().map(|(_, n)| *n).collect();
        self.scope_inconclusive_until
            .iter()
            .filter(|((s, n), until)| {
                active_scopes.contains(&(s.as_str(), n.as_str())) && **until > now
            })
            .map(|(_, until)| *until)
            .chain(
                self.inconclusive_until
                    .iter()
                    .filter(|(nid, until)| active_nodes.contains(nid.as_str()) && **until > now)
                    .map(|(_, until)| *until),
            )
            .min()
    }

    #[cfg(test)]
    pub(super) fn earliest_active_inconclusive_until(
        &self,
        active_node_ids: &HashSet<&str>,
    ) -> Option<Instant> {
        self.inconclusive_until
            .iter()
            .filter(|(nid, _)| active_node_ids.contains(nid.as_str()))
            .map(|(_, until)| *until)
            .chain(
                self.scope_inconclusive_until
                    .iter()
                    .filter(|((_, nid), _)| active_node_ids.contains(nid.as_str()))
                    .map(|(_, until)| *until),
            )
            .min()
    }

    pub(super) fn earliest_active_inconclusive_until_for_scopes(
        &self,
        active_scopes: &HashSet<(&str, &str)>,
    ) -> Option<Instant> {
        let active_nodes: HashSet<&str> = active_scopes.iter().map(|(_, n)| *n).collect();
        self.scope_inconclusive_until
            .iter()
            .filter(|((s, n), _)| active_scopes.contains(&(s.as_str(), n.as_str())))
            .map(|(_, until)| *until)
            .chain(
                self.inconclusive_until
                    .iter()
                    .filter(|(nid, _)| active_nodes.contains(nid.as_str()))
                    .map(|(_, until)| *until),
            )
            .min()
    }

    pub(super) fn record_group_all_dirty(&mut self, group_id: &str, now: Instant) {
        self.all_dirty_group_until.insert(
            group_id.to_string(),
            now + Duration::from_secs(ACCOUNT_GUARD_ALL_DIRTY_BACKOFF_SECS),
        );
    }

    pub(super) fn clear_group_all_dirty(&mut self, group_id: &str) {
        self.all_dirty_group_until.remove(group_id);
    }

    pub(super) fn is_group_all_dirty_backoff(&self, group_id: &str, now: Instant) -> bool {
        self.all_dirty_group_until
            .get(group_id)
            .is_some_and(|until| now < *until)
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn should_probe_guard_target_for_scope(
    mode: GuardCycleMode,
    scope_id: &str,
    node_id: &str,
    snap: Option<&ProbeSnapshot>,
    required_services: &[AccountGuardService],
    stale_snapshot_min: u32,
    backoffs: &GuardBackoffTracker,
    now_inst: Instant,
    now_utc: DateTime<Utc>,
) -> bool {
    match mode {
        GuardCycleMode::Manual => true,
        GuardCycleMode::FullPeriodic => {
            !backoffs.is_scope_node_in_inconclusive_backoff(scope_id, node_id, now_inst)
        }
        GuardCycleMode::TargetedRetryOrStale => {
            if backoffs.is_scope_node_in_inconclusive_backoff(scope_id, node_id, now_inst) {
                return false;
            }
            backoffs.is_scope_node_inconclusive_retry_due(scope_id, node_id, now_inst)
                || is_l1_snapshot_stale(snap, required_services, stale_snapshot_min, now_utc)
        }
    }
}

pub(super) fn select_target_indices_for_guard_cycle(
    mode: GuardCycleMode,
    targets: &[GuardTargetSpec],
    snaps: &HashMap<String, ProbeSnapshot>,
    stale_snapshot_min: u32,
    backoffs: &GuardBackoffTracker,
    now_inst: Instant,
    now_utc: DateTime<Utc>,
) -> Vec<usize> {
    targets
        .iter()
        .enumerate()
        .filter(|(_, t)| {
            let scope_id = t
                .group
                .as_ref()
                .map(|g| g.id.as_str())
                .unwrap_or("__single__");
            should_probe_guard_target_for_scope(
                mode,
                scope_id,
                &t.active_node.id,
                snaps.get(&t.active_node.id),
                &t.required_services,
                stale_snapshot_min,
                backoffs,
                now_inst,
                now_utc,
            )
        })
        .map(|(idx, _)| idx)
        .collect()
}

pub(super) fn compute_next_check_remaining(
    mode: GuardCycleMode,
    covered_all_targets: bool,
    interval: Duration,
    last_periodic_run_at: Option<Instant>,
    earliest_active_retry: Option<Instant>,
    now: Instant,
) -> Duration {
    let periodic_remaining =
        if matches!(mode, GuardCycleMode::Manual | GuardCycleMode::FullPeriodic)
            || (last_periodic_run_at.is_none() && covered_all_targets)
        {
            interval
        } else if let Some(last) = last_periodic_run_at {
            (last + interval).saturating_duration_since(now)
        } else {
            interval
        };
    match earliest_active_retry {
        Some(until) => periodic_remaining.min(until.saturating_duration_since(now)),
        None => periodic_remaining,
    }
}

pub(super) fn compute_guard_loop_next_sleep(
    now_inst: Instant,
    interval: Duration,
    last_periodic_run_at: Option<Instant>,
    pending_switch_debounce_until: Option<Instant>,
    next_inconclusive_retry_at: Option<Instant>,
    inconclusive_retry_due: bool,
    debounce_waiting: bool,
) -> Duration {
    let mut next_sleep = Duration::from_secs(30);
    if let Some(deadline) = pending_switch_debounce_until {
        if deadline > now_inst {
            next_sleep = next_sleep.min(deadline.saturating_duration_since(now_inst));
        }
    }
    if let Some(last) = last_periodic_run_at {
        let due_at = last + interval;
        if due_at > now_inst {
            next_sleep = next_sleep.min(due_at.saturating_duration_since(now_inst));
        } else {
            next_sleep = next_sleep.min(Duration::from_secs(5));
        }
    }
    if let Some(retry_at) = next_inconclusive_retry_at {
        if retry_at > now_inst {
            next_sleep = next_sleep.min(retry_at.saturating_duration_since(now_inst));
        }
    }
    if inconclusive_retry_due && debounce_waiting {
        next_sleep = next_sleep.max(Duration::from_secs(1));
    }
    next_sleep.max(Duration::from_millis(100))
}

/// Bounded pre-switch cleanliness verification gate invoked from `watchdog.rs` inside the
/// failover candidate loop before committing a backup node switch.
/// When `budget == Duration::ZERO`, executes ONLY the 0 ms fresh-snapshot risk check without
/// Helper: when a live pre-switch verification cannot complete (lock busy, budget exhausted,
/// timeout, or inconclusive probe), fail-CLOSED (`RiskDetected`) whenever the candidate already
/// carries a confirmed risk verdict in its latest DB snapshot OR any confirmed Google dirty hit
/// within the last 24 hours. Only candidates with a clean/unknown history may fail-open during
/// emergency failover.
pub(super) fn resolve_pre_switch_fallback_outcome(
    effective_snap: Option<&ProbeSnapshot>,
    required_services: &[AccountGuardService],
    fallback_reason: String,
) -> PreSwitchVerifyOutcome {
    if let Some(snap) = effective_snap {
        let mut block_reasons: Vec<String> = Vec::new();
        if let Some(reasons) = evaluate_fresh_snapshot_risk(snap, required_services) {
            block_reasons.extend(reasons);
        }
        if required_services.contains(&AccountGuardService::GoogleClean)
            && snap.recent_google_dirty_count > 0
        {
            let dirty_note = format!(
                "近 24h 已确认送中 {} 次且未能实时验净，禁止盲切放行",
                snap.recent_google_dirty_count
            );
            if !block_reasons.iter().any(|r| r.contains("24h")) {
                block_reasons.push(dirty_note);
            }
        }
        if !block_reasons.is_empty() {
            return PreSwitchVerifyOutcome::RiskDetected {
                reasons: block_reasons,
            };
        }
    }
    PreSwitchVerifyOutcome::Inconclusive {
        reason: fallback_reason,
    }
}

/// Evaluate a fresh L1 snapshot on the 0 ms pre-switch fast path.
/// - Confirmed risks -> immediately return `Some(RiskDetected)`.
/// - When Google protection is required and the candidate has >= 3 confirmed dirty hits in the
///   last 24 hours, reject immediately (aligning with the 24h ban against auto-rehabilitating
///   chronic hijacked nodes).
/// - When the candidate has 1–2 confirmed dirty hits in the last 24 hours, refuse the 0 ms fast
///   path (`None`) so the caller must perform live 3-pass verification (or fail closed if busy).
/// - Only fresh snapshots with zero risk and zero 24h dirty hits return `Some(Clean)`.
pub(crate) fn evaluate_pre_switch_fresh_snapshot(
    effective_snap: Option<&ProbeSnapshot>,
    required_services: &[AccountGuardService],
    stale_snapshot_min: u32,
    now_utc: DateTime<Utc>,
) -> Option<PreSwitchVerifyOutcome> {
    if required_services.is_empty() {
        if let Some(snap) = effective_snap
            && let Some(reasons) = evaluate_fresh_snapshot_risk(snap, required_services)
        {
            return Some(PreSwitchVerifyOutcome::RiskDetected { reasons });
        }
        return Some(PreSwitchVerifyOutcome::Clean);
    }
    // Chronic 24h Google-dirty repeat offenders (>= 3 confirmed hits) are ALWAYS rejected up front
    // regardless of whether their L1 snapshot is fresh or stale, aligning with the 24h anti-whitewash ban.
    if required_services.contains(&AccountGuardService::GoogleClean)
        && let Some(snap) = effective_snap
        && snap.recent_google_dirty_count >= 3
    {
        return Some(PreSwitchVerifyOutcome::RiskDetected {
            reasons: vec![format!(
                "近 24h 已确认送中 {} 次（高频送中节点禁止切入）",
                snap.recent_google_dirty_count
            )],
        });
    }
    if is_l1_snapshot_stale(effective_snap, required_services, stale_snapshot_min, now_utc) {
        return None;
    }
    if let Some(snap) = effective_snap {
        if let Some(reasons) = evaluate_fresh_snapshot_risk(snap, required_services) {
            return Some(PreSwitchVerifyOutcome::RiskDetected { reasons });
        }
        if required_services.contains(&AccountGuardService::GoogleClean) {
            if snap.recent_google_dirty_count > 0 || snap.google_clean != Some(true) {
                return None;
            }
        }
        if (!snap.per_probe_ok.is_empty() || !snap.unlocked_sites.is_empty())
            && !has_positive_evidence_for_all_services_inner(snap, required_services, true)
        {
            return None;
        }
    }
    Some(PreSwitchVerifyOutcome::Clean)
}
