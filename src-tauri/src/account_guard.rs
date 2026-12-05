//! Background runtime AI account-protection guard (`v0.2.8`).
//!
//! Periodically and on stale-snapshot startup/switch verifies the true exit IP cleanliness,
//! Google/YouTube region integrity (catching `google.com.hk` / `pref=hkredirect` and `/sorry/`),
//! and configured AI services (Gemini, Claude, ChatGPT, Windsurf) via a short-lived isolated
//! probe core (`0 MB` idle footprint), then automatically switches away with forced old-connection
//! teardown (or `StrictCircuitBreak -> REJECT`) on confirmed risk while never false-triggering
//! on transient network timeouts.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use catcloud_core::core_adapter::binary_resolver::resolve_mihomo_binary;
use catcloud_core::models::{
    AccountGuardConfig, FallbackPolicy, MultiGroup, PreAccelDispatchStrategy, PreAccelRelay,
    ProbeDefinition, ProbeSnapshot, ProxyMode, ProxyNode, RouteTargetMode,
};
use catcloud_core::probe::account_guard::{
    AccountGuardNodeCheckReport, AccountGuardProbeConfig, AccountGuardService, AccountGuardVerdict,
    run_account_guard_probe_for_node_with_config,
};
use catcloud_core::probe::{DEFAULT_READY_TIMEOUT, IsolatedProbeCore};
use catcloud_core::strategy::health_pool::WatchdogDecisionEvent;
use chrono::{DateTime, Utc};
use tauri::{AppHandle, Emitter, Manager, State};

use crate::commands::{
    self, AccountGuardEventDto, AccountGuardStatusDto, AccountGuardTargetStatusDto, AppState,
    EVENT_ACCOUNT_GUARD, EVENT_STRATEGY_SWITCH,
};

const ACCOUNT_GUARD_STARTUP_SILENT_SECS: u64 = 12;
const ACCOUNT_GUARD_SWITCH_DEBOUNCE_SECS: u64 = 12;
const ACCOUNT_GUARD_BUSY_RETRY_SECS: u64 = 60;
const ACCOUNT_GUARD_PER_REQ_TIMEOUT_SECS: u64 = 6;
const ACCOUNT_GUARD_MAX_FAILOVER_CANDIDATES: usize = 4;
const ACCOUNT_GUARD_MAX_FAILOVER_SCAN_TOTAL: usize = 16;
const ACCOUNT_GUARD_FAILOVER_TOTAL_BUDGET_SECS: u64 = 35;
const ACCOUNT_GUARD_DIRTY_RECHECK_MIN_AGE_SECS: i64 = 30 * 60;
const ACCOUNT_GUARD_MAX_RECENT_EVENTS: usize = 20;
const ACCOUNT_GUARD_HIGH_THROUGHPUT_THRESHOLD_BPS: u64 = 256 * 1024;
const ACCOUNT_GUARD_HIGH_THROUGHPUT_WINDOW_MS: i64 = 10_000;
const ACCOUNT_GUARD_INCONCLUSIVE_BACKOFFS_SECS: &[u64] = &[120, 300, 600];
const ACCOUNT_GUARD_ALL_DIRTY_BACKOFF_SECS: u64 = 300;
const ACCOUNT_GUARD_ANTI_PINGPONG_MIN_SECS: u64 = 300;
const ACCOUNT_GUARD_PRUNE_KEEP_PER_PROBE: usize = 20;

/// Result of a bounded pre-switch cleanliness verification gate used by `watchdog.rs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreSwitchVerifyOutcome {
    Clean,
    RiskDetected { reasons: Vec<String> },
    Inconclusive { reason: String },
}

#[derive(Debug, Clone)]
struct GuardTargetSpec {
    target_kind: &'static str,
    group: Option<MultiGroup>,
    active_node: ProxyNode,
    active_node_id_in_db: Option<String>,
    required_services: Vec<AccountGuardService>,
    prewarm_candidates: Vec<ProxyNode>,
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

/// Return `true` when `snap` lacks any required L1 check or its oldest required L1 record is
/// at least `stale_snapshot_min` minutes old.
pub(crate) fn is_l1_snapshot_stale(
    snap: Option<&ProbeSnapshot>,
    required_services: &[AccountGuardService],
    stale_snapshot_min: u32,
    now: DateTime<Utc>,
) -> bool {
    let Some(oldest) = oldest_required_l1_tested_at(snap, required_services) else {
        return true;
    };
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
    for svc in required_services {
        match svc {
            AccountGuardService::GoogleClean => {
                if snap.google_clean == Some(false) {
                    reasons.push("Google 地区纯净度检测未通过（存在送中或风控限制）".to_string());
                }
            }
            AccountGuardService::Gemini => {
                if snap.unlocked_sites.get("gemini") == Some(&false) {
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

fn state_severity(state: &str) -> u8 {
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

fn is_high_throughput_busy(st: &AppState) -> bool {
    let cached = st
        .cached_metrics
        .read()
        .map(|g| *g)
        .unwrap_or_default();
    if cached.up_bps.max(cached.down_bps) >= ACCOUNT_GUARD_HIGH_THROUGHPUT_THRESHOLD_BPS {
        return true;
    }
    let now_ms = Utc::now().timestamp_millis();
    let cutoff_ms = now_ms.saturating_sub(ACCOUNT_GUARD_HIGH_THROUGHPUT_WINDOW_MS);
    let (peak_up, peak_down) = st.telemetry.traffic_peak_since(cutoff_ms);
    peak_up.max(peak_down) >= ACCOUNT_GUARD_HIGH_THROUGHPUT_THRESHOLD_BPS
}

fn load_preaccel_probe_plan(
    st: &AppState,
    cfg: &catcloud_core::models::AppConfig,
) -> (Vec<PreAccelRelay>, PreAccelDispatchStrategy) {
    if !cfg.preaccel.enabled {
        return (Vec::new(), cfg.preaccel.dispatch_strategy);
    }
    let mut enabled_relays = st
        .storage
        .lock()
        .ok()
        .and_then(|db| db.list_preaccel_relays(true).ok())
        .unwrap_or_default();
    enabled_relays.retain(|r| !r.server.trim().is_empty() && r.port > 0);
    enabled_relays.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
    if let Some(aid) = cfg
        .preaccel
        .active_relay_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(pos) = enabled_relays.iter().position(|r| r.id == aid) {
            let chosen = enabled_relays.remove(pos);
            enabled_relays.insert(0, chosen);
        }
    }
    let host_sel = catcloud_core::preaccel::select_physical_host_relays(&enabled_relays);
    let has_valid_active = commands::has_existing_enabled_active_relay(
        cfg.preaccel.active_relay_id.as_deref(),
        &enabled_relays,
    );
    let lb_active = commands::is_preaccel_pool_lb_effective(
        cfg.preaccel.dispatch_strategy,
        cfg.preaccel.active_relay_id.as_deref(),
        &enabled_relays,
        host_sel.distinct_host_count,
    );
    let dispatch = if lb_active {
        cfg.preaccel.dispatch_strategy
    } else if cfg.preaccel.dispatch_strategy == PreAccelDispatchStrategy::Auto && has_valid_active {
        PreAccelDispatchStrategy::Fallback
    } else {
        cfg.preaccel.dispatch_strategy
    };
    (enabled_relays, dispatch)
}

/// Probe a small batch of nodes through a single ephemeral `IsolatedProbeCore` honoring the
/// current `cfg.preaccel` routing and `cancel_rx` cancellation signal. Caller MUST hold
/// `st.isolated_probe_lock` before invoking this helper.
async fn probe_nodes_batch_locked(
    st: &AppState,
    cfg: &catcloud_core::models::AppConfig,
    nodes_and_services: &[(ProxyNode, Vec<AccountGuardService>, usize)],
    probe_defs: &[ProbeDefinition],
    per_request_timeout: Duration,
    cancel_rx: &mut tokio::sync::watch::Receiver<bool>,
) -> Result<HashMap<String, AccountGuardNodeCheckReport>, String> {
    if nodes_and_services.is_empty() {
        return Ok(HashMap::new());
    }
    if *cancel_rx.borrow() || st.shutting_down.load(Ordering::SeqCst) {
        return Err("cancelled".to_string());
    }

    let extra_candidates = st.extra_binary_candidates();
    let resolution = resolve_mihomo_binary(cfg, &st.paths, &extra_candidates, false)
        .map_err(|e| format!("查找代理核心失败：{e}"))?;
    let Some(mihomo_bin) = resolution.path else {
        return Err("未找到 Mihomo 核心文件，无法执行保号验净".to_string());
    };

    let temp_root = st.paths.runtime_dir.join("probe_sandbox");
    std::fs::create_dir_all(&temp_root).map_err(|e| format!("创建隔离验净目录失败：{e}"))?;

    let (preaccel_relays, dispatch_strategy) = load_preaccel_probe_plan(st, cfg);
    let nodes_vec: Vec<ProxyNode> = nodes_and_services.iter().map(|(n, _, _)| n.clone()).collect();

    let probe_core = tokio::select! {
        biased;
        _ = cancel_rx.wait_for(|&c| c) => {
            return Err("cancelled".to_string());
        }
        res = IsolatedProbeCore::spawn_with_options_and_preaccel_pool(
            &mihomo_bin,
            &temp_root,
            &st.job_guard,
            &nodes_vec,
            &[],
            DEFAULT_READY_TIMEOUT,
            &preaccel_relays,
            dispatch_strategy,
            cfg.preaccel.lb_strategy,
            cfg.preaccel.skip_443_native,
        ) => {
            res.map_err(|e| format!("启动保号隔离探针核失败：{e}"))?
        }
    };

    let mut join_set = tokio::task::JoinSet::new();
    for (node, services, google_home_passes) in nodes_and_services {
        let Some(port) = probe_core.port_for_node(&node.id) else {
            continue;
        };
        let nid = node.id.clone();
        let defs = probe_defs.to_vec();
        let svcs = services.clone();
        let probe_cfg = AccountGuardProbeConfig {
            google_home_passes: (*google_home_passes).max(1),
        };
        join_set.spawn(async move {
            let res = run_account_guard_probe_for_node_with_config(
                port,
                &nid,
                &defs,
                &svcs,
                per_request_timeout,
                probe_cfg,
            )
            .await;
            (nid, res)
        });
    }

    let mut out: HashMap<String, AccountGuardNodeCheckReport> =
        HashMap::with_capacity(nodes_and_services.len());
    let mut cancelled = false;
    loop {
        tokio::select! {
            biased;
            _ = cancel_rx.wait_for(|&c| c) => {
                cancelled = true;
                join_set.abort_all();
                break;
            }
            next = join_set.join_next() => {
                match next {
                    Some(Ok((nid, Ok(report)))) => {
                        out.insert(nid, report);
                    }
                    Some(Ok((nid, Err(err)))) => {
                        tracing::debug!(node_id = %nid, "account guard probe error: {err}");
                    }
                    Some(Err(_)) => {}
                    None => break,
                }
            }
        }
    }

    let _ = probe_core.shutdown().await;
    if cancelled || st.shutting_down.load(Ordering::SeqCst) {
        return Err("cancelled".to_string());
    }
    Ok(out)
}

/// Persist verified (`Clean` or `RiskDetected`) L1 records into SQLite, prune old rows, and
/// notify frontend views.
/// - `Inconclusive` node verdicts are intentionally NOT persisted so transient network blips
///   never wipe valid green badges.
/// - Within a `RiskDetected` node report, only records that are either `ok == true` OR belong to
///   `failed_services` (confirmed denial) are persisted, so a sibling service that coincidentally
///   hit a transient `request_failed` timeout during the same round is never written as red.
fn persist_confirmed_reports(
    app: &AppHandle,
    st: &AppState,
    reports: &HashMap<String, AccountGuardNodeCheckReport>,
) -> usize {
    let mut written = 0usize;
    if let Ok(db) = st.storage.lock() {
        for report in reports.values() {
            match &report.verdict {
                AccountGuardVerdict::Inconclusive { .. } => continue,
                AccountGuardVerdict::Clean { .. } => {
                    for rec in &report.records {
                        if rec.ok && db.insert_probe_result(rec).is_ok() {
                            written += 1;
                        }
                    }
                }
                AccountGuardVerdict::RiskDetected { failed_services, .. } => {
                    let failed_probe_ids: HashSet<&'static str> = failed_services
                        .iter()
                        .filter_map(|s| AccountGuardService::from_token(s))
                        .map(|svc| svc.probe_id())
                        .collect();
                    for rec in &report.records {
                        let confirmed_record = rec.ok
                            || failed_probe_ids.contains(rec.probe_id.as_str())
                            || rec.ip_risk_level.as_deref() == Some("proxy_risk");
                        if confirmed_record && db.insert_probe_result(rec).is_ok() {
                            written += 1;
                        }
                    }
                }
            }
        }
        if written > 0 {
            let _ = db.prune_old_probe_results(ACCOUNT_GUARD_PRUNE_KEEP_PER_PROBE);
        }
    }
    if written > 0 {
        commands::emit_nodes_updated(app);
    }
    written
}

fn collect_active_guard_targets(
    st: &AppState,
    cfg: &catcloud_core::models::AppConfig,
    now_utc: DateTime<Utc>,
) -> (Vec<GuardTargetSpec>, Vec<ProxyNode>, HashMap<String, ProbeSnapshot>, Vec<ProbeDefinition>) {
    let health_pool = st.snapshot_node_health_pool();
    let now_inst = Instant::now();
    let guard_cfg = &cfg.account_guard;
    let prewarm_count = (guard_cfg.prewarm_backup_count as usize).min(2);

    let Ok(db) = st.storage.lock() else {
        return (Vec::new(), Vec::new(), HashMap::new(), Vec::new());
    };
    let nodes = db.list_nodes().unwrap_or_default();
    if nodes.is_empty() {
        return (Vec::new(), nodes, HashMap::new(), Vec::new());
    }
    let probe_defs = db.list_probe_definitions().unwrap_or_default();
    let node_ids: Vec<String> = nodes.iter().map(|n| n.id.clone()).collect();
    let snaps = db
        .get_probe_snapshots_batch(&node_ids, None)
        .unwrap_or_default();

    let mut targets: Vec<GuardTargetSpec> = Vec::new();
    if cfg.route_mode == RouteTargetMode::Single {
        let active = cfg
            .active_single_node_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|id| nodes.iter().find(|n| n.id == id && n.enabled))
            .or_else(|| nodes.iter().find(|n| n.enabled));
        if let Some(node) = active {
            let required_services = AccountGuardService::collect_from_tokens_and_gates(&guard_cfg.protected_services, &[]);
            targets.push(GuardTargetSpec {
                target_kind: "single",
                group: None,
                active_node: node.clone(),
                active_node_id_in_db: Some(node.id.clone()),
                required_services,
                prewarm_candidates: Vec::new(),
            });
        }
        return (targets, nodes, snaps, probe_defs);
    }

    let groups = db.list_multi_groups().unwrap_or_default();
    if groups.is_empty() {
        return (targets, nodes, snaps, probe_defs);
    }

    let primary_gid = cfg
        .active_group_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|aid| groups.iter().find(|g| g.id == aid).map(|g| g.id.clone()))
        .or_else(|| groups.first().map(|g| g.id.clone()));

    let mut seen_gids: HashSet<String> = HashSet::new();
    for g in &groups {
        let is_primary = primary_gid.as_deref() == Some(g.id.as_str());
        if !(is_primary || g.independent_routing) {
            continue;
        }
        if !seen_gids.insert(g.id.clone()) {
            continue;
        }
        let Some(active_node) = commands::resolve_valid_group_active_node(g, &nodes) else {
            continue;
        };
        let required_services =
            AccountGuardService::collect_from_tokens_and_gates(&guard_cfg.protected_services, &g.hard_gates);
        let mut prewarm_candidates = Vec::new();
        if prewarm_count > 0 {
            let cooldowns = st.active_recently_switched_out_for_group(&g.id, now_inst);
            let ranked_ids = commands::pick_group_candidates_with_cooldown_and_runtime(
                g,
                &nodes,
                &snaps,
                Some(&active_node.id),
                &cooldowns,
                Some(&health_pool),
                now_inst,
                prewarm_count.saturating_add(2),
            );
            for cid in ranked_ids {
                if prewarm_candidates.len() >= prewarm_count {
                    break;
                }
                if !is_l1_snapshot_stale(
                    snaps.get(&cid),
                    &required_services,
                    guard_cfg.stale_snapshot_min,
                    now_utc,
                ) {
                    continue;
                }
                if let Some(cnode) = nodes.iter().find(|n| n.id == cid && n.enabled) {
                    prewarm_candidates.push(cnode.clone());
                }
            }
        }
        // Piggyback at most 1 stale dirty high-upload node into the SAME isolated probe core
        // (even when `prewarm_backup_count == 0`) so temporarily flagged fast nodes recover
        // automatically once clean again without spawning an extra probe core.
        let mut dirty_exclude: HashSet<String> = HashSet::new();
        dirty_exclude.insert(active_node.id.clone());
        for pre in &prewarm_candidates {
            dirty_exclude.insert(pre.id.clone());
        }
        let min_dirty_age_secs = i64::from(guard_cfg.stale_snapshot_min)
            .saturating_mul(60)
            .max(ACCOUNT_GUARD_DIRTY_RECHECK_MIN_AGE_SECS);
        for recheck_node in pick_stale_dirty_recheck_candidates(
            g,
            &nodes,
            &snaps,
            &required_services,
            &dirty_exclude,
            min_dirty_age_secs,
            now_utc,
            1,
            false,
        ) {
            prewarm_candidates.push(recheck_node);
        }
        targets.push(GuardTargetSpec {
            target_kind: if is_primary {
                "primary_group"
            } else {
                "independent_group"
            },
            group: Some(g.clone()),
            active_node: active_node.clone(),
            active_node_id_in_db: g.active_node_id.clone(),
            required_services,
            prewarm_candidates,
        });
    }

    (targets, nodes, snaps, probe_defs)
}

/// Reconcile each multi-group target's active node against the live Mihomo controller's actual
/// selected outbound (`now`). Prevents blind-checking a stale DB node if the controller was
/// switched externally or out of band, and gently persists the aligned `active_node_id` to DB.
async fn reconcile_live_group_active_nodes(
    app: &AppHandle,
    st: &AppState,
    targets: &mut [GuardTargetSpec],
    all_nodes: &[ProxyNode],
) -> bool {
    // Non-blocking lock acquisition: if a user switch or hot-reload currently owns
    // `config_transition_lock`, skip reconciliation on this tick so we never race an in-flight
    // DB + Mihomo transition or revert a user's manual selection.
    let Ok(_cfg_guard) = st.config_transition_lock.try_lock() else {
        return false;
    };

    let compiled_name_map: HashMap<String, String> = st
        .node_proxy_name_map
        .read()
        .map(|m| m.clone())
        .unwrap_or_default();
    let mut reconciled_any = false;

    for target in targets.iter_mut() {
        let Some(ref mut group) = target.group else {
            continue;
        };
        let compiled_group_name = {
            let trimmed = group.name.trim();
            if trimmed.is_empty() {
                group.id.trim()
            } else {
                trimmed
            }
        };
        if compiled_group_name.is_empty() {
            continue;
        }
        let Ok(Some(live_now)) = st.adapter.get_group_selected_proxy(compiled_group_name).await else {
            continue;
        };
        let live_now_trimmed = live_now.trim();
        if live_now_trimmed.is_empty() {
            continue;
        }
        let matches_member = |n: &ProxyNode| -> bool {
            n.enabled && commands::is_valid_group_member(group, &n.id, all_nodes)
        };
        let resolved_node = compiled_name_map
            .iter()
            .find(|(_, compiled)| compiled.as_str() == live_now_trimmed)
            .and_then(|(nid, _)| all_nodes.iter().find(|n| n.id == *nid && matches_member(n)))
            .or_else(|| {
                all_nodes
                    .iter()
                    .find(|n| n.name == live_now_trimmed && matches_member(n))
            });
        let Some(live_node) = resolved_node else {
            continue;
        };
        if live_node.id == target.active_node.id {
            continue;
        }

        // CAS check against DB before persisting so an earlier manual change before `_cfg_guard`
        // was acquired can never be overwritten.
        let expected_db_id = target.active_node_id_in_db.as_deref();
        let mut db_synced = false;
        if let Ok(db) = st.storage.lock() {
            if let Ok(Some(mut stored_group)) = db.get_multi_group(&group.id) {
                if stored_group.active_node_id.as_deref() == expected_db_id {
                    stored_group.active_node_id = Some(live_node.id.clone());
                    if db.upsert_multi_group(&stored_group).is_ok() {
                        db_synced = true;
                    }
                }
            }
        }
        if !db_synced {
            continue;
        }

        let old_name = target.active_node.name.clone();
        target.active_node = live_node.clone();
        target.active_node_id_in_db = Some(live_node.id.clone());
        group.active_node_id = Some(live_node.id.clone());
        target.prewarm_candidates.retain(|p| p.id != live_node.id);
        reconciled_any = true;
        st.log_app_event(
            "info",
            "保号守卫",
            &format!(
                "分组「{}」实时内核出口「{}」与库内记录「{old_name}」不一致，已自动校准并对准真实出口验净",
                compiled_group_name, live_node.name
            ),
        );
    }
    drop(_cfg_guard);
    if reconciled_any {
        commands::emit_groups_updated(app);
        commands::emit_nodes_updated(app);
        commands::emit_runtime_snapshot(app, st);
        commands::refresh_tray(app, st);
    }
    reconciled_any
}

fn active_signature_for_targets(targets: &[GuardTargetSpec]) -> Vec<(String, String)> {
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

fn push_recent_event(events: &mut Vec<AccountGuardEventDto>, event: AccountGuardEventDto) {
    events.insert(0, event);
    if events.len() > ACCOUNT_GUARD_MAX_RECENT_EVENTS {
        events.truncate(ACCOUNT_GUARD_MAX_RECENT_EVENTS);
    }
}

fn push_unique_service(vec: &mut Vec<AccountGuardService>, svc: AccountGuardService) {
    if !vec.contains(&svc) {
        vec.push(svc);
    }
}

fn build_target_status_from_verdict(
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

fn emit_guard_status(app: &AppHandle, st: &AppState, status: AccountGuardStatusDto) {
    st.set_account_guard_status(status.clone());
    let _ = app.emit(EVENT_ACCOUNT_GUARD, &status);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GuardCycleMode {
    Manual,
    FullPeriodic,
    TargetedRetryOrStale,
}

struct GuardCycleOutcome {
    status: AccountGuardStatusDto,
    covered_all_targets: bool,
}

#[derive(Default)]
struct GuardBackoffTracker {
    inconclusive_counts: HashMap<String, usize>,
    inconclusive_until: HashMap<String, Instant>,
    all_dirty_group_until: HashMap<String, Instant>,
}

impl GuardBackoffTracker {
    fn clear_all(&mut self) {
        self.inconclusive_counts.clear();
        self.inconclusive_until.clear();
        self.all_dirty_group_until.clear();
    }

    fn clear_node(&mut self, node_id: &str) {
        self.inconclusive_counts.remove(node_id);
        self.inconclusive_until.remove(node_id);
    }

    fn prune_inactive(&mut self, active_node_ids: &HashSet<&str>) {
        self.inconclusive_counts
            .retain(|nid, _| active_node_ids.contains(nid.as_str()));
        self.inconclusive_until
            .retain(|nid, _| active_node_ids.contains(nid.as_str()));
    }

    fn record_inconclusive(&mut self, node_id: &str, now: Instant) -> Duration {
        let count = self.inconclusive_counts.entry(node_id.to_string()).or_insert(0);
        let idx = (*count).min(ACCOUNT_GUARD_INCONCLUSIVE_BACKOFFS_SECS.len() - 1);
        let dur = Duration::from_secs(ACCOUNT_GUARD_INCONCLUSIVE_BACKOFFS_SECS[idx]);
        *count = count.saturating_add(1);
        self.inconclusive_until.insert(node_id.to_string(), now + dur);
        dur
    }

    fn is_node_in_inconclusive_backoff(&self, node_id: &str, now: Instant) -> bool {
        self.inconclusive_until
            .get(node_id)
            .is_some_and(|until| now < *until)
    }

    fn is_node_inconclusive_retry_due(&self, node_id: &str, now: Instant) -> bool {
        self.inconclusive_until
            .get(node_id)
            .is_some_and(|until| *until <= now)
    }

    fn has_due_inconclusive_retry(&self, active_node_ids: &HashSet<&str>, now: Instant) -> bool {
        self.inconclusive_until
            .iter()
            .any(|(nid, until)| active_node_ids.contains(nid.as_str()) && *until <= now)
    }

    fn next_inconclusive_retry_at(
        &self,
        active_node_ids: &HashSet<&str>,
        now: Instant,
    ) -> Option<Instant> {
        self.inconclusive_until
            .iter()
            .filter(|(nid, until)| active_node_ids.contains(nid.as_str()) && **until > now)
            .map(|(_, until)| *until)
            .min()
    }

    fn earliest_active_inconclusive_until(
        &self,
        active_node_ids: &HashSet<&str>,
    ) -> Option<Instant> {
        self.inconclusive_until
            .iter()
            .filter(|(nid, _)| active_node_ids.contains(nid.as_str()))
            .map(|(_, until)| *until)
            .min()
    }

    fn record_group_all_dirty(&mut self, group_id: &str, now: Instant) {
        self.all_dirty_group_until.insert(
            group_id.to_string(),
            now + Duration::from_secs(ACCOUNT_GUARD_ALL_DIRTY_BACKOFF_SECS),
        );
    }

    fn clear_group_all_dirty(&mut self, group_id: &str) {
        self.all_dirty_group_until.remove(group_id);
    }

    fn is_group_all_dirty_backoff(&self, group_id: &str, now: Instant) -> bool {
        self.all_dirty_group_until
            .get(group_id)
            .is_some_and(|until| now < *until)
    }
}

#[allow(clippy::too_many_arguments)]
fn should_probe_guard_target(
    mode: GuardCycleMode,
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
        GuardCycleMode::FullPeriodic => !backoffs.is_node_in_inconclusive_backoff(node_id, now_inst),
        GuardCycleMode::TargetedRetryOrStale => {
            if backoffs.is_node_in_inconclusive_backoff(node_id, now_inst) {
                return false;
            }
            backoffs.is_node_inconclusive_retry_due(node_id, now_inst)
                || is_l1_snapshot_stale(snap, required_services, stale_snapshot_min, now_utc)
        }
    }
}

fn select_target_indices_for_guard_cycle(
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
            should_probe_guard_target(
                mode,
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

fn compute_next_check_remaining(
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

fn compute_guard_loop_next_sleep(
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

/// RAII guard that clears `st.account_guard_cancel_tx` when an isolated probe scope exits
/// (including early return, timeout, or cancellation).
struct CancelSlotGuard<'a> {
    st: &'a AppState,
}

impl Drop for CancelSlotGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut slot) = self.st.account_guard_cancel_tx.lock() {
            *slot = None;
        }
    }
}

/// Bounded pre-switch cleanliness verification gate invoked from `watchdog.rs` inside the
/// failover candidate loop before committing a backup node switch.
/// When `budget == Duration::ZERO`, executes ONLY the 0 ms fresh-snapshot risk check without
/// Helper: when a live pre-switch verification cannot complete (lock busy, budget exhausted,
/// timeout, or inconclusive probe), fail-CLOSED (`RiskDetected`) whenever the candidate already
/// carries a confirmed risk verdict in its latest DB snapshot OR any confirmed Google dirty hit
/// within the last 24 hours. Only candidates with a clean/unknown history may fail-open during
/// emergency failover.
fn resolve_pre_switch_fallback_outcome(
    effective_snap: Option<&ProbeSnapshot>,
    required_services: &[AccountGuardService],
    fallback_reason: String,
) -> PreSwitchVerifyOutcome {
    if let Some(snap) = effective_snap {
        let mut block_reasons: Vec<String> = Vec::new();
        if let Some(reasons) = evaluate_fresh_snapshot_risk(snap, required_services) {
            block_reasons.extend(reasons);
        }
        if snap.recent_google_dirty_count > 0 {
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
fn evaluate_pre_switch_fresh_snapshot(
    effective_snap: Option<&ProbeSnapshot>,
    required_services: &[AccountGuardService],
    stale_snapshot_min: u32,
    now_utc: DateTime<Utc>,
) -> Option<PreSwitchVerifyOutcome> {
    if is_l1_snapshot_stale(effective_snap, required_services, stale_snapshot_min, now_utc) {
        return None;
    }
    if let Some(snap) = effective_snap {
        if let Some(reasons) = evaluate_fresh_snapshot_risk(snap, required_services) {
            return Some(PreSwitchVerifyOutcome::RiskDetected { reasons });
        }
        if required_services.contains(&AccountGuardService::GoogleClean) {
            if snap.recent_google_dirty_count >= 3 {
                return Some(PreSwitchVerifyOutcome::RiskDetected {
                    reasons: vec![format!(
                        "近 24h 已确认送中 {} 次（高频送中节点禁止切入）",
                        snap.recent_google_dirty_count
                    )],
                });
            }
            if snap.recent_google_dirty_count > 0 {
                return None;
            }
        }
    }
    Some(PreSwitchVerifyOutcome::Clean)
}

/// Bounded pre-switch cleanliness check invoked by `watchdog` BEFORE switching failover traffic
/// onto a candidate backup node. Uses the 0 ms fast path when a fresh L1 snapshot already exists
/// (e.g. pre-warmed by the background guard) without spawning an isolated probe core.
pub async fn verify_candidate_clean_before_switch(
    app: &AppHandle,
    st: &AppState,
    group: &MultiGroup,
    candidate: &ProxyNode,
    existing_snap: Option<&ProbeSnapshot>,
    budget: Duration,
) -> PreSwitchVerifyOutcome {
    let cfg = st.snapshot_config();
    if !cfg.account_guard.enabled || !cfg.account_guard.pre_switch_verify {
        return PreSwitchVerifyOutcome::Clean;
    }
    let required_services = AccountGuardService::collect_from_tokens_and_gates(
        &cfg.account_guard.protected_services,
        &group.hard_gates,
    );
    let now_utc = Utc::now();

    // Always re-read the freshest snapshot from SQLite so a concurrent background guard write
    // (e.g., marking `google_clean = false` 1–2s earlier) is NEVER shadowed by a stale in-memory
    // snapshot held by `watchdog`.
    let db_snap = match st.storage.lock() {
        Ok(db) => db.get_probe_snapshot(&candidate.id, None).ok().flatten(),
        Err(err) => {
            tracing::warn!("pre-switch verify failed to lock storage for fresh snapshot: {err}");
            None
        }
    };
    let effective_snap = db_snap.as_ref().or(existing_snap);

    // Fast path (0 ms): reuse fresh L1 snapshot (enforcing 24h chronic-dirty guard).
    if let Some(outcome) = evaluate_pre_switch_fresh_snapshot(
        effective_snap,
        &required_services,
        cfg.account_guard.stale_snapshot_min,
        now_utc,
    ) {
        return outcome;
    }

    if st.shutting_down.load(Ordering::SeqCst)
        || st.probe_running.load(Ordering::SeqCst)
        || budget < Duration::from_secs(2)
    {
        st.wake_account_guard();
        return resolve_pre_switch_fallback_outcome(
            effective_snap,
            &required_services,
            "隔离测速通道忙碌或预算不足，放行应急切优并在切入后立即补验".to_string(),
        );
    }

    let started = Instant::now();
    let lock_wait = budget.min(Duration::from_millis(750));
    let Ok(_iso_guard) = tokio::time::timeout(lock_wait, st.isolated_probe_lock.lock()).await
    else {
        st.wake_account_guard();
        return resolve_pre_switch_fallback_outcome(
            effective_snap,
            &required_services,
            "隔离探针锁忙碌，放行应急切优并在切入后立即补验".to_string(),
        );
    };

    if st.shutting_down.load(Ordering::SeqCst) || st.probe_running.load(Ordering::SeqCst) {
        return resolve_pre_switch_fallback_outcome(
            effective_snap,
            &required_services,
            "隔离测速已切换至其他任务，放行应急切优并在切入后立即补验".to_string(),
        );
    }

    // Re-check SQLite once more after acquiring `isolated_probe_lock`: if the background guard
    // just finished probing this candidate while we waited on the lock, honor its fresh verdict
    // immediately at 0 ms without spawning another isolated core.
    let post_lock_db_snap = match st.storage.lock() {
        Ok(db) => db.get_probe_snapshot(&candidate.id, None).ok().flatten(),
        Err(err) => {
            tracing::warn!("pre-switch verify post-lock storage read failed: {err}");
            None
        }
    };
    let effective_snap = post_lock_db_snap.as_ref().or(effective_snap);
    if let Some(outcome) = evaluate_pre_switch_fresh_snapshot(
        effective_snap,
        &required_services,
        cfg.account_guard.stale_snapshot_min,
        Utc::now(),
    ) {
        return outcome;
    }

    let remaining = budget.saturating_sub(started.elapsed());
    if remaining < Duration::from_millis(1500) {
        st.wake_account_guard();
        return resolve_pre_switch_fallback_outcome(
            effective_snap,
            &required_services,
            "切前验净剩余时间不足，放行应急切优并在切入后立即补验".to_string(),
        );
    }

    let probe_defs = st
        .storage
        .lock()
        .ok()
        .and_then(|db| db.list_probe_definitions().ok())
        .unwrap_or_default();

    // Register cancellation channel into `st.account_guard_cancel_tx` so stop_core / exit /
    // batch probes can abort this pre-switch probe immediately AND so a budget deadline triggers
    // graceful `probe_core.shutdown().await` instead of abruptly dropping the future.
    let (cancel_tx, mut cancel_rx) = tokio::sync::watch::channel(false);
    let cancel_tx_for_timer = cancel_tx.clone();
    if let Ok(mut slot) = st.account_guard_cancel_tx.lock() {
        *slot = Some(cancel_tx);
    }
    let _cancel_slot_guard = CancelSlotGuard { st };

    let deadline_task = tokio::spawn(async move {
        tokio::time::sleep(remaining).await;
        let _ = cancel_tx_for_timer.send(true);
    });

    let home_passes = google_home_passes_for_snapshot(effective_snap);
    let per_req = if home_passes >= 3 {
        remaining.min(Duration::from_secs(10))
    } else {
        remaining.min(Duration::from_secs(4))
    };
    let batch = vec![(candidate.clone(), required_services.clone(), home_passes)];
    let probe_res =
        probe_nodes_batch_locked(st, &cfg, &batch, &probe_defs, per_req, &mut cancel_rx).await;
    deadline_task.abort();

    match probe_res {
        Ok(reports) => {
            persist_confirmed_reports(app, st, &reports);
            match reports.get(&candidate.id).map(|r| &r.verdict) {
                Some(AccountGuardVerdict::Clean { .. }) => PreSwitchVerifyOutcome::Clean,
                Some(AccountGuardVerdict::RiskDetected { reasons, .. }) => {
                    PreSwitchVerifyOutcome::RiskDetected {
                        reasons: reasons.clone(),
                    }
                }
                _ => {
                    st.wake_account_guard();
                    resolve_pre_switch_fallback_outcome(
                        effective_snap,
                        &required_services,
                        "切前验净结果未明，放行应急切优并在切入后立即补验".to_string(),
                    )
                }
            }
        }
        Err(_) => {
            st.wake_account_guard();
            resolve_pre_switch_fallback_outcome(
                effective_snap,
                &required_services,
                "切前验净超时或被取消，放行应急切优并在切入后立即补验".to_string(),
            )
        }
    }
}

/// Execute one complete runtime account-guard inspection cycle (shared by periodic rounds,
/// targeted retry / stale-snapshot rounds, and manual `run_account_guard_now` calls).
/// Returns `Ok(GuardCycleOutcome)` on completion or `Err(reason)` when skipped/cancelled/failed so
/// callers never mistake an aborted/busy round for a clean pass.
async fn run_guard_cycle(
    app: &AppHandle,
    st: &AppState,
    mode: GuardCycleMode,
    last_periodic_run_at: Option<Instant>,
    backoffs: &mut GuardBackoffTracker,
) -> Result<GuardCycleOutcome, String> {
    let manual = matches!(mode, GuardCycleMode::Manual);
    let cfg = st.snapshot_config();
    let guard_cfg: AccountGuardConfig = cfg.account_guard.clone();
    if !manual && !guard_cfg.enabled {
        let prev = st.snapshot_account_guard_status();
        let mut next = AccountGuardStatusDto::initial_for_config(&guard_cfg);
        next.recent_events = prev.recent_events;
        emit_guard_status(app, st, next.clone());
        return Ok(GuardCycleOutcome {
            status: next,
            covered_all_targets: false,
        });
    }

    if st.shutting_down.load(Ordering::SeqCst) {
        return Err("应用正在退出，已中止验净".to_string());
    }
    if cfg.proxy_mode == ProxyMode::Direct || !st.adapter.has_live_controller().await {
        let mut prev = st.snapshot_account_guard_status();
        prev.enabled = guard_cfg.enabled;
        prev.running = false;
        prev.state = if guard_cfg.enabled {
            "idle".to_string()
        } else {
            "disabled".to_string()
        };
        emit_guard_status(app, st, prev);
        return Err("代理核心未运行或处于直连模式，无法执行验净".to_string());
    }
    if st.probe_running.load(Ordering::SeqCst) {
        return Err("当前正在进行批量测速，请稍后再试".to_string());
    }
    if !manual && is_high_throughput_busy(st) {
        tracing::debug!("runtime account guard deferred: active high-throughput transfer");
        return Err("deferred_high_throughput".to_string());
    }

    let now_utc = Utc::now();
    let (mut targets, all_nodes, all_snaps, probe_defs) =
        collect_active_guard_targets(st, &cfg, now_utc);
    if targets.is_empty() {
        return Err("暂无活跃代理节点可供验净".to_string());
    }
    reconcile_live_group_active_nodes(app, st, &mut targets, &all_nodes).await;

    let active_node_ids_initial: HashSet<&str> = targets
        .iter()
        .map(|t| t.active_node.id.as_str())
        .collect();
    backoffs.prune_inactive(&active_node_ids_initial);

    let select_now_inst = Instant::now();
    let select_now_utc = Utc::now();
    let selected_indices = select_target_indices_for_guard_cycle(
        mode,
        &targets,
        &all_snaps,
        guard_cfg.stale_snapshot_min,
        backoffs,
        select_now_inst,
        select_now_utc,
    );
    let selected_target_set: HashSet<usize> = selected_indices.iter().copied().collect();
    let covered_all_targets = !targets.is_empty() && selected_target_set.len() == targets.len();

    st.account_guard_running.store(true, Ordering::SeqCst);

    // Emit `checking` status immediately so the home pill provides instant feedback.
    {
        let mut checking_status = st.snapshot_account_guard_status();
        checking_status.enabled = guard_cfg.enabled;
        checking_status.running = true;
        checking_status.state = "checking".to_string();
        if let Some(primary) = targets.first() {
            checking_status.active_node_id = Some(primary.active_node.id.clone());
            checking_status.active_node_name = Some(primary.active_node.name.clone());
        }
        emit_guard_status(app, st, checking_status);
    }

    // Deduplicate nodes across selected targets + prewarm backups, unioning required services.
    // In `TargetedRetryOrStale` mode, healthy fresh sibling targets are skipped completely.
    let mut node_map: HashMap<String, ProxyNode> = HashMap::new();
    let mut svc_union: HashMap<String, Vec<AccountGuardService>> = HashMap::new();
    let mut probed_active_node_ids: HashSet<String> = HashSet::new();
    for &idx in &selected_indices {
        let target = &targets[idx];
        probed_active_node_ids.insert(target.active_node.id.clone());
        node_map
            .entry(target.active_node.id.clone())
            .or_insert_with(|| target.active_node.clone());
        let entry = svc_union.entry(target.active_node.id.clone()).or_default();
        for &s in &target.required_services {
            push_unique_service(entry, s);
        }
        for pre in &target.prewarm_candidates {
            if !manual && backoffs.is_node_in_inconclusive_backoff(&pre.id, select_now_inst) {
                continue;
            }
            node_map.entry(pre.id.clone()).or_insert_with(|| pre.clone());
            let pentry = svc_union.entry(pre.id.clone()).or_default();
            for &s in &target.required_services {
                push_unique_service(pentry, s);
            }
        }
    }

    let batch_items: Vec<(ProxyNode, Vec<AccountGuardService>, usize)> = node_map
        .into_iter()
        .map(|(nid, node)| {
            let svcs = svc_union.remove(&nid).unwrap_or_default();
            let home_passes = google_home_passes_for_snapshot(all_snaps.get(&nid));
            (node, svcs, home_passes)
        })
        .collect();

    // Hold `isolated_probe_lock` ONLY while the ephemeral `IsolatedProbeCore` is alive (never
    // across node switching / config reload / circuit-break operations).
    let probe_res = if batch_items.is_empty() {
        Ok(HashMap::new())
    } else {
        let iso_guard_res = if manual {
            tokio::time::timeout(Duration::from_secs(5), st.isolated_probe_lock.lock())
                .await
                .map_err(|_| "隔离测速通道忙碌，请稍后再试".to_string())
        } else {
            st.isolated_probe_lock
                .try_lock()
                .map_err(|_| "busy".to_string())
        };
        match iso_guard_res {
            Ok(_iso_guard) => {
                // Install cancellation slot strictly WHILE holding `isolated_probe_lock` so a
                // failed `try_lock` can never overwrite or clear another holder's (e.g. watchdog's)
                // active cancel channel.
                let (cancel_tx, mut cancel_rx) = tokio::sync::watch::channel(false);
                if let Ok(mut slot) = st.account_guard_cancel_tx.lock() {
                    *slot = Some(cancel_tx);
                }
                let _cancel_slot_guard = CancelSlotGuard { st };
                if st.probe_running.load(Ordering::SeqCst)
                    || st.shutting_down.load(Ordering::SeqCst)
                    || *cancel_rx.borrow()
                {
                    Err("cancelled".to_string())
                } else {
                    probe_nodes_batch_locked(
                        st,
                        &cfg,
                        &batch_items,
                        &probe_defs,
                        Duration::from_secs(ACCOUNT_GUARD_PER_REQ_TIMEOUT_SECS),
                        &mut cancel_rx,
                    )
                    .await
                }
            }
            Err(e) => Err(e),
        }
    };

    let reports = match probe_res {
        Ok(r) => r,
        Err(err) => {
            if err != "cancelled" && err != "busy" {
                st.log_app_event(
                    "warning",
                    "保号守卫",
                    &format!("运行时 AI 账号保号复核未完成：{err}"),
                );
            }
            st.account_guard_running.store(false, Ordering::SeqCst);
            let mut restored = st.snapshot_account_guard_status();
            restored.running = false;
            if restored.state == "checking" {
                restored.state = if guard_cfg.enabled {
                    "idle".to_string()
                } else {
                    "disabled".to_string()
                };
            }
            emit_guard_status(app, st, restored);
            let user_err = if err == "cancelled" {
                "验净已中止（代理停止、切直连或批量测速接管）".to_string()
            } else {
                err
            };
            return Err(user_err);
        }
    };

    persist_confirmed_reports(app, st, &reports);

    // Advance tiered backoff (120s -> 300s -> 600s) once per actually probed active target node
    // whose verdict is neither `Clean` nor `RiskDetected` (including `Inconclusive` or missing
    // report due to isolated probe error), and clear on `Clean` / `RiskDetected`.
    let post_probe_now = Instant::now();
    let mut recorded_inconclusive_durs: HashMap<String, Duration> = HashMap::new();
    for nid in &probed_active_node_ids {
        match reports.get(nid).map(|r| &r.verdict) {
            Some(AccountGuardVerdict::Clean { .. })
            | Some(AccountGuardVerdict::RiskDetected { .. }) => {
                backoffs.clear_node(nid);
            }
            Some(AccountGuardVerdict::Inconclusive { .. }) | None => {
                let dur = backoffs.record_inconclusive(nid, post_probe_now);
                recorded_inconclusive_durs.insert(nid.clone(), dur);
            }
        }
    }

    let mut prev_status = st.snapshot_account_guard_status();
    let mut target_statuses: Vec<AccountGuardTargetStatusDto> = Vec::with_capacity(targets.len());
    let mut final_active_node_ids: Vec<String> = Vec::with_capacity(targets.len());
    let mut last_action_summary: Option<String> = prev_status.last_action_summary.clone();
    let mut last_switched_from: Option<String> = prev_status.last_switched_from.clone();
    let mut last_switched_to: Option<String> = prev_status.last_switched_to.clone();
    let mut total_closed_connections: usize = 0;

    for (idx, target) in targets.iter().enumerate() {
        let was_selected = selected_target_set.contains(&idx);
        let Some(report) = reports.get(&target.active_node.id) else {
            final_active_node_ids.push(target.active_node.id.clone());
            if !was_selected {
                // Skipped in `TargetedRetryOrStale` or still inside inconclusive backoff:
                // preserve prior target status without disturbing healthy sibling targets.
                if let Some(prev_t) = prev_status.targets.iter().find(|t| {
                    t.target_kind == target.target_kind
                        && t.group_id == target.group.as_ref().map(|g| g.id.clone())
                }) {
                    target_statuses.push(prev_t.clone());
                }
                continue;
            }
            // Selected & probed in `batch_items` but produced no report (e.g. per-node probe error):
            // backoff was already advanced above so the loop will not hot-spin.
            let dur = recorded_inconclusive_durs
                .get(&target.active_node.id)
                .copied()
                .unwrap_or_else(|| Duration::from_secs(ACCOUNT_GUARD_INCONCLUSIVE_BACKOFFS_SECS[0]));
            let target_label = target
                .group
                .as_ref()
                .map(|g| format!("分组「{}」", g.name))
                .unwrap_or_else(|| "单节点模式".to_string());
            let summary = format!(
                "{target_label}节点「{}」本次复核未返回检测结果，暂保留原状态（{} 秒后再试）",
                target.active_node.name,
                dur.as_secs()
            );
            last_action_summary = Some(summary.clone());
            st.log_app_event("info", "保号守卫", &summary);
            target_statuses.push(AccountGuardTargetStatusDto {
                target_kind: target.target_kind.to_string(),
                group_id: target.group.as_ref().map(|g| g.id.clone()),
                group_name: target.group.as_ref().map(|g| g.name.clone()),
                node_id: Some(target.active_node.id.clone()),
                node_name: Some(target.active_node.name.clone()),
                state: "inconclusive".to_string(),
                exit_country: None,
                ip_risk_level: None,
                checked_services: Vec::new(),
                failed_services: Vec::new(),
                reasons: vec!["隔离探针未返回检测结果，已进入退避重试".to_string()],
                checked_at: Some(Utc::now().to_rfc3339()),
                last_switched_from: None,
                last_switched_to: None,
                closed_connections: 0,
            });
            continue;
        };

        let target_label = target
            .group
            .as_ref()
            .map(|g| format!("分组「{}」", g.name))
            .unwrap_or_else(|| "单节点模式".to_string());

        match &report.verdict {
            AccountGuardVerdict::Clean {
                exit_country,
                ip_risk_level,
                ..
            } => {
                final_active_node_ids.push(target.active_node.id.clone());
                if let Some(ref g) = target.group {
                    backoffs.clear_group_all_dirty(&g.id);
                }
                let t_dto = build_target_status_from_verdict(
                    target,
                    &report.verdict,
                    Some("protected"),
                    None,
                    None,
                    0,
                );
                target_statuses.push(t_dto);
                let loc = exit_country.as_deref().unwrap_or("--");
                let risk = ip_risk_level.as_deref().unwrap_or("clean");
                if manual {
                    let summary = format!(
                        "{target_label}当前节点「{}」验净通过（出口 {loc}，IP 评级 {risk}）",
                        target.active_node.name
                    );
                    last_action_summary = Some(summary.clone());
                    push_recent_event(
                        &mut prev_status.recent_events,
                        AccountGuardEventDto {
                            timestamp: Utc::now().to_rfc3339(),
                            kind: "protected".to_string(),
                            target_label,
                            from_node_name: Some(target.active_node.name.clone()),
                            to_node_name: None,
                            reasons: Vec::new(),
                            closed_connections: 0,
                            summary,
                        },
                    );
                }
            }
            AccountGuardVerdict::Inconclusive { reasons, .. } => {
                final_active_node_ids.push(target.active_node.id.clone());
                let dur = recorded_inconclusive_durs
                    .get(&target.active_node.id)
                    .copied()
                    .unwrap_or_else(|| {
                        Duration::from_secs(ACCOUNT_GUARD_INCONCLUSIVE_BACKOFFS_SECS[0])
                    });
                let t_dto = build_target_status_from_verdict(
                    target,
                    &report.verdict,
                    Some("inconclusive"),
                    None,
                    None,
                    0,
                );
                target_statuses.push(t_dto);
                let summary = format!(
                    "{target_label}节点「{}」本次复核网络超时未确认，暂保留原状态（{} 秒后再试）",
                    target.active_node.name,
                    dur.as_secs()
                );
                last_action_summary = Some(summary.clone());
                st.log_app_event("info", "保号守卫", &summary);
                push_recent_event(
                    &mut prev_status.recent_events,
                    AccountGuardEventDto {
                        timestamp: Utc::now().to_rfc3339(),
                        kind: "inconclusive".to_string(),
                        target_label,
                        from_node_name: Some(target.active_node.name.clone()),
                        to_node_name: None,
                        reasons: reasons.clone(),
                        closed_connections: 0,
                        summary,
                    },
                );
            }
            AccountGuardVerdict::RiskDetected {
                reasons,
                failed_services,
                ..
            } => {
                let reasons_joined = reasons.join("；");
                st.log_app_event(
                    "warning",
                    "保号守卫",
                    &format!(
                        "{target_label}当前节点「{}」检测到账号风险（受影响：{}）：{reasons_joined}",
                        target.active_node.name,
                        if failed_services.is_empty() {
                            "ip_risk".to_string()
                        } else {
                            failed_services.join(", ")
                        }
                    ),
                );

                // Single-node mode OR auto_switch disabled -> surface clear risk alert without switching.
                let Some(ref group) = target.group else {
                    final_active_node_ids.push(target.active_node.id.clone());
                    let summary = format!(
                        "当前单节点「{}」已变脏（{reasons_joined}），请立即切至干净节点保护账号",
                        target.active_node.name
                    );
                    last_action_summary = Some(summary.clone());
                    target_statuses.push(build_target_status_from_verdict(
                        target,
                        &report.verdict,
                        Some("risk_alert"),
                        None,
                        None,
                        0,
                    ));
                    push_recent_event(
                        &mut prev_status.recent_events,
                        AccountGuardEventDto {
                            timestamp: Utc::now().to_rfc3339(),
                            kind: "risk_alert".to_string(),
                            target_label,
                            from_node_name: Some(target.active_node.name.clone()),
                            to_node_name: None,
                            reasons: reasons.clone(),
                            closed_connections: 0,
                            summary,
                        },
                    );
                    continue;
                };

                if !guard_cfg.auto_switch_on_risk {
                    final_active_node_ids.push(target.active_node.id.clone());
                    let summary = format!(
                        "{target_label}节点「{}」已检出异常（{reasons_joined}），当前已关闭自动切离",
                        target.active_node.name
                    );
                    last_action_summary = Some(summary.clone());
                    target_statuses.push(build_target_status_from_verdict(
                        target,
                        &report.verdict,
                        Some("risk_alert"),
                        None,
                        None,
                        0,
                    ));
                    push_recent_event(
                        &mut prev_status.recent_events,
                        AccountGuardEventDto {
                            timestamp: Utc::now().to_rfc3339(),
                            kind: "risk_alert".to_string(),
                            target_label,
                            from_node_name: Some(target.active_node.name.clone()),
                            to_node_name: None,
                            reasons: reasons.clone(),
                            closed_connections: 0,
                            summary,
                        },
                    );
                    continue;
                }

                if !manual && backoffs.is_group_all_dirty_backoff(&group.id, Instant::now()) {
                    final_active_node_ids.push(target.active_node.id.clone());
                    target_statuses.push(build_target_status_from_verdict(
                        target,
                        &report.verdict,
                        Some("risk_alert"),
                        None,
                        None,
                        0,
                    ));
                    continue;
                }

                // Load-balance groups do not support `PUT /proxies/:group` single-node switching:
                // on `StrictCircuitBreak` trigger a config reload to `REJECT`, otherwise raise an
                // explicit `risk_alert` without firing a guaranteed-400 selector PUT.
                if matches!(
                    group.mode,
                    catcloud_core::models::MultiGroupMode::LoadBalanceConsistentHash
                        | catcloud_core::models::MultiGroupMode::LoadBalanceRoundRobin
                ) {
                    final_active_node_ids.push(target.active_node.id.clone());
                    if group.fallback_policy == FallbackPolicy::StrictCircuitBreak {
                        match commands::circuit_break_group_to_reject_internal(
                            app,
                            st,
                            &group.id,
                            Some(target.active_node_id_in_db.as_deref()),
                        )
                        .await
                        {
                            Ok((_cname, closed)) => {
                                total_closed_connections =
                                    total_closed_connections.saturating_add(closed);
                                let summary = format!(
                                    "{target_label}（负载均衡组）检出账号风险（{reasons_joined}），已按严格熔断策略重载切至 REJECT 并断开 {closed} 条旧连"
                                );
                                last_action_summary = Some(summary.clone());
                                last_switched_from = Some(target.active_node.name.clone());
                                last_switched_to = Some("REJECT".to_string());
                                st.log_app_event("warning", "保号守卫", &summary);
                                target_statuses.push(build_target_status_from_verdict(
                                    target,
                                    &report.verdict,
                                    Some("risk_alert"),
                                    Some(target.active_node.name.clone()),
                                    Some("REJECT".to_string()),
                                    closed,
                                ));
                            }
                            Err(err) if err.starts_with("ACTIVE_NODE_CHANGED") => {
                                st.log_app_event("info", "保号守卫", &format!("{target_label}：{err}"));
                            }
                            Err(err) => {
                                st.log_app_event(
                                    "error",
                                    "保号守卫",
                                    &format!("{target_label}负载均衡组严格熔断失败：{err}"),
                                );
                                target_statuses.push(build_target_status_from_verdict(
                                    target,
                                    &report.verdict,
                                    Some("risk_alert"),
                                    None,
                                    None,
                                    0,
                                ));
                            }
                        }
                    } else {
                        let summary = format!(
                            "{target_label}（负载均衡组）成员「{}」检出账号风险（{reasons_joined}），请到「智能多选组」移出该成员",
                            target.active_node.name
                        );
                        last_action_summary = Some(summary.clone());
                        st.log_app_event("warning", "保号守卫", &summary);
                        target_statuses.push(build_target_status_from_verdict(
                            target,
                            &report.verdict,
                            Some("risk_alert"),
                            None,
                            None,
                            0,
                        ));
                    }
                    continue;
                }

                if !st.snapshot_runtime().running
                    || st.snapshot_config().proxy_mode == ProxyMode::Direct
                    || st.shutting_down.load(Ordering::SeqCst)
                    || st.probe_running.load(Ordering::SeqCst)
                {
                    st.account_guard_running.store(false, Ordering::SeqCst);
                    let mut restored = st.snapshot_account_guard_status();
                    restored.running = false;
                    if restored.state == "checking" {
                        restored.state = if guard_cfg.enabled {
                            "idle".to_string()
                        } else {
                            "disabled".to_string()
                        };
                    }
                    emit_guard_status(app, st, restored);
                    return Err("验净已中止（代理停止、切直连或批量测速接管）".to_string());
                }

                // Multi-group failover: pull up to `ACCOUNT_GUARD_MAX_FAILOVER_SCAN_TOTAL` (16)
                // unflagged candidates across ALL tiers and scan them in bounded chunks of 4 so
                // a cluster of 4 newly-dirty top backups never prevents discovering clean backups
                // ranked #5+. If all unflagged backups fail, also recheck up to 4 stale-dirty
                // high-upload members (>30 min old) to rescue recovered fast nodes.
                let latest_snaps = st
                    .storage
                    .lock()
                    .ok()
                    .and_then(|db| {
                        let ids: Vec<String> = all_nodes.iter().map(|n| n.id.clone()).collect();
                        db.get_probe_snapshots_batch(&ids, group.primary_probe_id.as_deref())
                            .ok()
                    })
                    .unwrap_or_else(|| all_snaps.clone());
                let health_pool = st.snapshot_node_health_pool();
                let switch_cooldowns =
                    st.active_recently_switched_out_for_group(&group.id, Instant::now());
                // Request `ACCOUNT_GUARD_MAX_FAILOVER_SCAN_TOTAL + 1` to detect whether the
                // unflagged pool was truncated by the scan cap (never trigger `StrictCircuitBreak`
                // if untested unflagged backups remain beyond the scan cap or in cooldown).
                let mut candidate_ids = commands::pick_strictly_clean_group_candidates_with_runtime(
                    group,
                    &all_nodes,
                    &latest_snaps,
                    Some(&target.active_node.id),
                    &switch_cooldowns,
                    Some(&health_pool),
                    Instant::now(),
                    ACCOUNT_GUARD_MAX_FAILOVER_SCAN_TOTAL.saturating_add(1),
                );
                let unflagged_pool_truncated =
                    candidate_ids.len() > ACCOUNT_GUARD_MAX_FAILOVER_SCAN_TOTAL;
                candidate_ids.truncate(ACCOUNT_GUARD_MAX_FAILOVER_SCAN_TOTAL);

                // First see if any candidate was ALREADY verified Clean in this round's prewarm
                // or holds a fresh clean snapshot.
                let mut verified_clean_candidate: Option<(ProxyNode, Option<AccountGuardVerdict>)> =
                    None;
                let mut candidates_to_probe: Vec<(ProxyNode, Vec<AccountGuardService>, usize)> =
                    Vec::new();
                let mut probed_or_seen_ids: HashSet<String> = HashSet::new();
                probed_or_seen_ids.insert(target.active_node.id.clone());
                for cool_id in &switch_cooldowns {
                    probed_or_seen_ids.insert(cool_id.clone());
                }
                let mut backup_inconclusive_or_aborted =
                    unflagged_pool_truncated || !switch_cooldowns.is_empty();
                for cid in &candidate_ids {
                    probed_or_seen_ids.insert(cid.clone());
                    let Some(cnode) = all_nodes.iter().find(|n| &n.id == cid && n.enabled) else {
                        continue;
                    };
                    if let Some(pre_rep) = reports.get(cid) {
                        match pre_rep.verdict {
                            AccountGuardVerdict::Clean { .. } => {
                                verified_clean_candidate =
                                    Some((cnode.clone(), Some(pre_rep.verdict.clone())));
                                break;
                            }
                            AccountGuardVerdict::Inconclusive { .. } => {
                                backup_inconclusive_or_aborted = true;
                            }
                            AccountGuardVerdict::RiskDetected { .. } => {}
                        }
                        continue;
                    }
                    let csnap = latest_snaps.get(cid);
                    if !is_l1_snapshot_stale(
                        csnap,
                        &target.required_services,
                        guard_cfg.stale_snapshot_min,
                        Utc::now(),
                    ) {
                        if csnap.is_some_and(|s| {
                            evaluate_fresh_snapshot_risk(s, &target.required_services).is_none()
                        }) {
                            verified_clean_candidate = Some((cnode.clone(), None));
                            break;
                        }
                        continue;
                    }
                    candidates_to_probe.push((
                        cnode.clone(),
                        target.required_services.clone(),
                        google_home_passes_for_snapshot(csnap),
                    ));
                }

                // Append up to 4 stale-dirty high-upload members (>30 min old) after all unflagged
                // backups so temporarily flagged fast nodes can be rescued if unflagged pool fails.
                if verified_clean_candidate.is_none() {
                    let min_dirty_age_secs = i64::from(guard_cfg.stale_snapshot_min)
                        .saturating_mul(60)
                        .max(ACCOUNT_GUARD_DIRTY_RECHECK_MIN_AGE_SECS);
                    for rescue_node in pick_stale_dirty_recheck_candidates(
                        group,
                        &all_nodes,
                        &latest_snaps,
                        &target.required_services,
                        &probed_or_seen_ids,
                        min_dirty_age_secs,
                        Utc::now(),
                        ACCOUNT_GUARD_MAX_FAILOVER_CANDIDATES,
                        true,
                    ) {
                        if let Some(pre_rep) = reports.get(&rescue_node.id) {
                            match pre_rep.verdict {
                                AccountGuardVerdict::Clean { .. } => {
                                    verified_clean_candidate =
                                        Some((rescue_node.clone(), Some(pre_rep.verdict.clone())));
                                    break;
                                }
                                AccountGuardVerdict::RiskDetected { .. } => {}
                                AccountGuardVerdict::Inconclusive { .. } => {
                                    backup_inconclusive_or_aborted = true;
                                }
                            }
                            continue;
                        }
                        let rescue_passes =
                            google_home_passes_for_snapshot(latest_snaps.get(&rescue_node.id));
                        candidates_to_probe.push((
                            rescue_node,
                            target.required_services.clone(),
                            rescue_passes,
                        ));
                    }
                }

                // Probe remaining backup candidates in bounded chunks of 4 under minimal-scope
                // `isolated_probe_lock` (dropped immediately before switching), honoring a total
                // wall-clock budget and stopping as soon as the first verified `Clean` node is found.
                if verified_clean_candidate.is_none() && !candidates_to_probe.is_empty() {
                    let failover_started = Instant::now();
                    let failover_budget = Duration::from_secs(ACCOUNT_GUARD_FAILOVER_TOTAL_BUDGET_SECS);
                    for chunk in candidates_to_probe.chunks(ACCOUNT_GUARD_MAX_FAILOVER_CANDIDATES) {
                        if verified_clean_candidate.is_some() {
                            break;
                        }
                        if failover_started.elapsed() >= failover_budget {
                            backup_inconclusive_or_aborted = true;
                            st.log_app_event(
                                "warning",
                                "保号守卫",
                                &format!("{target_label}跨脏池备用扫描达到时间预算上限，暂保留风险提醒"),
                            );
                            break;
                        }
                        let backup_probe_res = {
                            let wait_dur = if manual {
                                Duration::from_secs(5)
                            } else {
                                Duration::from_secs(2)
                            };
                            let lock_res = tokio::time::timeout(
                                wait_dur,
                                st.isolated_probe_lock.lock(),
                            )
                            .await
                            .map_err(|_| "busy".to_string());
                            match lock_res {
                                Ok(_iso_guard) => {
                                    let (b_cancel_tx, mut b_cancel_rx) =
                                        tokio::sync::watch::channel(false);
                                    if let Ok(mut slot) = st.account_guard_cancel_tx.lock() {
                                        *slot = Some(b_cancel_tx);
                                    }
                                    let _b_cancel_slot_guard = CancelSlotGuard { st };
                                    if *b_cancel_rx.borrow()
                                        || st.shutting_down.load(Ordering::SeqCst)
                                        || st.probe_running.load(Ordering::SeqCst)
                                    {
                                        Err("cancelled".to_string())
                                    } else {
                                        probe_nodes_batch_locked(
                                            st,
                                            &cfg,
                                            chunk,
                                            &probe_defs,
                                            Duration::from_secs(ACCOUNT_GUARD_PER_REQ_TIMEOUT_SECS),
                                            &mut b_cancel_rx,
                                        )
                                        .await
                                    }
                                }
                                Err(e) => Err(e),
                            }
                        };
                        match backup_probe_res {
                            Ok(backup_reports) => {
                                persist_confirmed_reports(app, st, &backup_reports);
                                for (cnode, _, _) in chunk {
                                    match backup_reports.get(&cnode.id).map(|r| &r.verdict) {
                                        Some(AccountGuardVerdict::Clean { .. }) => {
                                            let v = backup_reports
                                                .get(&cnode.id)
                                                .map(|r| r.verdict.clone());
                                            verified_clean_candidate = Some((cnode.clone(), v));
                                            break;
                                        }
                                        Some(AccountGuardVerdict::RiskDetected { .. }) => {}
                                        _ => {
                                            backup_inconclusive_or_aborted = true;
                                        }
                                    }
                                }
                            }
                            Err(err) if err == "cancelled" => {
                                st.account_guard_running.store(false, Ordering::SeqCst);
                                let mut restored = st.snapshot_account_guard_status();
                                restored.running = false;
                                if restored.state == "checking" {
                                    restored.state = if guard_cfg.enabled {
                                        "idle".to_string()
                                    } else {
                                        "disabled".to_string()
                                    };
                                }
                                emit_guard_status(app, st, restored);
                                return Err("验净已中止（代理停止、切直连或批量测速接管）".to_string());
                            }
                            Err(err) => {
                                backup_inconclusive_or_aborted = true;
                                st.log_app_event(
                                    "warning",
                                    "保号守卫",
                                    &format!("{target_label}备用节点验净未完成（{err}），暂不触发熔断，改为风险提醒"),
                                );
                                break;
                            }
                        }
                    }
                }

                if let Some((clean_node, clean_verdict)) = verified_clean_candidate {
                    let switch_res = commands::select_group_node_in_place_checked_internal(
                        app,
                        st,
                        group.id.clone(),
                        clean_node.id.clone(),
                        Some(guard_cfg.force_close_old_on_risk),
                        Some(target.active_node.name.clone()),
                        target.active_node_id_in_db.as_deref(),
                    )
                    .await;

                    match switch_res {
                        Ok(sw) => {
                            let anti_pp = Duration::from_secs(
                                group
                                    .cooldown_sec
                                    .max(45)
                                    .max(ACCOUNT_GUARD_ANTI_PINGPONG_MIN_SECS),
                            );
                            st.record_group_auto_switch(&group.id);
                            st.record_recently_switched_out(
                                &group.id,
                                &target.active_node.id,
                                anti_pp,
                            );
                            backoffs.clear_node(&clean_node.id);
                            backoffs.clear_group_all_dirty(&group.id);
                            final_active_node_ids.push(clean_node.id.clone());
                            total_closed_connections =
                                total_closed_connections.saturating_add(sw.closed_connections);

                            let summary = format!(
                                "已自动保号切离：{target_label}「{}」→「{}」（原节点风险：{reasons_joined}，强制断开旧连接 {} 条）",
                                target.active_node.name, clean_node.name, sw.closed_connections
                            );
                            last_action_summary = Some(summary.clone());
                            last_switched_from = Some(target.active_node.name.clone());
                            last_switched_to = Some(clean_node.name.clone());
                            st.log_app_event("warning", "保号守卫", &summary);

                            let wd_event = WatchdogDecisionEvent {
                                timestamp: Utc::now().to_rfc3339(),
                                group_id: group.id.clone(),
                                group_name: group.name.clone(),
                                trigger_reason: format!(
                                    "运行时保号守卫检出出口风险：{reasons_joined}"
                                ),
                                action: "account_guard_switch".to_string(),
                                from_node_id: Some(target.active_node.id.clone()),
                                from_node_name: Some(target.active_node.name.clone()),
                                to_node_id: Some(clean_node.id.clone()),
                                to_node_name: Some(clean_node.name.clone()),
                                current_probe_summary: reasons_joined.clone(),
                                candidates: Vec::new(),
                                next_recheck_at: None,
                                keep_existing_connections: !guard_cfg.force_close_old_on_risk,
                            };
                            let _ = st.record_watchdog_decision_event(wd_event, None, None);

                            let _ = app.emit(
                                EVENT_STRATEGY_SWITCH,
                                serde_json::json!({
                                    "group_name": group.name,
                                    "from_node": target.active_node.name,
                                    "to_node": clean_node.name,
                                    "reason": format!("保号守卫检出节点风险（{reasons_joined}），已自动切至已验净节点并断开旧连接"),
                                }),
                            );

                            let switched_verdict = clean_verdict.unwrap_or_else(|| {
                                AccountGuardVerdict::Clean {
                                    exit_country: None,
                                    ip_risk_level: None,
                                    checked_services: target
                                        .required_services
                                        .iter()
                                        .map(|s| s.as_str().to_string())
                                        .collect(),
                                    checked_at: Utc::now().to_rfc3339(),
                                }
                            });
                            let mut t_dto = build_target_status_from_verdict(
                                target,
                                &switched_verdict,
                                Some("switched"),
                                Some(target.active_node.name.clone()),
                                Some(clean_node.name.clone()),
                                sw.closed_connections,
                            );
                            t_dto.node_id = Some(clean_node.id.clone());
                            t_dto.node_name = Some(clean_node.name.clone());
                            t_dto.reasons = reasons.clone();
                            target_statuses.push(t_dto);

                            push_recent_event(
                                &mut prev_status.recent_events,
                                AccountGuardEventDto {
                                    timestamp: Utc::now().to_rfc3339(),
                                    kind: "switched".to_string(),
                                    target_label,
                                    from_node_name: Some(target.active_node.name.clone()),
                                    to_node_name: Some(clean_node.name.clone()),
                                    reasons: reasons.clone(),
                                    closed_connections: sw.closed_connections,
                                    summary,
                                },
                            );
                        }
                        Err(err) if err.starts_with("ACTIVE_NODE_CHANGED") => {
                            final_active_node_ids.push(target.active_node.id.clone());
                            st.log_app_event(
                                "info",
                                "保号守卫",
                                &format!(
                                    "{target_label}在保号复核期间已手动切换节点，放弃覆盖原自动切换"
                                ),
                            );
                        }
                        Err(err) => {
                            final_active_node_ids.push(target.active_node.id.clone());
                            let summary = format!(
                                "{target_label}检出风险但自动切离至「{}」失败：{err}",
                                clean_node.name
                            );
                            last_action_summary = Some(summary.clone());
                            st.log_app_event("error", "保号守卫", &summary);
                            target_statuses.push(build_target_status_from_verdict(
                                target,
                                &report.verdict,
                                Some("risk_alert"),
                                None,
                                None,
                                0,
                            ));
                        }
                    }
                } else if !backup_inconclusive_or_aborted
                    && group.fallback_policy == FallbackPolicy::StrictCircuitBreak
                {
                    final_active_node_ids.push(target.active_node.id.clone());
                    backoffs.record_group_all_dirty(&group.id, Instant::now());
                    match commands::circuit_break_group_to_reject_internal(
                        app,
                        st,
                        &group.id,
                        Some(target.active_node_id_in_db.as_deref()),
                    )
                    .await
                    {
                        Ok((_compiled_name, closed)) => {
                            total_closed_connections =
                                total_closed_connections.saturating_add(closed);
                            let summary = format!(
                                "{target_label}当前节点与全部候选备用均未通过保号验净，已按严格熔断策略切至 REJECT 并断开 {closed} 条旧连保护账号"
                            );
                            last_action_summary = Some(summary.clone());
                            last_switched_from = Some(target.active_node.name.clone());
                            last_switched_to = Some("REJECT".to_string());
                            st.log_app_event("warning", "保号守卫", &summary);
                            let wd_event = WatchdogDecisionEvent {
                                timestamp: Utc::now().to_rfc3339(),
                                group_id: group.id.clone(),
                                group_name: group.name.clone(),
                                trigger_reason: format!(
                                    "运行时保号守卫：当前节点与全部备用均未通过纯净度复核（{reasons_joined}），严格熔断切至 REJECT"
                                ),
                                action: "circuit_break_reject".to_string(),
                                from_node_id: Some(target.active_node.id.clone()),
                                from_node_name: Some(target.active_node.name.clone()),
                                to_node_id: Some("REJECT".to_string()),
                                to_node_name: Some("REJECT".to_string()),
                                current_probe_summary: reasons_joined.clone(),
                                candidates: Vec::new(),
                                next_recheck_at: None,
                                keep_existing_connections: false,
                            };
                            let _ = st.record_watchdog_decision_event(wd_event, None, None);
                            target_statuses.push(build_target_status_from_verdict(
                                target,
                                &report.verdict,
                                Some("risk_alert"),
                                Some(target.active_node.name.clone()),
                                Some("REJECT".to_string()),
                                closed,
                            ));
                            push_recent_event(
                                &mut prev_status.recent_events,
                                AccountGuardEventDto {
                                    timestamp: Utc::now().to_rfc3339(),
                                    kind: "circuit_break".to_string(),
                                    target_label,
                                    from_node_name: Some(target.active_node.name.clone()),
                                    to_node_name: Some("REJECT".to_string()),
                                    reasons: reasons.clone(),
                                    closed_connections: closed,
                                    summary,
                                },
                            );
                        }
                        Err(err) if err.starts_with("ACTIVE_NODE_CHANGED") => {
                            st.log_app_event(
                                "info",
                                "保号守卫",
                                &format!("{target_label}在熔断前已由用户手动切换，跳过 REJECT 熔断"),
                            );
                        }
                        Err(err) => {
                            st.log_app_event(
                                "error",
                                "保号守卫",
                                &format!("{target_label}严格熔断切至 REJECT 失败：{err}"),
                            );
                            target_statuses.push(build_target_status_from_verdict(
                                target,
                                &report.verdict,
                                Some("risk_alert"),
                                None,
                                None,
                                0,
                            ));
                        }
                    }
                } else {
                    final_active_node_ids.push(target.active_node.id.clone());
                    if !backup_inconclusive_or_aborted {
                        backoffs.record_group_all_dirty(&group.id, Instant::now());
                    }
                    let summary = if backup_inconclusive_or_aborted {
                        format!(
                            "{target_label}当前节点「{}」检出账号风险（{reasons_joined}），备用复核遇网络抖动暂未确认干净，请及时手动切换干净节点",
                            target.active_node.name
                        )
                    } else {
                        format!(
                            "{target_label}当前节点「{}」检出账号风险（{reasons_joined}），且组内暂无已验净备用节点，请尽快切换其他干净分组或订阅",
                            target.active_node.name
                        )
                    };
                    last_action_summary = Some(summary.clone());
                    st.log_app_event("warning", "保号守卫", &summary);
                    target_statuses.push(build_target_status_from_verdict(
                        target,
                        &report.verdict,
                        Some("risk_alert"),
                        None,
                        None,
                        0,
                    ));
                    push_recent_event(
                        &mut prev_status.recent_events,
                        AccountGuardEventDto {
                            timestamp: Utc::now().to_rfc3339(),
                            kind: "risk_alert".to_string(),
                            target_label,
                            from_node_name: Some(target.active_node.name.clone()),
                            to_node_name: None,
                            reasons: reasons.clone(),
                            closed_connections: 0,
                            summary,
                        },
                    );
                }
            }
        }
    }

    st.account_guard_running.store(false, Ordering::SeqCst);

    let overall_state =
        aggregate_overall_guard_state(guard_cfg.enabled || manual, false, &target_statuses);
    let primary_target = target_statuses
        .iter()
        .max_by_key(|t| state_severity(&t.state))
        .or_else(|| target_statuses.first());
    let interval = Duration::from_secs((guard_cfg.interval_min.clamp(3, 120) as u64) * 60);
    let now_after = Instant::now();
    let final_active_set: HashSet<&str> = final_active_node_ids
        .iter()
        .map(String::as_str)
        .collect();
    backoffs.prune_inactive(&final_active_set);
    let earliest_active_retry = backoffs.earliest_active_inconclusive_until(&final_active_set);
    let next_check_at = if guard_cfg.enabled {
        let remaining = compute_next_check_remaining(
            mode,
            covered_all_targets,
            interval,
            last_periodic_run_at,
            earliest_active_retry,
            now_after,
        );
        let delta = chrono::Duration::from_std(remaining)
            .unwrap_or_else(|_| chrono::Duration::seconds(remaining.as_secs() as i64));
        Some((Utc::now() + delta).to_rfc3339())
    } else {
        None
    };

    let final_status = AccountGuardStatusDto {
        enabled: guard_cfg.enabled,
        running: false,
        state: overall_state,
        active_node_id: primary_target.and_then(|t| t.node_id.clone()),
        active_node_name: primary_target.and_then(|t| t.node_name.clone()),
        exit_country: primary_target.and_then(|t| t.exit_country.clone()),
        ip_risk_level: primary_target.and_then(|t| t.ip_risk_level.clone()),
        checked_services: primary_target
            .map(|t| t.checked_services.clone())
            .unwrap_or_default(),
        failed_services: primary_target
            .map(|t| t.failed_services.clone())
            .unwrap_or_default(),
        reasons: primary_target
            .map(|t| t.reasons.clone())
            .unwrap_or_default(),
        last_checked_at: Some(Utc::now().to_rfc3339()),
        next_check_at,
        last_action_summary,
        last_switched_from,
        last_switched_to,
        closed_connections: total_closed_connections,
        targets: target_statuses,
        recent_events: prev_status.recent_events,
    };

    emit_guard_status(app, st, final_status.clone());
    Ok(GuardCycleOutcome {
        status: final_status,
        covered_all_targets,
    })
}

/// Spawn the background runtime AI account-protection guard loop.
/// Enforces a 12-second cold-start silent window (preserving 0 idle startup traffic),
/// 12-second resettable switch debounce, periodic low-frequency inspection, and instant wakeup
/// for manual `run_account_guard_now` or configuration changes.
pub(crate) fn spawn_account_guard(app: &AppHandle) {
    let app_h = app.clone();
    tauri::async_runtime::spawn(async move {
        // Strict cold-start zero-traffic guard: stay silent during initial 12s window.
        let startup_deadline =
            Instant::now() + Duration::from_secs(ACCOUNT_GUARD_STARTUP_SILENT_SECS);
        loop {
            let Some(st) = app_h.try_state::<AppState>() else {
                return;
            };
            if st.shutting_down.load(Ordering::SeqCst) {
                return;
            }
            if st.account_guard_manual_pending.load(Ordering::SeqCst) {
                break;
            }
            let now = Instant::now();
            if now >= startup_deadline {
                break;
            }
            let wait = startup_deadline.saturating_duration_since(now);
            let notify = std::sync::Arc::clone(&st.account_guard_wake_notify);
            let _ = tokio::time::timeout(wait, notify.notified()).await;
        }

        let mut last_periodic_run_at: Option<Instant> = None;
        let mut last_active_sig: Vec<(String, String)> = Vec::new();
        let mut pending_switch_debounce_until: Option<Instant> = None;
        let mut backoffs = GuardBackoffTracker::default();

        loop {
            let Some(st) = app_h.try_state::<AppState>() else {
                break;
            };
            if st.shutting_down.load(Ordering::SeqCst) {
                break;
            }

            let cfg = st.snapshot_config();
            let guard_cfg = cfg.account_guard.clone();
            let manual_requested = st.account_guard_manual_pending.swap(false, Ordering::SeqCst);

            if manual_requested {
                backoffs.clear_all();
                pending_switch_debounce_until = None;
                let res = run_guard_cycle(
                    &app_h,
                    &st,
                    GuardCycleMode::Manual,
                    last_periodic_run_at,
                    &mut backoffs,
                )
                .await;
                if res.is_ok() {
                    last_periodic_run_at = Some(Instant::now());
                }
                let (post_targets, _, _, _) =
                    collect_active_guard_targets(&st, &st.snapshot_config(), Utc::now());
                last_active_sig = active_signature_for_targets(&post_targets);
                let post_active_ids: HashSet<&str> = post_targets
                    .iter()
                    .map(|t| t.active_node.id.as_str())
                    .collect();
                backoffs.prune_inactive(&post_active_ids);
                st.resolve_account_guard_manual_waiters(res.map(|o| o.status));
                let cur_seq = *st.account_guard_round_tx.borrow();
                let _ = st.account_guard_round_tx.send(cur_seq.wrapping_add(1));
                continue;
            }

            if !guard_cfg.enabled {
                last_periodic_run_at = None;
                pending_switch_debounce_until = None;
                let prev = st.snapshot_account_guard_status();
                if prev.enabled || prev.state != "disabled" {
                    let mut disabled = AccountGuardStatusDto::initial_for_config(&guard_cfg);
                    disabled.recent_events = prev.recent_events;
                    emit_guard_status(&app_h, &st, disabled);
                }
                let notify = std::sync::Arc::clone(&st.account_guard_wake_notify);
                let _ = tokio::time::timeout(Duration::from_secs(60), notify.notified()).await;
                continue;
            }

            let core_live =
                cfg.proxy_mode != ProxyMode::Direct && st.adapter.has_live_controller().await;
            if !core_live {
                last_active_sig.clear();
                pending_switch_debounce_until = None;
                let prev = st.snapshot_account_guard_status();
                if prev.state != "idle" || prev.running {
                    let mut idle = prev;
                    idle.enabled = true;
                    idle.running = false;
                    idle.state = "idle".to_string();
                    emit_guard_status(&app_h, &st, idle);
                }
                let notify = std::sync::Arc::clone(&st.account_guard_wake_notify);
                let _ = tokio::time::timeout(Duration::from_secs(30), notify.notified()).await;
                continue;
            }

            let now_utc = Utc::now();
            let now_inst = Instant::now();
            let (mut targets, nodes_for_reconcile, snaps, _defs) =
                collect_active_guard_targets(&st, &cfg, now_utc);
            let _ = reconcile_live_group_active_nodes(&app_h, &st, &mut targets, &nodes_for_reconcile).await;
            let cur_sig = active_signature_for_targets(&targets);
            let sig_changed = !cur_sig.is_empty() && cur_sig != last_active_sig;
            if sig_changed {
                let had_prev = !last_active_sig.is_empty();
                // Fine-grained backoff clearing: only reset backoffs for targets whose active
                // node actually changed or whose scope disappeared, so switching one group never
                // wipes another independent group's backoff state.
                let prev_map: HashMap<&str, &str> = last_active_sig
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str()))
                    .collect();
                let cur_map: HashMap<&str, &str> = cur_sig
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str()))
                    .collect();
                for (scope, new_nid) in &cur_sig {
                    let old_nid = prev_map.get(scope.as_str()).copied();
                    if old_nid != Some(new_nid.as_str()) {
                        backoffs.clear_node(new_nid);
                        if let Some(old) = old_nid {
                            if !cur_map.values().any(|&nid| nid == old) {
                                backoffs.clear_node(old);
                            }
                        }
                        if scope != "__single__" {
                            backoffs.clear_group_all_dirty(scope);
                        }
                    }
                }
                for (old_scope, old_nid) in &prev_map {
                    if !cur_map.contains_key(*old_scope) {
                        if !cur_map.values().any(|&nid| nid == *old_nid) {
                            backoffs.clear_node(*old_nid);
                        }
                        if *old_scope != "__single__" {
                            backoffs.clear_group_all_dirty(*old_scope);
                        }
                    }
                }
                drop(prev_map);
                drop(cur_map);
                last_active_sig = cur_sig;
                if had_prev {
                    pending_switch_debounce_until =
                        Some(now_inst + Duration::from_secs(ACCOUNT_GUARD_SWITCH_DEBOUNCE_SECS));
                }
            } else if cur_sig.is_empty() && !last_active_sig.is_empty() {
                for (old_scope, old_nid) in &last_active_sig {
                    backoffs.clear_node(old_nid);
                    if old_scope != "__single__" {
                        backoffs.clear_group_all_dirty(old_scope);
                    }
                }
                last_active_sig.clear();
            }

            let active_node_ids: HashSet<&str> = targets
                .iter()
                .map(|t| t.active_node.id.as_str())
                .collect();
            backoffs.prune_inactive(&active_node_ids);

            let any_target_stale = targets.iter().any(|t| {
                is_l1_snapshot_stale(
                    snaps.get(&t.active_node.id),
                    &t.required_services,
                    guard_cfg.stale_snapshot_min,
                    now_utc,
                ) && !backoffs.is_node_in_inconclusive_backoff(&t.active_node.id, now_inst)
            });
            let inconclusive_retry_due =
                backoffs.has_due_inconclusive_retry(&active_node_ids, now_inst);

            // Cold-start steady-state fix (A-P0-2): when every active target already has a fresh
            // L1 snapshot on startup, anchor `last_periodic_run_at = Some(now_inst)` instead of
            // firing an unconditional startup probe core immediately after the 12s window.
            if last_periodic_run_at.is_none()
                && !targets.is_empty()
                && !any_target_stale
                && !inconclusive_retry_due
            {
                last_periodic_run_at = Some(now_inst);
            }

            let interval = Duration::from_secs((guard_cfg.interval_min.clamp(3, 120) as u64) * 60);
            let periodic_due = last_periodic_run_at
                .is_some_and(|last| now_inst.saturating_duration_since(last) >= interval);
            let debounce_ready = pending_switch_debounce_until
                .is_some_and(|deadline| now_inst >= deadline);
            let debounce_waiting = pending_switch_debounce_until
                .is_some_and(|deadline| now_inst < deadline);

            // If a user switched to a node already prewarmed/fresh, expire the debounce cleanly
            // without spawning a redundant probe core.
            if debounce_ready && !any_target_stale && !periodic_due && !inconclusive_retry_due {
                pending_switch_debounce_until = None;
            }

            let should_run_now = !debounce_waiting
                && !targets.is_empty()
                && ((debounce_ready && any_target_stale)
                    || periodic_due
                    || inconclusive_retry_due
                    || (last_periodic_run_at.is_none() && any_target_stale));

            if should_run_now {
                if st.probe_running.load(Ordering::SeqCst) || is_high_throughput_busy(&st) {
                    let notify = std::sync::Arc::clone(&st.account_guard_wake_notify);
                    let _ = tokio::time::timeout(
                        Duration::from_secs(ACCOUNT_GUARD_BUSY_RETRY_SECS),
                        notify.notified(),
                    )
                    .await;
                    continue;
                }
                pending_switch_debounce_until = None;
                let cycle_mode = if periodic_due {
                    GuardCycleMode::FullPeriodic
                } else {
                    GuardCycleMode::TargetedRetryOrStale
                };
                let res = run_guard_cycle(
                    &app_h,
                    &st,
                    cycle_mode,
                    last_periodic_run_at,
                    &mut backoffs,
                )
                .await;
                let is_err = res.is_err();
                if let Ok(ref outcome) = res {
                    if cycle_mode == GuardCycleMode::FullPeriodic
                        || (last_periodic_run_at.is_none() && outcome.covered_all_targets)
                    {
                        last_periodic_run_at = Some(Instant::now());
                    }
                }
                // Sync `last_active_sig` to the post-cycle active nodes so an automatic
                // risk-failover switch (A -> B) NEVER re-triggers a 12s switch debounce that
                // would re-probe B and overwrite the `"switched"` banner on Home.
                let (post_targets, _, _, _) =
                    collect_active_guard_targets(&st, &st.snapshot_config(), Utc::now());
                last_active_sig = active_signature_for_targets(&post_targets);
                let post_active_ids: HashSet<&str> = post_targets
                    .iter()
                    .map(|t| t.active_node.id.as_str())
                    .collect();
                backoffs.prune_inactive(&post_active_ids);
                st.resolve_account_guard_manual_waiters(res.map(|o| o.status));
                let cur_seq = *st.account_guard_round_tx.borrow();
                let _ = st.account_guard_round_tx.send(cur_seq.wrapping_add(1));
                if is_err {
                    // Explicit retry sleep when cycle aborted (e.g. busy/cancelled) so a still-due
                    // periodic/backoff condition can never hot-spin the loop.
                    let retry_wait = Duration::from_secs(ACCOUNT_GUARD_BUSY_RETRY_SECS.min(15));
                    let notify = std::sync::Arc::clone(&st.account_guard_wake_notify);
                    let _ = tokio::time::timeout(retry_wait, notify.notified()).await;
                }
                continue;
            }

            // Compute exact sleep until the next interesting event (debounce deadline,
            // next active inconclusive retry, or periodic interval), guarding against zero-spin.
            let next_retry_at = backoffs.next_inconclusive_retry_at(&active_node_ids, now_inst);
            let next_sleep = compute_guard_loop_next_sleep(
                now_inst,
                interval,
                last_periodic_run_at,
                pending_switch_debounce_until,
                next_retry_at,
                inconclusive_retry_due,
                debounce_waiting,
            );

            let notify = std::sync::Arc::clone(&st.account_guard_wake_notify);
            let _ = tokio::time::timeout(next_sleep, notify.notified()).await;
        }
    });
}

#[tauri::command]
pub fn get_account_guard_status(state: State<'_, AppState>) -> Result<AccountGuardStatusDto, String> {
    Ok(state.snapshot_account_guard_status())
}

/// Immediately trigger a fresh runtime AI account-protection verification round (reusing any
/// in-flight round via `account_guard_manual_waiters` oneshot channel) and return the real
/// outcome or explicit error.
#[tauri::command]
pub async fn run_account_guard_now(
    state: State<'_, AppState>,
) -> Result<AccountGuardStatusDto, String> {
    if state.probe_running.load(Ordering::SeqCst) {
        return Err("当前正在进行批量测速，请先暂停或等待完成后再验净".to_string());
    }
    let cfg = state.snapshot_config();
    if cfg.proxy_mode == ProxyMode::Direct {
        return Err("当前为直连模式，未经过代理节点，无需验净".to_string());
    }
    if !state.adapter.has_live_controller().await {
        return Err("代理核心尚未启动，请先开启代理后再执行验净".to_string());
    }

    let rx = state.register_account_guard_manual_waiter();
    if !state.account_guard_running.load(Ordering::SeqCst) {
        state
            .account_guard_manual_pending
            .store(true, Ordering::SeqCst);
        state.wake_account_guard();
    }

    match tokio::time::timeout(Duration::from_secs(45), rx).await {
        Ok(Ok(result)) => result,
        Ok(Err(_)) => Err("后台验净通道已关闭，请稍后重试".to_string()),
        Err(_) => Err("验净等待超时，后台复核仍在收尾，请稍后刷新查看结果".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap_with_l1_times(times: &[(&str, &str)], top_tested_at: &str) -> ProbeSnapshot {
        let mut s = ProbeSnapshot {
            node_id: "n1".to_string(),
            tested_at: top_tested_at.to_string(),
            ok: true,
            google_clean: Some(true),
            ..Default::default()
        };
        for (k, v) in times {
            s.per_probe_tested_at.insert((*k).to_string(), (*v).to_string());
        }
        s
    }

    #[test]
    fn stale_check_uses_min_required_l1_time_never_top_level_l0_tested_at() {
        let now = DateTime::parse_from_rfc3339("2026-12-03T12:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let required = vec![AccountGuardService::GoogleClean, AccountGuardService::Gemini];

        // Top-level `tested_at` was refreshed 1 minute ago by L0 latency, but Gemini is 2 days old!
        let stale_snap = snap_with_l1_times(
            &[
                ("builtin_google_cn", "2026-12-03T12:25:00Z"),
                ("builtin_unlock_gemini", "2026-12-01T12:00:00Z"),
            ],
            "2026-12-03T12:29:00Z",
        );
        assert!(
            is_l1_snapshot_stale(Some(&stale_snap), &required, 30, now),
            "must treat stale Gemini L1 timestamp as stale even when top-level L0 tested_at is 1m ago"
        );

        // Missing one required service -> always stale.
        let missing_claude = vec![
            AccountGuardService::GoogleClean,
            AccountGuardService::Gemini,
            AccountGuardService::Claude,
        ];
        let fresh_two = snap_with_l1_times(
            &[
                ("builtin_google_cn", "2026-12-03T12:25:00Z"),
                ("builtin_unlock_gemini", "2026-12-03T12:26:00Z"),
            ],
            "2026-12-03T12:29:00Z",
        );
        assert!(
            is_l1_snapshot_stale(Some(&fresh_two), &missing_claude, 30, now),
            "missing Claude L1 record must be treated as stale"
        );
        assert!(
            !is_l1_snapshot_stale(Some(&fresh_two), &required, 30, now),
            "both required L1 probes within 5 minutes must be fresh"
        );
    }

    #[test]
    fn aggregate_overall_guard_state_prioritizes_worst_target() {
        let protected = AccountGuardTargetStatusDto {
            target_kind: "primary_group".to_string(),
            group_id: Some("g1".to_string()),
            group_name: Some("主组".to_string()),
            node_id: Some("n1".to_string()),
            node_name: Some("TW01".to_string()),
            state: "protected".to_string(),
            exit_country: Some("TW".to_string()),
            ip_risk_level: Some("clean".to_string()),
            checked_services: vec!["google_clean".to_string()],
            failed_services: Vec::new(),
            reasons: Vec::new(),
            checked_at: None,
            last_switched_from: None,
            last_switched_to: None,
            closed_connections: 0,
        };
        let mut alert = protected.clone();
        alert.target_kind = "independent_group".to_string();
        alert.group_id = Some("g2".to_string());
        alert.state = "risk_alert".to_string();

        assert_eq!(
            aggregate_overall_guard_state(true, false, &[protected.clone(), alert]),
            "risk_alert"
        );
        assert_eq!(
            aggregate_overall_guard_state(true, false, &[protected]),
            "protected"
        );
        assert_eq!(aggregate_overall_guard_state(false, false, &[]), "disabled");
        assert_eq!(aggregate_overall_guard_state(true, true, &[]), "checking");
    }

    #[test]
    fn backoff_tracker_escalates_inconclusive_and_clears_on_recovery() {
        let mut tracker = GuardBackoffTracker::default();
        let t0 = Instant::now();
        assert_eq!(tracker.record_inconclusive("n1", t0), Duration::from_secs(120));
        assert!(tracker.is_node_in_inconclusive_backoff("n1", t0 + Duration::from_secs(60)));
        assert_eq!(tracker.record_inconclusive("n1", t0), Duration::from_secs(300));
        assert_eq!(tracker.record_inconclusive("n1", t0), Duration::from_secs(600));
        assert_eq!(tracker.record_inconclusive("n1", t0), Duration::from_secs(600));
        tracker.clear_node("n1");
        assert!(!tracker.is_node_in_inconclusive_backoff("n1", t0));
    }

    #[test]
    fn evaluate_fresh_snapshot_risk_catches_ai_and_proxy_risk_flags() {
        let mut snap = ProbeSnapshot {
            node_id: "n1".to_string(),
            ok: true,
            google_clean: Some(true),
            ip_risk_level: Some("clean".to_string()),
            ..Default::default()
        };
        snap.unlocked_sites.insert("gemini".to_string(), true);
        snap.unlocked_sites.insert("claude".to_string(), false);
        let req = vec![
            AccountGuardService::GoogleClean,
            AccountGuardService::Gemini,
            AccountGuardService::Claude,
        ];
        let reasons = evaluate_fresh_snapshot_risk(&snap, &req).expect("claude false must fail");
        assert!(reasons.iter().any(|r| r.contains("Claude")));

        snap.unlocked_sites.insert("claude".to_string(), true);
        assert!(evaluate_fresh_snapshot_risk(&snap, &req).is_none());

        snap.ip_risk_level = Some("proxy_risk".to_string());
        let risk = evaluate_fresh_snapshot_risk(&snap, &req).expect("proxy_risk must fail");
        assert!(risk.iter().any(|r| r.contains("高危代理")));
    }

    #[test]
    fn pick_stale_dirty_recheck_prioritizes_fast_stale_nodes_and_skips_fresh_dirty() {
        let now = Utc::now();
        let old_ts = (now - chrono::Duration::minutes(45)).to_rfc3339();
        let fresh_ts = (now - chrono::Duration::minutes(5)).to_rfc3339();

        let mk_node = |id: &str| ProxyNode {
            id: id.to_string(),
            name: id.to_string(),
            enabled: true,
            ..Default::default()
        };
        let nodes = vec![mk_node("n-fast-stale"), mk_node("n-slow-stale"), mk_node("n-fast-fresh"), mk_node("n-clean")];
        let group = MultiGroup {
            id: "g1".to_string(),
            name: "TW".to_string(),
            member_node_ids: nodes.iter().map(|n| n.id.clone()).collect(),
            ..Default::default()
        };
        let req = vec![AccountGuardService::GoogleClean, AccountGuardService::Gemini];

        let mut snaps = HashMap::new();
        let mut s_fast_stale = ProbeSnapshot {
            node_id: "n-fast-stale".to_string(),
            up_mbps: Some(38.5),
            google_clean: Some(true),
            ..Default::default()
        };
        s_fast_stale.unlocked_sites.insert("gemini".to_string(), false);
        s_fast_stale.per_probe_tested_at.insert("builtin_unlock_gemini".to_string(), old_ts.clone());
        snaps.insert("n-fast-stale".to_string(), s_fast_stale);

        let mut s_slow_stale = ProbeSnapshot {
            node_id: "n-slow-stale".to_string(),
            up_mbps: Some(3.2),
            google_clean: Some(false),
            ..Default::default()
        };
        s_slow_stale.per_probe_tested_at.insert("builtin_google_cn".to_string(), old_ts);
        snaps.insert("n-slow-stale".to_string(), s_slow_stale);

        let mut s_fast_fresh = ProbeSnapshot {
            node_id: "n-fast-fresh".to_string(),
            up_mbps: Some(60.0),
            google_clean: Some(false),
            ..Default::default()
        };
        s_fast_fresh.per_probe_tested_at.insert("builtin_google_cn".to_string(), fresh_ts);
        snaps.insert("n-fast-fresh".to_string(), s_fast_fresh);

        let mut s_clean = ProbeSnapshot {
            node_id: "n-clean".to_string(),
            up_mbps: Some(50.0),
            google_clean: Some(true),
            ..Default::default()
        };
        s_clean.unlocked_sites.insert("gemini".to_string(), true);
        snaps.insert("n-clean".to_string(), s_clean);

        let picked = pick_stale_dirty_recheck_candidates(
            &group,
            &nodes,
            &snaps,
            &req,
            &HashSet::new(),
            30 * 60,
            now,
            2,
            false,
        );
        let ids: Vec<&str> = picked.iter().map(|n| n.id.as_str()).collect();
        assert_eq!(ids, vec!["n-fast-stale", "n-slow-stale"]);
    }

    #[test]
    fn stale_dirty_recheck_applies_tiered_cooldown_and_repeat_offender_fallback() {
        // 1. Pure tiered cooldown boundary check
        assert_eq!(stale_dirty_recheck_cooldown_secs(0, 1800), Some(1800));
        assert_eq!(stale_dirty_recheck_cooldown_secs(1, 1800), Some(7200));
        assert_eq!(stale_dirty_recheck_cooldown_secs(2, 1800), Some(21600));
        assert_eq!(stale_dirty_recheck_cooldown_secs(3, 1800), None);
        assert_eq!(stale_dirty_recheck_cooldown_secs(5, 1800), None);
        assert_eq!(stale_dirty_recheck_cooldown_secs(1, 9000), Some(9000));

        // 2. Strict 3-pass selector check
        let clean_snap = ProbeSnapshot {
            recent_google_dirty_count: 0,
            ..Default::default()
        };
        let dirty_snap = ProbeSnapshot {
            recent_google_dirty_count: 1,
            ..Default::default()
        };
        assert_eq!(google_home_passes_for_snapshot(None), 2);
        assert_eq!(google_home_passes_for_snapshot(Some(&clean_snap)), 2);
        assert_eq!(google_home_passes_for_snapshot(Some(&dirty_snap)), 3);

        // 3. End-to-end candidate filtering across 0/1/2/3+ dirty counts
        let now = Utc::now();
        let mk_node = |id: &str| ProxyNode {
            id: id.to_string(),
            name: id.to_string(),
            enabled: true,
            ..Default::default()
        };
        let nodes = vec![
            mk_node("n-d1-too-young"),
            mk_node("n-d1-ready"),
            mk_node("n-d2-too-young"),
            mk_node("n-d2-ready"),
            mk_node("n-d3-repeat"),
        ];
        let group = MultiGroup {
            id: "g-tier".to_string(),
            name: "Tiered".to_string(),
            member_node_ids: nodes.iter().map(|n| n.id.clone()).collect(),
            ..Default::default()
        };
        let req = vec![AccountGuardService::GoogleClean];

        let mut snaps = HashMap::new();
        let mk_dirty_snap = |id: &str, count: u32, mins_ago: i64, up: f64| {
            let ts = (now - chrono::Duration::minutes(mins_ago)).to_rfc3339();
            let mut s = ProbeSnapshot {
                node_id: id.to_string(),
                up_mbps: Some(up),
                google_clean: Some(false),
                recent_google_dirty_count: count,
                last_google_dirty_at: Some(ts.clone()),
                ..Default::default()
            };
            s.per_probe_tested_at
                .insert("builtin_google_cn".to_string(), ts);
            s
        };

        // 1 incident: needs >= 120m (90m skipped, 130m eligible)
        snaps.insert("n-d1-too-young".into(), mk_dirty_snap("n-d1-too-young", 1, 90, 90.0));
        snaps.insert("n-d1-ready".into(), mk_dirty_snap("n-d1-ready", 1, 130, 30.0));
        // 2 incidents: needs >= 360m (300m skipped, 370m eligible)
        snaps.insert("n-d2-too-young".into(), mk_dirty_snap("n-d2-too-young", 2, 300, 95.0));
        snaps.insert("n-d2-ready".into(), mk_dirty_snap("n-d2-ready", 2, 370, 50.0));
        // 3 incidents: blocked in normal background cycle even after 12 hours, allowed ONLY in fallback
        snaps.insert("n-d3-repeat".into(), mk_dirty_snap("n-d3-repeat", 3, 720, 120.0));

        let bg_picked = pick_stale_dirty_recheck_candidates(
            &group,
            &nodes,
            &snaps,
            &req,
            &HashSet::new(),
            30 * 60,
            now,
            5,
            false,
        );
        let bg_ids: Vec<&str> = bg_picked.iter().map(|n| n.id.as_str()).collect();
        assert_eq!(
            bg_ids,
            vec!["n-d1-ready", "n-d2-ready"],
            "normal background cycle must respect 2h/6h cooldowns and ban 3+ repeat offenders"
        );

        let fallback_picked = pick_stale_dirty_recheck_candidates(
            &group,
            &nodes,
            &snaps,
            &req,
            &HashSet::new(),
            30 * 60,
            now,
            5,
            true,
        );
        let fb_ids: Vec<&str> = fallback_picked.iter().map(|n| n.id.as_str()).collect();
        assert_eq!(
            fb_ids,
            vec!["n-d1-ready", "n-d2-ready", "n-d3-repeat"],
            "all-dirty fallback may include 3+ repeat offenders strictly behind lower-incident nodes"
        );
    }

    #[test]
    fn orphan_backoff_node_is_ignored_and_pruned_by_active_set() {
        let mut tracker = GuardBackoffTracker::default();
        let t0 = Instant::now();
        assert_eq!(
            tracker.record_inconclusive("n-orphan", t0),
            Duration::from_secs(120)
        );
        assert_eq!(
            tracker.record_inconclusive("n-active", t0 + Duration::from_secs(100)),
            Duration::from_secs(120)
        );

        let active: HashSet<&str> = ["n-active"].into_iter().collect();

        // At t0 + 125s, `n-orphan` is past its 120s deadline, but it is NOT in `active_node_ids`.
        let t_check = t0 + Duration::from_secs(125);
        assert!(
            !tracker.has_due_inconclusive_retry(&active, t_check),
            "expired orphan backoff node must never wake the guard loop"
        );
        assert_eq!(
            tracker.next_inconclusive_retry_at(&active, t_check),
            Some(t0 + Duration::from_secs(220))
        );

        // Pruning removes only inactive entries while keeping active backoff intact.
        tracker.prune_inactive(&active);
        assert!(!tracker.inconclusive_counts.contains_key("n-orphan"));
        assert!(!tracker.inconclusive_until.contains_key("n-orphan"));
        assert!(tracker.inconclusive_counts.contains_key("n-active"));
        assert!(tracker.inconclusive_until.contains_key("n-active"));
    }

    #[test]
    fn inconclusive_backoff_wakes_on_120_300_600_schedule_and_clears_on_clean() {
        let mut tracker = GuardBackoffTracker::default();
        let active: HashSet<&str> = ["n1"].into_iter().collect();
        let t0 = Instant::now();

        // Tier 1: 120s
        assert_eq!(tracker.record_inconclusive("n1", t0), Duration::from_secs(120));
        assert!(!tracker.has_due_inconclusive_retry(&active, t0 + Duration::from_secs(119)));
        assert_eq!(
            tracker.next_inconclusive_retry_at(&active, t0 + Duration::from_secs(119)),
            Some(t0 + Duration::from_secs(120))
        );
        assert!(tracker.has_due_inconclusive_retry(&active, t0 + Duration::from_secs(120)));
        assert_eq!(
            tracker.next_inconclusive_retry_at(&active, t0 + Duration::from_secs(120)),
            None
        );

        // Tier 2: 300s
        let t1 = t0 + Duration::from_secs(120);
        assert_eq!(tracker.record_inconclusive("n1", t1), Duration::from_secs(300));
        assert!(!tracker.has_due_inconclusive_retry(&active, t1 + Duration::from_secs(299)));
        assert_eq!(
            tracker.next_inconclusive_retry_at(&active, t1 + Duration::from_secs(299)),
            Some(t1 + Duration::from_secs(300))
        );
        assert!(tracker.has_due_inconclusive_retry(&active, t1 + Duration::from_secs(300)));

        // Tier 3: 600s
        let t2 = t1 + Duration::from_secs(300);
        assert_eq!(tracker.record_inconclusive("n1", t2), Duration::from_secs(600));
        assert!(!tracker.has_due_inconclusive_retry(&active, t2 + Duration::from_secs(599)));
        assert_eq!(
            tracker.next_inconclusive_retry_at(&active, t2 + Duration::from_secs(599)),
            Some(t2 + Duration::from_secs(600))
        );
        assert!(tracker.has_due_inconclusive_retry(&active, t2 + Duration::from_secs(600)));

        // Clean recovery clears both deadline and escalation counter back to 120s.
        let t3 = t2 + Duration::from_secs(600);
        tracker.clear_node("n1");
        assert!(!tracker.has_due_inconclusive_retry(&active, t3));
        assert_eq!(tracker.next_inconclusive_retry_at(&active, t3), None);
        assert_eq!(tracker.record_inconclusive("n1", t3), Duration::from_secs(120));
    }

    #[test]
    fn guard_loop_next_sleep_never_zero_spins_when_debounce_delays_due_retry() {
        let t0 = Instant::now();
        let interval = Duration::from_secs(600);

        // Debounce almost expiring (50ms left) while an inconclusive retry is already due ->
        // must enforce >= 1s floor and NEVER return Duration::ZERO.
        let sleep_short_debounce = compute_guard_loop_next_sleep(
            t0,
            interval,
            Some(t0),
            Some(t0 + Duration::from_millis(50)),
            None,
            true,
            true,
        );
        assert!(
            sleep_short_debounce >= Duration::from_secs(1),
            "expected >= 1s floor when debounce delays a due retry, got {sleep_short_debounce:?}"
        );

        // Longer debounce (8s left) with due retry preserves exact 8s sleep.
        let sleep_long_debounce = compute_guard_loop_next_sleep(
            t0,
            interval,
            Some(t0),
            Some(t0 + Duration::from_secs(8)),
            None,
            true,
            true,
        );
        assert_eq!(sleep_long_debounce, Duration::from_secs(8));

        // No debounce, upcoming retry in 12s while periodic interval has 500s left -> wakes at 12s.
        let sleep_retry_aligned = compute_guard_loop_next_sleep(
            t0,
            interval,
            Some(t0),
            None,
            Some(t0 + Duration::from_secs(12)),
            false,
            false,
        );
        assert_eq!(sleep_retry_aligned, Duration::from_secs(12));
    }

    #[test]
    fn targeted_retry_mode_probes_only_due_independent_group_without_probing_healthy_primary() {
        let now_utc = DateTime::parse_from_rfc3339("2026-12-05T03:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let t0 = Instant::now();
        let required = vec![AccountGuardService::GoogleClean, AccountGuardService::Gemini];

        let mk_node = |id: &str, name: &str| ProxyNode {
            id: id.to_string(),
            name: name.to_string(),
            enabled: true,
            ..Default::default()
        };

        let targets = vec![
            GuardTargetSpec {
                target_kind: "primary_group",
                group: Some(MultiGroup {
                    id: "g-primary".to_string(),
                    name: "主力组".to_string(),
                    ..Default::default()
                }),
                active_node: mk_node("n-primary", "TW-Primary"),
                active_node_id_in_db: Some("n-primary".to_string()),
                required_services: required.clone(),
                prewarm_candidates: Vec::new(),
            },
            GuardTargetSpec {
                target_kind: "independent_group",
                group: Some(MultiGroup {
                    id: "g-indep-due".to_string(),
                    name: "独立组A".to_string(),
                    independent_routing: true,
                    ..Default::default()
                }),
                active_node: mk_node("n-indep-due", "JP-Due"),
                active_node_id_in_db: Some("n-indep-due".to_string()),
                required_services: required.clone(),
                prewarm_candidates: Vec::new(),
            },
            GuardTargetSpec {
                target_kind: "independent_group",
                group: Some(MultiGroup {
                    id: "g-indep-cooling".to_string(),
                    name: "独立组B".to_string(),
                    independent_routing: true,
                    ..Default::default()
                }),
                active_node: mk_node("n-indep-cooling", "SG-Cooling"),
                active_node_id_in_db: Some("n-indep-cooling".to_string()),
                required_services: required.clone(),
                prewarm_candidates: Vec::new(),
            },
        ];

        // All three have fresh L1 snapshots (< 30m old).
        let mut snaps = HashMap::new();
        for nid in ["n-primary", "n-indep-due", "n-indep-cooling"] {
            let mut s = snap_with_l1_times(
                &[
                    ("builtin_google_cn", "2026-12-05T02:55:00Z"),
                    ("builtin_unlock_gemini", "2026-12-05T02:55:00Z"),
                ],
                "2026-12-05T02:55:00Z",
            );
            s.node_id = nid.to_string();
            snaps.insert(nid.to_string(), s);
        }

        let mut backoffs = GuardBackoffTracker::default();
        // `n-indep-due` entered 120s backoff at t0; `n-indep-cooling` entered 120s backoff at t0 + 60s.
        backoffs.record_inconclusive("n-indep-due", t0);
        backoffs.record_inconclusive("n-indep-cooling", t0 + Duration::from_secs(60));

        let t_due = t0 + Duration::from_secs(120);

        // Targeted retry at t0 + 120s selects ONLY `n-indep-due` (index 1);
        // healthy fresh primary (index 0) and still-cooling sibling (index 2) are NOT probed.
        assert_eq!(
            select_target_indices_for_guard_cycle(
                GuardCycleMode::TargetedRetryOrStale,
                &targets,
                &snaps,
                30,
                &backoffs,
                t_due,
                now_utc,
            ),
            vec![1]
        );

        // FullPeriodic probes primary + due sibling while respecting still-cooling index 2.
        assert_eq!(
            select_target_indices_for_guard_cycle(
                GuardCycleMode::FullPeriodic,
                &targets,
                &snaps,
                30,
                &backoffs,
                t_due,
                now_utc,
            ),
            vec![0, 1]
        );

        // Manual mode probes every active target unconditionally.
        assert_eq!(
            select_target_indices_for_guard_cycle(
                GuardCycleMode::Manual,
                &targets,
                &snaps,
                30,
                &backoffs,
                t_due,
                now_utc,
            ),
            vec![0, 1, 2]
        );
    }

    #[test]
    fn pre_switch_fallback_fails_closed_for_dirty_or_24h_flagged_candidates() {
        let services = vec![AccountGuardService::GoogleClean, AccountGuardService::Gemini];

        // 1. Stale snapshot carrying explicit google_clean=false MUST fail closed on lock busy/timeout.
        let mut dirty_snap = ProbeSnapshot::default();
        dirty_snap.google_clean = Some(false);
        let outcome = resolve_pre_switch_fallback_outcome(
            Some(&dirty_snap),
            &services,
            "隔离探针锁忙碌".to_string(),
        );
        assert!(
            matches!(outcome, PreSwitchVerifyOutcome::RiskDetected { .. }),
            "confirmed dirty candidate must never fail-open when live verify cannot run"
        );

        // 2. Stale snapshot whose latest pass looked clean/unknown BUT carries a 24h Google dirty record
        //    MUST also fail closed when live verify cannot confirm cleanliness.
        let mut recent_dirty_snap = ProbeSnapshot::default();
        recent_dirty_snap.google_clean = Some(true);
        recent_dirty_snap.recent_google_dirty_count = 2;
        let outcome_24h = resolve_pre_switch_fallback_outcome(
            Some(&recent_dirty_snap),
            &services,
            "切前验净超时".to_string(),
        );
        assert!(
            matches!(outcome_24h, PreSwitchVerifyOutcome::RiskDetected { ref reasons } if reasons.iter().any(|r| r.contains("24h"))),
            "candidate with 24h confirmed dirty hits must never fail-open without live verification"
        );

        // 3. Truly clean/unknown candidate with zero 24h dirty hits keeps fail-open emergency behavior.
        let mut clean_snap = ProbeSnapshot::default();
        clean_snap.google_clean = Some(true);
        clean_snap.recent_google_dirty_count = 0;
        let outcome_clean = resolve_pre_switch_fallback_outcome(
            Some(&clean_snap),
            &services,
            "预算不足放行".to_string(),
        );
        assert!(matches!(outcome_clean, PreSwitchVerifyOutcome::Inconclusive { .. }));

        // 4. Fresh-snapshot 0ms fast path MUST reject chronic 24h dirty repeaters (>=3 hits),
        //    force live re-verify (None) on 1-2 hits, and only 0ms-allow 0-hit clean nodes.
        let now_utc = DateTime::parse_from_rfc3339("2026-12-05T03:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let mut fresh_chronic = snap_with_l1_times(
            &[
                ("builtin_google_cn", "2026-12-05T02:55:00Z"),
                ("builtin_unlock_gemini", "2026-12-05T02:55:00Z"),
            ],
            "2026-12-05T02:55:00Z",
        );
        fresh_chronic.recent_google_dirty_count = 3;
        assert!(matches!(
            evaluate_pre_switch_fresh_snapshot(Some(&fresh_chronic), &services, 30, now_utc),
            Some(PreSwitchVerifyOutcome::RiskDetected { .. })
        ));

        fresh_chronic.recent_google_dirty_count = 1;
        assert!(
            evaluate_pre_switch_fresh_snapshot(Some(&fresh_chronic), &services, 30, now_utc)
                .is_none(),
            "candidate with 1-2 24h dirty hits must bypass 0ms fast path and require live 3-pass check"
        );

        fresh_chronic.recent_google_dirty_count = 0;
        assert!(matches!(
            evaluate_pre_switch_fresh_snapshot(Some(&fresh_chronic), &services, 30, now_utc),
            Some(PreSwitchVerifyOutcome::Clean)
        ));
    }
}
