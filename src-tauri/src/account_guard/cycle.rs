use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use catcloud_core::models::{
    AccountGuardConfig, FallbackPolicy, MultiGroup, MultiGroupMode, MultiGroupState,
    ProbeDefinition, ProbeSnapshot, ProxyMode, ProxyNode, RouteTargetMode,
};
use catcloud_core::preaccel::DEFAULT_DOMESTIC_204_FALLBACK;
use catcloud_core::probe::account_guard::{
    AccountGuardNodeCheckReport, AccountGuardService, AccountGuardVerdict,
};
use catcloud_core::strategy::health_pool::{
    NodeHealthPool, RuntimeDualHealth, WatchdogDecisionEvent,
};
use chrono::{DateTime, Utc};
use tauri::{AppHandle, Emitter};

use crate::commands::{
    self, AccountGuardEventDto, AccountGuardStatusDto, AccountGuardTargetStatusDto, AppState,
    EVENT_STRATEGY_SWITCH,
};

use super::policy::{
    GuardBackoffTracker, GuardCycleMode, GuardCycleOutcome, GuardTargetSpec,
    aggregate_overall_guard_state, build_target_status_from_verdict, compute_next_check_remaining,
    evaluate_fresh_snapshot_risk, evaluate_pre_switch_fresh_snapshot,
    google_home_passes_for_snapshot, pick_stale_dirty_recheck_candidates, push_recent_event,
    push_unique_service, report_indicates_channel_l1_stall, select_pool_sweep_candidates,
    select_target_indices_for_guard_cycle, state_severity,
};
use super::probe_exec::{
    CancelSlotGuard, emit_guard_status, is_high_throughput_busy, persist_confirmed_reports,
    probe_nodes_batch_locked,
};
use super::{
    ACCOUNT_GUARD_ANTI_PINGPONG_MIN_SECS, ACCOUNT_GUARD_CONSECUTIVE_INCONCLUSIVE_SWITCH_THRESHOLD,
    ACCOUNT_GUARD_DIRTY_RECHECK_MIN_AGE_SECS, ACCOUNT_GUARD_FAILOVER_TOTAL_BUDGET_SECS,
    ACCOUNT_GUARD_FULL_POOL_SWEEP_MAX, ACCOUNT_GUARD_INCONCLUSIVE_BACKOFFS_SECS,
    ACCOUNT_GUARD_MAX_FAILOVER_CANDIDATES, ACCOUNT_GUARD_MAX_FAILOVER_SCAN_TOTAL,
    ACCOUNT_GUARD_PER_REQ_TIMEOUT_SECS, PreSwitchVerifyOutcome,
};

const ACCOUNT_GUARD_NON_OUTAGE_POOL_FRESH_SECS: u64 = 120;
const ACCOUNT_GUARD_DOMESTIC_204_TIMEOUT: Duration = Duration::from_secs(3);

/// Verify fast local evidence that the host is NOT experiencing a full internet outage before
/// escalating an active node's consecutive L1 `Inconclusive` timeouts to `watchdog`:
/// 1. At least one other node in the same probe batch succeeded on L0 (`builtin_latency` ok) or
///    returned a conclusive L1 verdict (`Clean` / `RiskDetected`); OR
/// 2. At least one other enabled member of the same multi-group recorded `FullHealthy` inside
///    `NodeHealthPool` within the last 120 seconds.
pub(super) fn has_non_outage_evidence_from_batch_or_pool(
    group: &MultiGroup,
    active_node_id: &str,
    all_nodes: &[ProxyNode],
    reports: &HashMap<String, AccountGuardNodeCheckReport>,
    health_pool: &NodeHealthPool,
    now_inst: Instant,
) -> bool {
    let other_batch_passed = reports.iter().any(|(nid, rep)| {
        if nid == active_node_id {
            return false;
        }
        let l1_passed = matches!(
            rep.verdict,
            AccountGuardVerdict::Clean { .. } | AccountGuardVerdict::RiskDetected { .. }
        );
        let l0_passed = rep
            .records
            .iter()
            .any(|r| r.probe_id == "builtin_latency" && r.ok);
        l1_passed || l0_passed
    });
    if other_batch_passed {
        return true;
    }

    let fresh_window = Duration::from_secs(ACCOUNT_GUARD_NON_OUTAGE_POOL_FRESH_SECS);
    all_nodes.iter().any(|n| {
        if !n.enabled
            || n.id == active_node_id
            || !commands::is_valid_group_member(group, &n.id, all_nodes)
        {
            return false;
        }
        health_pool.get(&n.id).is_some_and(|entry| {
            entry.last_health == Some(RuntimeDualHealth::FullHealthy)
                && entry
                    .last_probed_at
                    .is_some_and(|ts| now_inst.saturating_duration_since(ts) <= fresh_window)
        })
    })
}

/// Direct (`no_proxy`) domestic 204 connectivity probe (`DEFAULT_DOMESTIC_204_FALLBACK`), covered
/// by main-core `DIRECT` rules so TUN never hijacks it into a blackholed overseas proxy.
pub(super) async fn probe_domestic_direct_connectivity(url: &str, timeout: Duration) -> bool {
    let Ok(client) = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(timeout)
        .timeout(timeout)
        .build()
    else {
        return false;
    };
    match tokio::time::timeout(timeout, client.get(url).send()).await {
        Ok(Ok(resp)) => matches!(resp.status().as_u16(), 200 | 204),
        _ => false,
    }
}

fn verdict_covers_required_services(
    verdict: &AccountGuardVerdict,
    required_services: &[AccountGuardService],
) -> bool {
    if required_services.is_empty() {
        return false;
    }
    let checked_services = match verdict {
        AccountGuardVerdict::Clean {
            checked_services, ..
        }
        | AccountGuardVerdict::RiskDetected {
            checked_services, ..
        }
        | AccountGuardVerdict::Inconclusive {
            checked_services, ..
        } => checked_services,
    };
    required_services
        .iter()
        .all(|svc| checked_services.iter().any(|cs| cs == svc.as_str()))
}

/// Detect when the current probe batch already tested `>= 2` other standby members of `group`
/// covering ALL of `required_services`, ALL of them suffered a channel-level L1 stall on
/// `required_services`, and ZERO standbys passed on `required_services` (including `Clean`,
/// `RiskDetected`, or partial single-provider timeouts whose core services passed). This avoids:
/// 1. False L1 blackhole failovers during group-wide / upstream / target-site L1 timeout spikes;
/// 2. False suppression of a genuine active-node blackhole when standbys only had an unrelated
///    partial single-provider timeout or cross-group probe report missing `required_services`;
/// 3. Bypassing widespread suppression when a cross-group standby was only probed for a subset of
///    services and returned `Clean` without ever testing `required_services`.
pub(super) fn batch_shows_widespread_group_l1_timeout(
    group: &MultiGroup,
    active_node_id: &str,
    all_nodes: &[ProxyNode],
    reports: &HashMap<String, AccountGuardNodeCheckReport>,
    required_services: &[AccountGuardService],
) -> Option<usize> {
    if required_services.is_empty() {
        return None;
    }
    let mut other_channel_stalled = 0usize;
    let mut other_passed_on_target = 0usize;
    for (nid, rep) in reports {
        if nid == active_node_id || !commands::is_valid_group_member(group, nid, all_nodes) {
            continue;
        }
        if !verdict_covers_required_services(&rep.verdict, required_services) {
            continue;
        }
        if report_indicates_channel_l1_stall(Some(rep), required_services) {
            other_channel_stalled += 1;
        } else {
            other_passed_on_target += 1;
        }
    }
    if other_channel_stalled >= 2 && other_passed_on_target == 0 {
        Some(other_channel_stalled)
    } else {
        None
    }
}

/// Detect when a group batch provides strong evidence that the shared **global** domestic
/// pre-acceleration domain (`CompiledDialerBinding::GlobalPreAccel`) is degraded even when a
/// mixed-provider/intermittent group did not hit 100% unanimous standby failure (`other_passed == 0`).
///
/// Strictly decoupled from single-exit L1 exemption (`batch_shows_widespread_group_l1_timeout`):
/// - Does NOT exempt single-exit L1 stall counting or alter failover scoring;
/// - Requires the active node itself to route through `GlobalPreAccel` (never `Direct` or
///   `AffinityPreAccel`);
/// - Counts ONLY valid standbys in `group` that also route through `GlobalPreAccel`, deduplicated
///   by physical exit endpoint `(server, port)` (when duplicate aliases share one endpoint, any
///   passing alias wins so aliases never inflate fault counts);
/// - Triggers read-only domestic pre-acceleration diagnostics ONLY when
///   `stalled_global_others >= 2 && stalled_global_others >= passed_global_others`
///   (e.g. 2 stalled / 0 passed or 2 stalled / 1 passed triggers; 1 stalled / 1 passed does NOT).
pub(super) fn batch_suggests_global_preaccel_l1_suspect(
    group: &MultiGroup,
    active_node: &ProxyNode,
    all_nodes: &[ProxyNode],
    all_groups: &[MultiGroup],
    topology: &catcloud_core::core_adapter::config_compiler::CompiledRoutingTopology,
    reports: &HashMap<String, AccountGuardNodeCheckReport>,
    required_services: &[AccountGuardService],
) -> Option<(usize, usize)> {
    if required_services.is_empty() {
        return None;
    }
    let node_by_id: HashMap<&str, &ProxyNode> =
        all_nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    if !crate::watchdog::node_uses_global_domestic_preaccel(
        active_node,
        &node_by_id,
        topology,
        all_groups,
    ) {
        return None;
    }
    let active_endpoint = (
        active_node.server.trim().to_ascii_lowercase(),
        active_node.port,
    );
    // Deduplicate standbys by physical exit endpoint `(server, port)` (falling back to node id if
    // server is empty); `true` means passed, `false` means channel-level L1 stall. If two aliases
    // share the same physical exit and one passed, keep `passed = true`.
    let mut endpoint_passed: HashMap<String, bool> = HashMap::new();
    for (nid, rep) in reports {
        if nid == &active_node.id || !commands::is_valid_group_member(group, nid, all_nodes) {
            continue;
        }
        if !verdict_covers_required_services(&rep.verdict, required_services) {
            continue;
        }
        let Some(&cand) = node_by_id.get(nid.as_str()) else {
            continue;
        };
        if !crate::watchdog::node_uses_global_domestic_preaccel(
            cand,
            &node_by_id,
            topology,
            all_groups,
        ) {
            continue;
        }
        let host = cand.server.trim().to_ascii_lowercase();
        if !host.is_empty() && cand.port > 0 && (host.clone(), cand.port) == active_endpoint {
            continue;
        }
        let dedup_key = if !host.is_empty() && cand.port > 0 {
            format!("{host}:{}", cand.port)
        } else {
            cand.id.clone()
        };
        let is_stalled = report_indicates_channel_l1_stall(Some(rep), required_services);
        endpoint_passed
            .entry(dedup_key)
            .and_modify(|passed| {
                if !is_stalled {
                    *passed = true;
                }
            })
            .or_insert(!is_stalled);
    }
    let stalled_global_others = endpoint_passed.values().filter(|&&passed| !passed).count();
    let passed_global_others = endpoint_passed.values().filter(|&&passed| passed).count();
    if stalled_global_others >= 2 && stalled_global_others >= passed_global_others {
        Some((stalled_global_others, passed_global_others))
    } else {
        None
    }
}

/// Escalate a widespread group-wide channel-level L1 timeout (active + `>= 2` standbys all
/// stalled on `required_services`) to domestic pre-acceleration diagnostics when the active node
/// actually routes through global domestic pre-acceleration with `>= 2` enabled relays.
/// Rate-limited to at most once per `account_guard` cycle so multi-group hits never spam wakeups.
pub(super) fn should_escalate_widespread_l1_timeout_to_preaccel(
    cfg: &catcloud_core::models::AppConfig,
    last_known_degraded_direct: bool,
    enabled_relay_count: usize,
    active_uses_preaccel: bool,
    already_notified_this_cycle: bool,
) -> bool {
    !already_notified_this_cycle
        && cfg.preaccel.enabled
        && cfg.preaccel.auto_failover
        && cfg.proxy_mode != ProxyMode::Direct
        && !last_known_degraded_direct
        && enabled_relay_count >= 2
        && active_uses_preaccel
}

fn maybe_notify_preaccel_on_widespread_l1_timeout(
    st: &AppState,
    cfg: &catcloud_core::models::AppConfig,
    target: &GuardTargetSpec,
    all_nodes: &[ProxyNode],
    notified_this_cycle: &mut bool,
) -> bool {
    if *notified_this_cycle
        || !cfg.preaccel.enabled
        || !cfg.preaccel.auto_failover
        || cfg.proxy_mode == ProxyMode::Direct
        || st.chain_runtime.last_known_degraded_direct()
    {
        return false;
    }
    let (enabled_relay_count, all_groups) = st
        .storage
        .lock()
        .ok()
        .map(|db| {
            let relays = db
                .list_preaccel_relays(true)
                .unwrap_or_default()
                .into_iter()
                .filter(|r| r.enabled && !r.server.trim().is_empty() && r.port > 0)
                .count();
            let groups = db.list_multi_groups().unwrap_or_default();
            (relays, groups)
        })
        .unwrap_or((0, Vec::new()));
    let (_, topology) = st.routing_snapshot();
    let node_by_id: HashMap<&str, &ProxyNode> =
        all_nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let active_uses_preaccel = crate::watchdog::node_uses_global_domestic_preaccel(
        &target.active_node,
        &node_by_id,
        &topology,
        &all_groups,
    );
    if !should_escalate_widespread_l1_timeout_to_preaccel(
        cfg,
        false,
        enabled_relay_count,
        active_uses_preaccel,
        *notified_this_cycle,
    ) {
        return false;
    }
    let active_relay_hint = st
        .chain_runtime
        .live_preaccel_relay_guidance(Duration::from_secs(180))
        .and_then(|g| g.active_relay_name);
    st.request_preaccel_suspect_e2e_check();
    st.request_active_relay_throughput_audit(active_relay_hint, false);
    *notified_this_cycle = true;
    true
}

/// Returns true ONLY when `report` contains actual probe records covering ALL of
/// `required_services` and EVERY required service failed with a transport/channel-level timeout
/// (never matching missing reports, partial successes, HTTP 5xx, or confirmed risk verdicts).
pub(super) fn report_indicates_all_required_channel_timeout(
    report: Option<&AccountGuardNodeCheckReport>,
    required_services: &[AccountGuardService],
) -> bool {
    if required_services.is_empty() {
        return false;
    }
    let Some(rep) = report else {
        return false;
    };
    if !matches!(rep.verdict, AccountGuardVerdict::Inconclusive { .. }) {
        return false;
    }
    if !report_indicates_channel_l1_stall(Some(rep), required_services) {
        return false;
    }
    required_services.iter().all(|svc| {
        let probe_id = svc.probe_id();
        rep.records.iter().any(|rec| {
            if rec.probe_id != probe_id || rec.ok {
                return false;
            }
            if *svc == AccountGuardService::GoogleClean && rec.google_clean == Some(true) {
                return false;
            }
            let lower = rec.detail.as_deref().unwrap_or("").to_ascii_lowercase();
            // Reject upstream HTTP 5xx / server_error / explicit HTTP status / auth walls:
            // corroborated 1st-round acceleration only fires on pure transport/channel timeouts.
            !lower.contains("http_server_error")
                && !lower.contains("server_error")
                && !lower.contains("status=")
                && !lower.contains("auth_or_consent_wall(")
        })
    })
}

/// Returns true when at least one valid, distinct standby member in `group` was probed in the
/// SAME `reports` batch covering ALL of `required_services` and positively passed without a
/// channel-level stall (`Clean` or `RiskDetected`, never `Inconclusive` / missing).
pub(super) fn batch_has_positive_standby_l1_control(
    group: &MultiGroup,
    active_node_id: &str,
    all_nodes: &[ProxyNode],
    reports: &HashMap<String, AccountGuardNodeCheckReport>,
    required_services: &[AccountGuardService],
) -> bool {
    if required_services.is_empty() {
        return false;
    }
    for (nid, rep) in reports {
        if nid == active_node_id || !commands::is_valid_group_member(group, nid, all_nodes) {
            continue;
        }
        if !verdict_covers_required_services(&rep.verdict, required_services) {
            continue;
        }
        if matches!(
            rep.verdict,
            AccountGuardVerdict::Clean { .. } | AccountGuardVerdict::RiskDetected { .. }
        ) {
            return true;
        }
    }
    false
}

/// When an active node in a `StickyBest` / `ConditionalPool` group hits `>= 3` consecutive
/// channel-level L1 `Inconclusive` timeouts outside its 15-minute alert throttle window (OR hits
/// 1 full all-service channel timeout corroborated by a recent same-version 1st-strike silent drop
/// AND a positive in-batch standby control), run the group-wide L1 timeout guard and 3-way
/// anti-full-outage check before waking `watchdog` via `push_l1_stall_alert`.
#[allow(clippy::too_many_arguments)]
async fn maybe_emit_l1_stall_alert_for_group(
    st: &AppState,
    cfg: &catcloud_core::models::AppConfig,
    target: &GuardTargetSpec,
    target_label: &str,
    active_display_name: &str,
    all_nodes: &[ProxyNode],
    reports: &HashMap<String, AccountGuardNodeCheckReport>,
    backoffs: &mut GuardBackoffTracker,
    cycle_start_version: crate::commands::TopologyVersion,
    probe_started_at: Instant,
    allow_silent_drop_corroboration: bool,
    notified_preaccel_this_cycle: &mut bool,
) {
    let Some(ref group) = target.group else {
        return;
    };
    if group.state == MultiGroupState::CircuitOpen
        || !matches!(
            group.mode,
            MultiGroupMode::StickyBest | MultiGroupMode::ConditionalPool
        )
    {
        return;
    }
    let active_id = target.active_node.id.as_str();
    let scope_id = group.id.as_str();
    let alert_now = Instant::now();
    let stall_count = backoffs.l1_stall_count_for_scope(scope_id, active_id);
    let corroborated_by_silent_drop = allow_silent_drop_corroboration
        && stall_count >= 1
        && st.is_routing_version(cycle_start_version)
        && st.has_recent_silent_drop_first_strike(
            scope_id,
            active_id,
            cycle_start_version,
            probe_started_at,
            Duration::from_secs(600),
        )
        && report_indicates_all_required_channel_timeout(
            reports.get(active_id),
            &target.required_services,
        )
        && batch_has_positive_standby_l1_control(
            group,
            active_id,
            all_nodes,
            reports,
            &target.required_services,
        );
    let min_stall_rounds = if corroborated_by_silent_drop {
        1
    } else {
        ACCOUNT_GUARD_CONSECUTIVE_INCONCLUSIVE_SWITCH_THRESHOLD
    };
    if !backoffs.can_emit_l1_stall_alert_for_scope_with_min(
        scope_id,
        active_id,
        min_stall_rounds,
        alert_now,
    ) {
        return;
    }

    if let Some(other_total) = batch_shows_widespread_group_l1_timeout(
        group,
        active_id,
        all_nodes,
        reports,
        &target.required_services,
    ) {
        let escalated = maybe_notify_preaccel_on_widespread_l1_timeout(
            st,
            cfg,
            target,
            all_nodes,
            notified_preaccel_this_cycle,
        );
        let suffix = if escalated {
            "，已联动触发国内提速中转复核"
        } else {
            ""
        };
        st.log_app_event(
            "info",
            "保号守卫",
            &format!(
                "{target_label}现役节点「{active_display_name}」虽连续 {stall_count} 轮保号验净超时，但同批 {other_total} 个备用节点在必需服务上同样通道级超时未确认（疑似上游/目标站点共性抖动），暂不触发 L1 黑洞切离{suffix}"
            ),
        );
        return;
    }

    let health_pool = st.snapshot_node_health_pool();
    let host_online = has_non_outage_evidence_from_batch_or_pool(
        group,
        active_id,
        all_nodes,
        reports,
        &health_pool,
        alert_now,
    ) || probe_domestic_direct_connectivity(
        DEFAULT_DOMESTIC_204_FALLBACK,
        ACCOUNT_GUARD_DOMESTIC_204_TIMEOUT,
    )
    .await;

    if !host_online {
        st.log_app_event(
            "info",
            "保号守卫",
            &format!(
                "{target_label}现役节点「{active_display_name}」已连续 {stall_count} 轮保号验净超时，但反全网断网校验未通过（疑似本机外网中断），暂不触发 L1 黑洞切离"
            ),
        );
        return;
    }

    if corroborated_by_silent_drop && !st.is_routing_version(cycle_start_version) {
        return;
    }
    backoffs.mark_l1_stall_alert_emitted_for_scope(scope_id, active_id, Instant::now());
    if corroborated_by_silent_drop {
        st.clear_silent_drop_first_strike(scope_id, active_id);
    }
    st.push_l1_stall_alert(&group.id, active_id);
    let reason_log = if corroborated_by_silent_drop {
        format!(
            "{target_label}现役节点「{active_display_name}」近期刚出现静默断流且本轮保号全必需服务通道级超时（本机外网正常），交叉印证提前通知自动切优巡检验净热备安全切离"
        )
    } else {
        format!(
            "{target_label}现役节点「{active_display_name}」已连续 {stall_count} 轮保号慢握手超时且本机外网正常，已通知自动切优巡检验净热备安全切离"
        )
    };
    st.log_app_event("warning", "保号守卫", &reason_log);
}

/// Resolve the exact `AccountGuardService` set required for a multi-group:
/// - The primary group (`is_primary == true`) always guards the full global `protected_services`
///   union with `group.hard_gates`.
/// - Non-primary `independent_routing` groups only guard services explicitly declared in their
///   `hard_gates` or matched by their `match_rules` (intersected with enabled global
///   `protected_services`), so dedicated regional independent groups with no AI gates/rules
///   (e.g., a Bolivia-only standalone browser group) do not spam irrelevant Gemini geo warnings.
pub(super) fn resolve_group_required_account_guard_services(
    is_primary: bool,
    group: &MultiGroup,
    protected_services: &[String],
) -> Vec<AccountGuardService> {
    if is_primary {
        return AccountGuardService::collect_from_tokens_and_gates(
            protected_services,
            &group.hard_gates,
        );
    }

    let enabled_global: HashSet<AccountGuardService> = if protected_services.is_empty() {
        [
            AccountGuardService::GoogleClean,
            AccountGuardService::Gemini,
            AccountGuardService::Claude,
            AccountGuardService::ChatGpt,
        ]
        .into_iter()
        .collect()
    } else {
        let mut s: HashSet<AccountGuardService> = protected_services
            .iter()
            .filter_map(|t| AccountGuardService::from_token(t))
            .collect();
        if s.is_empty() {
            s.extend([
                AccountGuardService::GoogleClean,
                AccountGuardService::Gemini,
                AccountGuardService::Claude,
                AccountGuardService::ChatGpt,
            ]);
        } else {
            s.insert(AccountGuardService::GoogleClean);
        }
        s
    };

    let mut selected: HashSet<AccountGuardService> = HashSet::new();
    for gate in &group.hard_gates {
        let lower = gate.to_ascii_lowercase();
        if lower.contains("google_clean") {
            selected.insert(AccountGuardService::GoogleClean);
        }
        if lower.contains("gemini") || lower.contains("ai_studio") || lower.contains("google_ai") {
            selected.insert(AccountGuardService::Gemini);
        }
        if lower.contains("claude") || lower.contains("anthropic") {
            selected.insert(AccountGuardService::Claude);
        }
        if lower.contains("chatgpt") || lower.contains("openai") || lower.contains("codex") {
            selected.insert(AccountGuardService::ChatGpt);
        }
        if lower.contains("windsurf") || lower.contains("devin") || lower.contains("codeium") {
            selected.insert(AccountGuardService::Windsurf);
        }
    }

    let mut has_opaque_or_process_rule = false;
    for rule in &group.match_rules {
        let trimmed = rule.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        let rule_type = lower.split(',').next().unwrap_or("").trim();
        if matches!(
            rule_type,
            "process-name"
                | "process-name-regex"
                | "process-path"
                | "process-path-regex"
                | "rule-set"
                | "geosite"
                | "and"
                | "or"
                | "not"
                | "sub-rule"
                | "match"
        ) {
            has_opaque_or_process_rule = true;
        }
        if lower.contains("gemini.google.com")
            || lower.contains("generativelanguage.googleapis.com")
            || lower.contains("aistudio.google.com")
            || lower.contains("antigravity.google")
            || lower.contains("cloudcode-pa.googleapis.com")
            || lower.contains("aicode.googleapis.com")
            || lower.contains("aiplatform.googleapis.com")
            || lower.contains("ai.google.dev")
            || lower.contains("makersuite.google.com")
            || lower.contains("deepmind.")
            || lower.contains("googleapis.com")
        {
            if enabled_global.contains(&AccountGuardService::Gemini) {
                selected.insert(AccountGuardService::Gemini);
            }
            if enabled_global.contains(&AccountGuardService::GoogleClean) {
                selected.insert(AccountGuardService::GoogleClean);
            }
        }
        if lower.contains("google.com")
            || lower.contains("gstatic.com")
            || lower.contains("googleusercontent.com")
            || lower.contains("accounts.google.com")
        {
            if enabled_global.contains(&AccountGuardService::GoogleClean) {
                selected.insert(AccountGuardService::GoogleClean);
            }
        }
        if lower.contains("anthropic.com")
            || lower.contains("claude.ai")
            || lower.contains("claude.com")
            || lower.contains("clau.de")
            || lower.contains("claudeusercontent.com")
        {
            if enabled_global.contains(&AccountGuardService::Claude) {
                selected.insert(AccountGuardService::Claude);
            }
        }
        if lower.contains("openai.com")
            || lower.contains("chatgpt.com")
            || lower.contains("oaistatic.com")
            || lower.contains("oaiusercontent.com")
        {
            if enabled_global.contains(&AccountGuardService::ChatGpt) {
                selected.insert(AccountGuardService::ChatGpt);
            }
        }
        if lower.contains("windsurf.com")
            || lower.contains("codeium.com")
            || lower.contains("devin.ai")
            || lower.contains("cognition.ai")
            || lower.contains("exafunction.com")
        {
            if enabled_global.contains(&AccountGuardService::Windsurf) {
                selected.insert(AccountGuardService::Windsurf);
            }
        }
    }

    if selected.is_empty() {
        if has_opaque_or_process_rule {
            return AccountGuardService::collect_from_tokens_and_gates(
                protected_services,
                &group.hard_gates,
            );
        }
        return Vec::new();
    }
    let canonical = [
        AccountGuardService::GoogleClean,
        AccountGuardService::Gemini,
        AccountGuardService::Claude,
        AccountGuardService::ChatGpt,
        AccountGuardService::Windsurf,
    ];
    canonical.into_iter().filter(|s| selected.contains(s)).collect()
}

pub(super) fn collect_active_guard_targets(
    st: &AppState,
    cfg: &catcloud_core::models::AppConfig,
    now_utc: DateTime<Utc>,
    mode: GuardCycleMode,
) -> (Vec<GuardTargetSpec>, Vec<ProxyNode>, HashMap<String, ProbeSnapshot>, Vec<ProbeDefinition>) {
    let health_pool = st.snapshot_node_health_pool();
    let now_inst = Instant::now();
    let guard_cfg = &cfg.account_guard;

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
    let subs = db.list_subscriptions().unwrap_or_default();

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
        let (effective_nodes, _) =
            commands::effective_nodes_for_group_selection(g, &nodes, &subs, &groups, now_utc);
        let required_services = resolve_group_required_account_guard_services(
            is_primary,
            g,
            &guard_cfg.protected_services,
        );
        if required_services.is_empty() {
            continue;
        }
        let cooldowns = st.active_recently_switched_out_for_group(&g.id, now_inst);
        let ranked_ids = commands::pick_group_candidates_with_cooldown_and_runtime(
            g,
            &effective_nodes,
            &snaps,
            Some(&active_node.id),
            &cooldowns,
            Some(&health_pool),
            now_inst,
            ACCOUNT_GUARD_FULL_POOL_SWEEP_MAX.saturating_add(4),
        );
        let prewarm_candidates = select_pool_sweep_candidates(
            g,
            &effective_nodes,
            &snaps,
            &required_services,
            &active_node.id,
            &ranked_ids,
            mode,
            guard_cfg.prewarm_backup_count,
            guard_cfg.stale_snapshot_min,
            now_utc,
        );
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
pub(super) async fn reconcile_live_group_active_nodes(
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
                    match db.upsert_multi_group_checked_with_backfill_scope(
                        &stored_group,
                        Some(&HashSet::new()),
                    ) {
                        Ok(()) => {
                            db_synced = true;
                        }
                        Err(err) => {
                            tracing::warn!(
                                group_id = %group.id,
                                group_name = %compiled_group_name,
                                live_node_id = %live_node.id,
                                error = %err,
                                "保号守卫同步实时内核出口未通过链式安全校验或写库失败，已跳过落盘"
                            );
                        }
                    }
                }
            }
        }
        if !db_synced {
            continue;
        }

        let old_name = crate::watchdog::disambiguate_node_display_name_with_map(
            &target.active_node.id,
            all_nodes,
            Some(&compiled_name_map),
        );
        let live_display_name = crate::watchdog::disambiguate_node_display_name_with_map(
            &live_node.id,
            all_nodes,
            Some(&compiled_name_map),
        );
        target.active_node = live_node.clone();
        target.active_node_id_in_db = Some(live_node.id.clone());
        group.active_node_id = Some(live_node.id.clone());
        target.prewarm_candidates.retain(|p| p.id != live_node.id);
        st.record_group_manual_selection(&group.id, &live_node.id);
        st.clear_group_auto_switch_into(&group.id);
        reconciled_any = true;
        st.log_app_event(
            "info",
            "保号守卫",
            &format!(
                "分组「{compiled_group_name}」实时内核出口「{live_display_name}」与库内记录「{old_name}」不一致，已自动校准并对准真实出口验净"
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum InRoundBackupReportAction {
    AcceptClean,
    NeedReprobeForMissingServices,
    SkipRisk,
    SkipInconclusive,
}

/// Classify a previously computed in-round `AccountGuardNodeCheckReport` when evaluating a backup
/// candidate (both normal unflagged backups and stale-dirty rescue candidates) for a group
/// requiring `required_services`. A `Clean` verdict may ONLY be reused when every service in
/// `required_services` was actually verified in `checked_services`; otherwise the caller MUST fall
/// through to probe the candidate for the full required service set.
pub(super) fn classify_in_round_backup_report(
    verdict: &AccountGuardVerdict,
    required_services: &[AccountGuardService],
) -> InRoundBackupReportAction {
    match verdict {
        AccountGuardVerdict::Clean {
            checked_services, ..
        } => {
            let covered_all_required = required_services
                .iter()
                .all(|svc| checked_services.iter().any(|cs| cs == svc.as_str()));
            if covered_all_required {
                InRoundBackupReportAction::AcceptClean
            } else {
                InRoundBackupReportAction::NeedReprobeForMissingServices
            }
        }
        AccountGuardVerdict::RiskDetected { .. } => InRoundBackupReportAction::SkipRisk,
        AccountGuardVerdict::Inconclusive { .. } => InRoundBackupReportAction::SkipInconclusive,
    }
}

fn build_active_node_changed_target_status(
    st: &AppState,
    target: &GuardTargetSpec,
    group: &MultiGroup,
    all_nodes: &[ProxyNode],
    compiled_name_map: &HashMap<String, String>,
    fallback_display_name: &str,
) -> (String, AccountGuardTargetStatusDto) {
    let latest_node_id = st
        .storage
        .lock()
        .ok()
        .and_then(|db| db.get_multi_group(&group.id).ok().flatten())
        .and_then(|g| g.active_node_id)
        .filter(|id| !id.trim().is_empty())
        .unwrap_or_else(|| target.active_node.id.clone());
    let latest_display_name = if latest_node_id == target.active_node.id {
        fallback_display_name.to_string()
    } else {
        crate::watchdog::disambiguate_node_display_name_with_map(
            &latest_node_id,
            all_nodes,
            Some(compiled_name_map),
        )
    };
    let dto = AccountGuardTargetStatusDto {
        target_kind: target.target_kind.to_string(),
        group_id: Some(group.id.clone()),
        group_name: Some(group.name.clone()),
        node_id: Some(latest_node_id.clone()),
        node_name: Some(latest_display_name),
        state: "inconclusive".to_string(),
        exit_country: None,
        ip_risk_level: None,
        checked_services: Vec::new(),
        failed_services: Vec::new(),
        reasons: vec!["复核期间已手动切换节点，待下一轮验净".to_string()],
        checked_at: Some(Utc::now().to_rfc3339()),
        last_switched_from: None,
        last_switched_to: None,
        closed_connections: 0,
    };
    (latest_node_id, dto)
}

fn format_target_label_for_summary(pt: &AccountGuardTargetStatusDto) -> String {
    if let Some(gname) = pt.group_name.as_deref().filter(|s| !s.is_empty()) {
        format!("分组「{gname}」")
    } else if pt.group_id.is_some()
        || pt.target_kind == "primary_group"
        || pt.target_kind == "independent_group"
    {
        "多选组".to_string()
    } else {
        "单节点模式".to_string()
    }
}

fn resolve_post_cycle_summary(
    had_unsettled_risk_alert: bool,
    had_pending_recheck_summary: bool,
    expected_target_count: usize,
    target_statuses: &[AccountGuardTargetStatusDto],
    prev_targets: &[AccountGuardTargetStatusDto],
    cycle_risk_summary: Option<&str>,
    cycle_emitted_switch_summary: bool,
    cycle_emitted_pending_summary: bool,
) -> (Option<String>, bool, bool) {
    if expected_target_count == 0 {
        return (None, had_unsettled_risk_alert, had_pending_recheck_summary);
    }

    // 1. Active risk ALWAYS supersedes single-target green / recovery summaries regardless of
    //    iteration order (whether red ran before green or green ran before cache-red).
    if let Some(alert_t) = target_statuses.iter().find(|t| t.state == "risk_alert") {
        let risk_msg = if let Some(explicit) = cycle_risk_summary {
            explicit.to_string()
        } else {
            let label = format_target_label_for_summary(alert_t);
            let display_name = alert_t.node_name.as_deref().unwrap_or("");
            let reasons_joined = if alert_t.reasons.is_empty() {
                "最新缓存快照存在风险".to_string()
            } else {
                alert_t.reasons.join("；")
            };
            format!(
                "{label}当前节点「{display_name}」检出账号风险（{reasons_joined}），请及时切换干净节点"
            )
        };
        return (Some(risk_msg), true, false);
    }

    // 2. Any missing target or non-clean (`inconclusive` / `ACTIVE_NODE_CHANGED`) target preserves
    //    unsettled risk & pending-recheck flags across rounds without falsely declaring cleared.
    let all_targets_clean = target_statuses.len() == expected_target_count
        && target_statuses
            .iter()
            .all(|t| t.state == "protected" || t.state == "switched");
    if !all_targets_clean {
        return (
            None,
            had_unsettled_risk_alert,
            had_pending_recheck_summary || cycle_emitted_pending_summary,
        );
    }

    // 3. Every current target is verified clean this cycle -> settle both flags.
    if cycle_emitted_switch_summary {
        return (None, false, false);
    }
    if had_unsettled_risk_alert {
        let summary = if target_statuses.len() == 1 {
            let pt = &target_statuses[0];
            let target_label = format_target_label_for_summary(pt);
            let display_name = pt.node_name.as_deref().unwrap_or("");
            let prev_same_scope = prev_targets
                .iter()
                .find(|t| t.target_kind == pt.target_kind && t.group_id == pt.group_id);
            match prev_same_scope {
                Some(prev_t) if prev_t.state == "risk_alert" => {
                    match (&prev_t.node_id, &pt.node_id) {
                        (Some(old_id), Some(new_id)) if old_id != new_id => format!(
                            "已切至{target_label}近期已验净节点「{display_name}」，原账号风险警报已解除"
                        ),
                        (Some(old_id), Some(new_id)) if old_id == new_id => format!(
                            "{target_label}节点「{display_name}」最新复核已恢复纯净，原账号风险警报已解除"
                        ),
                        _ => format!(
                            "{target_label}当前节点「{display_name}」已确认纯净，原账号风险警报已解除"
                        ),
                    }
                }
                _ => format!(
                    "{target_label}当前节点「{display_name}」已确认纯净，原账号风险警报已解除"
                ),
            }
        } else {
            "当前全部受保护目标均已恢复纯净，原账号风险警报已解除".to_string()
        };
        return (Some(summary), false, false);
    }
    if had_pending_recheck_summary {
        let summary = if target_statuses.len() == 1 {
            let pt = &target_statuses[0];
            let target_label = format_target_label_for_summary(pt);
            let display_name = pt.node_name.as_deref().unwrap_or("");
            format!("{target_label}当前节点「{display_name}」已验净通过")
        } else {
            "当前全部受保护目标已验净通过".to_string()
        };
        return (Some(summary), false, false);
    }
    (None, false, false)
}

/// Execute one complete runtime account-guard inspection cycle (shared by periodic rounds,
/// targeted retry / stale-snapshot rounds, and manual `run_account_guard_now` calls).
/// Returns `Ok(GuardCycleOutcome)` on completion or `Err(reason)` when skipped/cancelled/failed so
/// callers never mistake an aborted/busy round for a clean pass.
pub(super) async fn run_guard_cycle(
    app: &AppHandle,
    st: &AppState,
    mode: GuardCycleMode,
    last_periodic_run_at: Option<Instant>,
    backoffs: &mut GuardBackoffTracker,
    bypass_busy_active_only: bool,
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
    if !manual && !bypass_busy_active_only && is_high_throughput_busy(st) {
        tracing::debug!("runtime account guard deferred: active high-throughput transfer");
        return Err("deferred_high_throughput".to_string());
    }

    let now_utc = Utc::now();
    let (mut targets, all_nodes, mut all_snaps, probe_defs) =
        collect_active_guard_targets(st, &cfg, now_utc, mode);
    if targets.is_empty() {
        return Err("暂无活跃代理节点可供验净".to_string());
    }
    reconcile_live_group_active_nodes(app, st, &mut targets, &all_nodes).await;

    let active_node_ids_initial: HashSet<&str> = targets
        .iter()
        .map(|t| t.active_node.id.as_str())
        .collect();
    backoffs.prune_inactive(&active_node_ids_initial);
    let active_scopes_initial: HashSet<(&str, &str)> = targets
        .iter()
        .map(|t| {
            let scope = t.group.as_ref().map(|g| g.id.as_str()).unwrap_or("__single__");
            (scope, t.active_node.id.as_str())
        })
        .collect();
    backoffs.prune_inactive_scopes(&active_scopes_initial);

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

    let compiled_name_map_for_log: HashMap<String, String> = st
        .node_proxy_name_map
        .read()
        .map(|m| m.clone())
        .unwrap_or_default();

    st.account_guard_running.store(true, Ordering::SeqCst);

    // Capture the pre-cycle aggregate state BEFORE emitting `"checking"`, so post-cycle alert
    // transitions (`risk_alert -> protected`) accurately update `last_action_summary`.
    let pre_cycle_guard_state = st.snapshot_account_guard_status().state;

    // Emit `checking` status immediately so the home pill provides instant feedback.
    {
        let mut checking_status = st.snapshot_account_guard_status();
        checking_status.enabled = guard_cfg.enabled;
        checking_status.running = true;
        checking_status.state = "checking".to_string();
        if let Some(primary) = targets.first() {
            checking_status.active_node_id = Some(primary.active_node.id.clone());
            checking_status.active_node_name = Some(
                crate::watchdog::disambiguate_node_display_name_with_map(
                    &primary.active_node.id,
                    &all_nodes,
                    Some(&compiled_name_map_for_log),
                ),
            );
        }
        emit_guard_status(app, st, checking_status);
    }

    // Deduplicate nodes across selected targets + prewarm backups, unioning required services.
    // In `TargetedRetryOrStale` mode, healthy fresh sibling targets are skipped completely.
    let mut node_map: HashMap<String, ProxyNode> = HashMap::new();
    let mut svc_union: HashMap<String, Vec<AccountGuardService>> = HashMap::new();
    let mut probed_active_node_ids: HashSet<String> = HashSet::new();
    let mut control_group_needed_indices: Vec<usize> = Vec::new();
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
        if !bypass_busy_active_only {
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
        if let Some(ref group) = target.group {
            let next_stall_round = backoffs
                .l1_stall_count_for_scope(&group.id, &target.active_node.id)
                .saturating_add(1);
            let plan_ver = st.routing_snapshot().0;
            let has_recent_sd = st.has_recent_silent_drop_first_strike(
                &group.id,
                &target.active_node.id,
                plan_ver,
                Instant::now(),
                Duration::from_secs(600),
            );
            if next_stall_round >= ACCOUNT_GUARD_CONSECUTIVE_INCONCLUSIVE_SWITCH_THRESHOLD
                || has_recent_sd
            {
                control_group_needed_indices.push(idx);
            }
        }
    }

    // Ensure any group target approaching the L1-stall failover threshold has at least 2 valid,
    // non-dirty standby members in the same probe batch covering ALL of `target.required_services`
    // (even during `TargetedRetryOrStale` or sustained `bypass_busy_active_only` rounds), so
    // widespread upstream/target timeouts cannot bypass `batch_shows_widespread_group_l1_timeout`.
    if !control_group_needed_indices.is_empty() {
        let (subs_snap, groups_snap) = st
            .storage
            .lock()
            .ok()
            .map(|db| {
                (
                    db.list_subscriptions().unwrap_or_default(),
                    db.list_multi_groups().unwrap_or_default(),
                )
            })
            .unwrap_or_default();
        let ctrl_now_utc = Utc::now();
        for idx in control_group_needed_indices {
            let target = &targets[idx];
            let Some(ref group) = target.group else {
                continue;
            };
            let (effective_nodes, _) = commands::effective_nodes_for_group_selection(
                group,
                &all_nodes,
                &subs_snap,
                &groups_snap,
                ctrl_now_utc,
            );
            let effective_id_set: HashSet<&str> =
                effective_nodes.iter().map(|n| n.id.as_str()).collect();
            let require_google = target
                .required_services
                .contains(&AccountGuardService::GoogleClean);
            let is_clean_ctrl_candidate = |nid: &str| -> bool {
                let snap = all_snaps.get(nid);
                let has_risk = snap.is_some_and(|s| {
                    evaluate_fresh_snapshot_risk(s, &target.required_services).is_some()
                });
                let chronic_dirty =
                    require_google && snap.is_some_and(|s| s.recent_google_dirty_count >= 3);
                !has_risk && !chronic_dirty
            };
            // First check valid standbys already in `node_map`, merging `target.required_services`
            // into up to 2 of them if they were added by another group with a smaller service set.
            let mut in_batch_standbys: Vec<String> = node_map
                .keys()
                .filter(|nid| {
                    *nid != &target.active_node.id
                        && effective_id_set.contains(nid.as_str())
                        && commands::is_valid_group_member(group, nid, &all_nodes)
                        && is_clean_ctrl_candidate(nid)
                })
                .cloned()
                .collect();
            in_batch_standbys.sort();
            let mut covered_standbys = 0usize;
            for nid in &in_batch_standbys {
                let pentry = svc_union.entry(nid.clone()).or_default();
                let already_covered = target
                    .required_services
                    .iter()
                    .all(|s| pentry.contains(s));
                if already_covered {
                    covered_standbys += 1;
                } else if covered_standbys < 2 && !probed_active_node_ids.contains(nid) {
                    for &s in &target.required_services {
                        push_unique_service(pentry, s);
                    }
                    covered_standbys += 1;
                }
            }
            if covered_standbys >= 2 {
                continue;
            }
            let mut candidates: Vec<(bool, &ProxyNode)> = effective_nodes
                .iter()
                .filter(|n| {
                    n.enabled
                        && n.id != target.active_node.id
                        && !node_map.contains_key(&n.id)
                        && commands::is_valid_group_member(group, &n.id, &all_nodes)
                        && is_clean_ctrl_candidate(&n.id)
                })
                .map(|n| (all_snaps.get(&n.id).is_some_and(|s| s.ok), n))
                .collect();
            candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.id.cmp(&b.1.id)));
            for (_, ctrl_node) in candidates {
                if covered_standbys >= 2 {
                    break;
                }
                node_map.insert(ctrl_node.id.clone(), ctrl_node.clone());
                let pentry = svc_union.entry(ctrl_node.id.clone()).or_default();
                for &s in &target.required_services {
                    push_unique_service(pentry, s);
                }
                covered_standbys += 1;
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

    // Snapshot routing topology version and start timestamp before running isolated L1 probes so
    // silent-drop corroboration only pairs prior events observed on the exact same routing/relay generation.
    let cycle_start_version = st.routing_snapshot().0;
    let probe_started_at = Instant::now();

    // Hold `isolated_probe_lock` ONLY while the ephemeral `IsolatedProbeCore` is alive (never
    // across node switching / config reload / circuit-break operations).
    let probe_res = if batch_items.is_empty() {
        Ok(HashMap::new())
    } else {
        // Preempt any low-priority background `pool_maintenance` L2 probe before acquiring
        // `isolated_probe_lock` so manual/periodic account guard checks never get blocked.
        st.cancel_in_flight_pool_maintenance();
        let iso_guard_res = if manual {
            tokio::time::timeout(Duration::from_secs(5), st.isolated_probe_lock.lock())
                .await
                .map_err(|_| "隔离测速通道忙碌，请稍后再试".to_string())
        } else {
            tokio::time::timeout(Duration::from_millis(1500), st.isolated_probe_lock.lock())
                .await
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
    if !reports.is_empty() {
        let updated_ids: Vec<String> = reports.keys().cloned().collect();
        if let Ok(db) = st.storage.lock() {
            if let Ok(fresh_snaps) = db.get_probe_snapshots_batch(&updated_ids, None) {
                all_snaps.extend(fresh_snaps);
            }
        }
    }

    let batch_probed_ids: HashSet<&str> =
        batch_items.iter().map(|(n, _, _)| n.id.as_str()).collect();
    let summary_health_pool = st.snapshot_node_health_pool();
    let summary_now_inst = Instant::now();
    let summary_now_utc = Utc::now();
    let (summary_subs, summary_groups) = st
        .storage
        .lock()
        .ok()
        .map(|db| {
            (
                db.list_subscriptions().unwrap_or_default(),
                db.list_multi_groups().unwrap_or_default(),
            )
        })
        .unwrap_or_default();

    // Log a concise per-group standby sweep summary when background candidate pool checks ran.
    if !bypass_busy_active_only {
        for &idx in &selected_indices {
            let target = &targets[idx];
            let Some(ref group) = target.group else {
                continue;
            };
            let actually_probed_cands: Vec<&ProxyNode> = target
                .prewarm_candidates
                .iter()
                .filter(|c| batch_probed_ids.contains(c.id.as_str()))
                .collect();
            if actually_probed_cands.is_empty() {
                continue;
            }
            let mut clean_n = 0usize;
            let mut risk_n = 0usize;
            let mut inc_n = 0usize;
            let mut risk_names: Vec<String> = Vec::new();
            let mut single_service = Vec::new();
            let mut always_report = manual;
            for cand in &actually_probed_cands {
                match reports.get(&cand.id).map(|r| &r.verdict) {
                    Some(AccountGuardVerdict::Clean { .. }) => clean_n += 1,
                    Some(AccountGuardVerdict::RiskDetected { failed_services, reasons, .. }) => {
                        risk_n += 1;
                        risk_names.push(crate::watchdog::disambiguate_node_display_name_with_map(
                            &cand.id,
                            &all_nodes,
                            Some(&compiled_name_map_for_log),
                        ));
                        if failed_services.len() == 1 && reasons.len() == 1
                            && !targets.iter().any(|active| active.active_node.id == cand.id)
                        {
                            single_service.push((cand.id.clone(), failed_services[0].clone()));
                        } else {
                            always_report = true;
                        }
                    }
                    _ => inc_n += 1,
                }
            }
            let total = actually_probed_cands.len();
            let (eff_nodes_now, _) = commands::effective_nodes_for_group_selection(
                group,
                &all_nodes,
                &summary_subs,
                &summary_groups,
                summary_now_utc,
            );
            let group_cooldowns =
                st.active_recently_switched_out_for_group(&group.id, summary_now_inst);
            let skipped_clean = super::policy::count_fresh_clean_standby_skipped(
                group,
                &eff_nodes_now,
                &all_snaps,
                &target.required_services,
                &target.active_node.id,
                &batch_probed_ids,
                &group_cooldowns,
                Some(&summary_health_pool),
                guard_cfg.stale_snapshot_min,
                summary_now_inst,
                summary_now_utc,
            );
            let scope_label = if skipped_clean > 0 {
                format!("本轮复检 {total} 个，另有 {skipped_clean} 个缓存近期已验绿备用未入本轮")
            } else {
                format!("{total} 个备用")
            };
            if !backoffs.changed_standby_warning(&group.id, single_service, always_report || inc_n > 0) {
                continue;
            }
            if risk_n > 0 {
                st.log_app_event(
                    "warning",
                    "保号守卫",
                    &format!(
                        "分组「{}」后台候选池巡检完成（{scope_label}）：纯净热备 {clean_n}、检出送中/受限 {risk_n}（{}）、待复核 {inc_n}",
                        group.name,
                        risk_names.join("、")
                    ),
                );
            } else if matches!(mode, GuardCycleMode::FullPeriodic | GuardCycleMode::Manual) {
                st.log_app_event(
                    "info",
                    "保号守卫",
                    &format!(
                        "分组「{}」后台候选池巡检完成（{scope_label}）：纯净热备 {clean_n}、待复核 {inc_n}",
                        group.name
                    ),
                );
            }
        }
    }

    // Snapshot active targets that were in inconclusive retry backoff BEFORE clearing backoffs,
    // so an automatic retry returning `Clean` emits a clear `[info]` recovery log line instead of
    // leaving a silent observability gap after an earlier "（120 秒后再试）" entry.
    let recovered_from_inconclusive: HashSet<String> = probed_active_node_ids
        .iter()
        .filter(|nid| backoffs.inconclusive_count(nid) > 0)
        .cloned()
        .collect();

    // Advance tiered retry backoff (120s -> 300s -> 600s) once per actually probed active target
    // node whose verdict is neither `Clean` nor `RiskDetected`, and clear on `Clean` / `RiskDetected`.
    // Per-(scope, node) channel L1 stall streaks are evaluated strictly independently per target
    // below against each target's own `required_services`, so a multi-AI group never masks a
    // single-AI group sharing the same active node.
    let post_probe_now = Instant::now();
    let mut recorded_inconclusive_durs: HashMap<String, Duration> = HashMap::new();
    for nid in &probed_active_node_ids {
        match reports.get(nid).map(|r| &r.verdict) {
            Some(AccountGuardVerdict::Clean { .. })
            | Some(AccountGuardVerdict::RiskDetected { .. }) => {
                backoffs.clear_inconclusive_backoff_only(nid);
            }
            Some(AccountGuardVerdict::Inconclusive { .. }) | None => {
                let dur = backoffs.record_inconclusive_backoff_only(nid, post_probe_now);
                recorded_inconclusive_durs.insert(nid.clone(), dur);
            }
        }
    }

    let mut prev_status = st.snapshot_account_guard_status();
    let mut target_statuses: Vec<AccountGuardTargetStatusDto> = Vec::with_capacity(targets.len());
    let mut final_active_node_ids: Vec<String> = Vec::with_capacity(targets.len());
    let mut final_active_scopes: Vec<(String, String)> = Vec::with_capacity(targets.len());
    let mut last_action_summary: Option<String> = prev_status.last_action_summary.clone();
    let mut last_switched_from: Option<String> = prev_status.last_switched_from.clone();
    let mut last_switched_to: Option<String> = prev_status.last_switched_to.clone();
    let mut total_closed_connections: usize = 0;
    let mut notified_preaccel_this_cycle = false;
    let mut cycle_risk_summary: Option<String> = None;
    let mut cycle_emitted_switch_summary = false;
    let mut cycle_emitted_pending_summary = false;

    for (idx, target) in targets.iter().enumerate() {
        let was_selected = selected_target_set.contains(&idx);
        let scope_id = target
            .group
            .as_ref()
            .map(|g| g.id.as_str())
            .unwrap_or("__single__");
        if !was_selected {
            // Skipped in `TargetedRetryOrStale` or still inside inconclusive backoff: always
            // classify the target strictly from its current active node's latest cached snapshot
            // so BOTH transitions (`risk_alert -> protected` after a manual probe refresh or
            // switching to a clean group, and `protected -> risk_alert` when switching onto a
            // freshly known-dirty node) stay 100% authoritative. Preserve prior switch history
            // metadata when the active node identity and classified state are unchanged.
            final_active_node_ids.push(target.active_node.id.clone());
            final_active_scopes.push((scope_id.to_string(), target.active_node.id.clone()));
            let cached_snap = all_snaps.get(&target.active_node.id);
            let same_identity_prev = prev_status.targets.iter().find(|t| {
                t.target_kind == target.target_kind
                    && t.group_id == target.group.as_ref().map(|g| g.id.clone())
                    && t.node_id.as_deref() == Some(target.active_node.id.as_str())
            });
            let display_name = crate::watchdog::disambiguate_node_display_name_with_map(
                &target.active_node.id,
                &all_nodes,
                Some(&compiled_name_map_for_log),
            );
            let mut recomputed = super::policy::build_target_status_from_cached_snapshot(
                target,
                cached_snap,
                &display_name,
                guard_cfg.stale_snapshot_min,
                Utc::now(),
            );
            if let Some(prev_t) = same_identity_prev {
                if prev_t.state == recomputed.state
                    || (prev_t.state == "switched" && recomputed.state == "protected")
                {
                    recomputed.state = prev_t.state.clone();
                    recomputed.last_switched_from = prev_t.last_switched_from.clone();
                    recomputed.last_switched_to = prev_t.last_switched_to.clone();
                    recomputed.closed_connections = prev_t.closed_connections;
                }
            }
            target_statuses.push(recomputed);
            continue;
        }
        let Some(report) = reports.get(&target.active_node.id) else {
            final_active_node_ids.push(target.active_node.id.clone());
            final_active_scopes.push((scope_id.to_string(), target.active_node.id.clone()));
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
            let active_display_name = crate::watchdog::disambiguate_node_display_name_with_map(
                &target.active_node.id,
                &all_nodes,
                Some(&compiled_name_map_for_log),
            );
            let summary = format!(
                "{target_label}节点「{active_display_name}」本次复核未返回检测结果，暂保留原状态（{} 秒后再试）",
                dur.as_secs()
            );
            last_action_summary = Some(summary.clone());
            st.log_app_event("info", "保号守卫", &summary);
            target_statuses.push(AccountGuardTargetStatusDto {
                target_kind: target.target_kind.to_string(),
                group_id: target.group.as_ref().map(|g| g.id.clone()),
                group_name: target.group.as_ref().map(|g| g.name.clone()),
                node_id: Some(target.active_node.id.clone()),
                node_name: Some(active_display_name.clone()),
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
            let widespread = target.group.as_ref().and_then(|g| {
                batch_shows_widespread_group_l1_timeout(
                    g,
                    &target.active_node.id,
                    &all_nodes,
                    &reports,
                    &target.required_services,
                )
            });
            if let Some(other_total) = widespread {
                let escalated = maybe_notify_preaccel_on_widespread_l1_timeout(
                    st,
                    &cfg,
                    target,
                    &all_nodes,
                    &mut notified_preaccel_this_cycle,
                );
                let suffix = if escalated {
                    "，已联动触发国内提速中转复核"
                } else {
                    ""
                };
                st.log_app_event(
                    "info",
                    "保号守卫",
                    &format!(
                        "{target_label}现役节点「{active_display_name}」未返回检测结果，且同批 {other_total} 个备用节点在必需服务上同样通道级超时未确认（疑似上游/目标站点共性抖动），暂不累计 L1 黑洞计数{suffix}"
                    ),
                );
            } else {
                let (_, suspect_topology) = st.routing_snapshot();
                if let Some((stalled_n, passed_n)) = target.group.as_ref().and_then(|g| {
                    batch_suggests_global_preaccel_l1_suspect(
                        g,
                        &target.active_node,
                        &all_nodes,
                        &summary_groups,
                        &suspect_topology,
                        &reports,
                        &target.required_services,
                    )
                }) {
                    if maybe_notify_preaccel_on_widespread_l1_timeout(
                        st,
                        &cfg,
                        target,
                        &all_nodes,
                        &mut notified_preaccel_this_cycle,
                    ) {
                        st.log_app_event(
                            "info",
                            "保号守卫",
                            &format!(
                                "{target_label}现役提速节点「{active_display_name}」未返回结果，且同批全局提速备用中已有 {stalled_n} 个不同出口通道级超时（通过 {passed_n} 个），已联动触发国内中转只读复核"
                            ),
                        );
                    }
                }
                backoffs.record_l1_stall_round_for_scope(scope_id, &target.active_node.id);
                maybe_emit_l1_stall_alert_for_group(
                    st,
                    &cfg,
                    target,
                    &target_label,
                    &active_display_name,
                    &all_nodes,
                    &reports,
                    backoffs,
                    cycle_start_version,
                    probe_started_at,
                    false,
                    &mut notified_preaccel_this_cycle,
                )
                .await;
            }
            continue;
        };

        let target_label = target
            .group
            .as_ref()
            .map(|g| format!("分组「{}」", g.name))
            .unwrap_or_else(|| "单节点模式".to_string());
        let active_display_name = crate::watchdog::disambiguate_node_display_name_with_map(
            &target.active_node.id,
            &all_nodes,
            Some(&compiled_name_map_for_log),
        );

        match &report.verdict {
            AccountGuardVerdict::Clean {
                exit_country,
                ip_risk_level,
                ..
            } => {
                backoffs.clear_scope_node(scope_id, &target.active_node.id);
                backoffs.clear_unsettled_risk_log(scope_id);
                if st.is_routing_version(cycle_start_version) {
                    st.clear_silent_drop_first_strike(scope_id, &target.active_node.id);
                }
                final_active_node_ids.push(target.active_node.id.clone());
                final_active_scopes.push((scope_id.to_string(), target.active_node.id.clone()));
                if let Some(ref g) = target.group {
                    backoffs.clear_group_all_dirty(&g.id);
                }
                let mut t_dto = build_target_status_from_verdict(
                    target,
                    &report.verdict,
                    Some("protected"),
                    None,
                    None,
                    0,
                );
                t_dto.node_name = Some(active_display_name.clone());
                target_statuses.push(t_dto);
                let loc = exit_country.as_deref().unwrap_or("--");
                let risk = ip_risk_level.as_deref().unwrap_or("clean");
                if manual {
                    let summary = format!(
                        "{target_label}当前节点「{active_display_name}」验净通过（出口 {loc}，IP 评级 {risk}）"
                    );
                    last_action_summary = Some(summary.clone());
                    push_recent_event(
                        &mut prev_status.recent_events,
                        AccountGuardEventDto {
                            timestamp: Utc::now().to_rfc3339(),
                            kind: "protected".to_string(),
                            target_label,
                            from_node_name: Some(active_display_name.clone()),
                            to_node_name: None,
                            reasons: Vec::new(),
                            closed_connections: 0,
                            summary,
                        },
                    );
                } else if recovered_from_inconclusive.contains(&target.active_node.id) {
                    let summary = format!(
                        "{target_label}节点「{active_display_name}」退避复核已复绿通过（出口 {loc}，IP 评级 {risk}）"
                    );
                    last_action_summary = Some(summary.clone());
                    st.log_app_event("info", "保号守卫", &summary);
                    push_recent_event(
                        &mut prev_status.recent_events,
                        AccountGuardEventDto {
                            timestamp: Utc::now().to_rfc3339(),
                            kind: "protected".to_string(),
                            target_label,
                            from_node_name: Some(active_display_name.clone()),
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
                final_active_scopes.push((scope_id.to_string(), target.active_node.id.clone()));
                let dur = recorded_inconclusive_durs
                    .get(&target.active_node.id)
                    .copied()
                    .unwrap_or_else(|| {
                        Duration::from_secs(ACCOUNT_GUARD_INCONCLUSIVE_BACKOFFS_SECS[0])
                    });
                let mut t_dto = build_target_status_from_verdict(
                    target,
                    &report.verdict,
                    Some("inconclusive"),
                    None,
                    None,
                    0,
                );
                t_dto.node_name = Some(active_display_name.clone());
                target_statuses.push(t_dto);
                let is_channel_stall =
                    report_indicates_channel_l1_stall(Some(report), &target.required_services);
                let reasons_detail = if reasons.is_empty() {
                    String::new()
                } else {
                    format!("：{}", reasons.join("；"))
                };
                let summary = if is_channel_stall {
                    format!(
                        "{target_label}节点「{active_display_name}」本次复核网络超时未确认{reasons_detail}，暂保留原状态（{} 秒后再试）",
                        dur.as_secs()
                    )
                } else {
                    format!(
                        "{target_label}节点「{active_display_name}」本次复核部分服务网络超时未确认{reasons_detail}（通道与其余核心服务已验绿，不触发 L1 黑洞切离，{} 秒后再试）",
                        dur.as_secs()
                    )
                };
                last_action_summary = Some(summary.clone());
                st.log_app_event("info", "保号守卫", &summary);
                push_recent_event(
                    &mut prev_status.recent_events,
                    AccountGuardEventDto {
                        timestamp: Utc::now().to_rfc3339(),
                        kind: "inconclusive".to_string(),
                        target_label: target_label.clone(),
                        from_node_name: Some(active_display_name.clone()),
                        to_node_name: None,
                        reasons: reasons.clone(),
                        closed_connections: 0,
                        summary,
                    },
                );
                if is_channel_stall {
                    let widespread = target.group.as_ref().and_then(|g| {
                        batch_shows_widespread_group_l1_timeout(
                            g,
                            &target.active_node.id,
                            &all_nodes,
                            &reports,
                            &target.required_services,
                        )
                    });
                    if let Some(other_total) = widespread {
                        let escalated = maybe_notify_preaccel_on_widespread_l1_timeout(
                            st,
                            &cfg,
                            target,
                            &all_nodes,
                            &mut notified_preaccel_this_cycle,
                        );
                        let suffix = if escalated {
                            "，已联动触发国内提速中转复核"
                        } else {
                            ""
                        };
                        st.log_app_event(
                            "info",
                            "保号守卫",
                            &format!(
                                "{target_label}现役节点「{active_display_name}」虽在必需服务上超时未确认，但同批 {other_total} 个备用节点同样通道级超时未确认（疑似上游/目标站点共性抖动），暂不累计 L1 黑洞计数{suffix}"
                            ),
                        );
                    } else {
                        let (_, suspect_topology) = st.routing_snapshot();
                        if let Some((stalled_n, passed_n)) = target.group.as_ref().and_then(|g| {
                            batch_suggests_global_preaccel_l1_suspect(
                                g,
                                &target.active_node,
                                &all_nodes,
                                &summary_groups,
                                &suspect_topology,
                                &reports,
                                &target.required_services,
                            )
                        }) {
                            if maybe_notify_preaccel_on_widespread_l1_timeout(
                                st,
                                &cfg,
                                target,
                                &all_nodes,
                                &mut notified_preaccel_this_cycle,
                            ) {
                                st.log_app_event(
                                    "info",
                                    "保号守卫",
                                    &format!(
                                        "{target_label}现役提速节点「{active_display_name}」通道级超时，且同批全局提速备用中已有 {stalled_n} 个不同出口通道级超时（通过 {passed_n} 个），已联动触发国内中转只读复核"
                                    ),
                                );
                            }
                        }
                        backoffs.record_l1_stall_round_for_scope(scope_id, &target.active_node.id);
                        maybe_emit_l1_stall_alert_for_group(
                            st,
                            &cfg,
                            target,
                            &target_label,
                            &active_display_name,
                            &all_nodes,
                            &reports,
                            backoffs,
                            cycle_start_version,
                            probe_started_at,
                            true,
                            &mut notified_preaccel_this_cycle,
                        )
                        .await;
                    }
                } else {
                    backoffs.clear_l1_stall_count_for_scope(scope_id, &target.active_node.id);
                }
            }
            AccountGuardVerdict::RiskDetected {
                reasons,
                failed_services,
                ..
            } => {
                backoffs.clear_scope_node(scope_id, &target.active_node.id);
                let reasons_joined = reasons.join("；");
                let risk_log_fp = format!("{}|{}|{reasons_joined}", target.active_node.id, failed_services.join(","));
                let risk_log_now = Instant::now();
                let suppress_repeat_risk_log = backoffs.is_same_unsettled_risk_log_cooling(
                    scope_id,
                    &risk_log_fp,
                    manual,
                    risk_log_now,
                );
                if !suppress_repeat_risk_log {
                    st.log_app_event(
                        "warning",
                        "保号守卫",
                        &format!(
                            "{target_label}当前节点「{active_display_name}」检测到账号风险（受影响：{}）：{reasons_joined}",
                            if failed_services.is_empty() {
                                "ip_risk".to_string()
                            } else {
                                failed_services.join(", ")
                            }
                        ),
                    );
                }

                // Single-node mode OR auto_switch disabled -> surface clear risk alert without switching.
                let Some(ref group) = target.group else {
                    final_active_node_ids.push(target.active_node.id.clone());
                    final_active_scopes.push((scope_id.to_string(), target.active_node.id.clone()));
                    let summary = format!(
                        "当前单节点「{active_display_name}」已变脏（{reasons_joined}），请立即切至干净节点保护账号"
                    );
                    last_action_summary = Some(summary.clone());
                    cycle_risk_summary = Some(summary.clone());
                    let mut t_dto = build_target_status_from_verdict(
                        target,
                        &report.verdict,
                        Some("risk_alert"),
                        None,
                        None,
                        0,
                    );
                    t_dto.node_name = Some(active_display_name.clone());
                    target_statuses.push(t_dto);
                    push_recent_event(
                        &mut prev_status.recent_events,
                        AccountGuardEventDto {
                            timestamp: Utc::now().to_rfc3339(),
                            kind: "risk_alert".to_string(),
                            target_label,
                            from_node_name: Some(active_display_name.clone()),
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
                    final_active_scopes.push((scope_id.to_string(), target.active_node.id.clone()));
                    let summary = format!(
                        "{target_label}节点「{active_display_name}」已检出异常（{reasons_joined}），当前已关闭自动切离"
                    );
                    last_action_summary = Some(summary.clone());
                    cycle_risk_summary = Some(summary.clone());
                    let mut t_dto = build_target_status_from_verdict(
                        target,
                        &report.verdict,
                        Some("risk_alert"),
                        None,
                        None,
                        0,
                    );
                    t_dto.node_name = Some(active_display_name.clone());
                    target_statuses.push(t_dto);
                    push_recent_event(
                        &mut prev_status.recent_events,
                        AccountGuardEventDto {
                            timestamp: Utc::now().to_rfc3339(),
                            kind: "risk_alert".to_string(),
                            target_label,
                            from_node_name: Some(active_display_name.clone()),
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
                    final_active_scopes.push((scope_id.to_string(), target.active_node.id.clone()));
                    let mut t_dto = build_target_status_from_verdict(
                        target,
                        &report.verdict,
                        Some("risk_alert"),
                        None,
                        None,
                        0,
                    );
                    t_dto.node_name = Some(active_display_name.clone());
                    target_statuses.push(t_dto);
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
                    final_active_scopes.push((scope_id.to_string(), target.active_node.id.clone()));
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
                                cycle_risk_summary = Some(summary.clone());
                                last_switched_from = Some(active_display_name.clone());
                                last_switched_to = Some("REJECT".to_string());
                                st.log_app_event("warning", "保号守卫", &summary);
                                let mut t_dto = build_target_status_from_verdict(
                                    target,
                                    &report.verdict,
                                    Some("risk_alert"),
                                    Some(active_display_name.clone()),
                                    Some("REJECT".to_string()),
                                    closed,
                                );
                                t_dto.node_name = Some(active_display_name.clone());
                                target_statuses.push(t_dto);
                            }
                            Err(err) if err.starts_with("ACTIVE_NODE_CHANGED") => {
                                let (latest_node_id, t_dto) =
                                    build_active_node_changed_target_status(
                                        st,
                                        target,
                                        group,
                                        &all_nodes,
                                        &compiled_name_map_for_log,
                                        &active_display_name,
                                    );
                                if let Some(last) = final_active_node_ids.last_mut() {
                                    *last = latest_node_id.clone();
                                }
                                if let Some(last) = final_active_scopes.last_mut() {
                                    *last = (scope_id.to_string(), latest_node_id);
                                }
                                if last_action_summary == prev_status.last_action_summary {
                                    last_action_summary = Some(format!(
                                        "{target_label}在保号复核期间已手动切换节点，待下一轮验净"
                                    ));
                                    cycle_emitted_pending_summary = true;
                                }
                                st.log_app_event("info", "保号守卫", &format!("{target_label}：{err}"));
                                target_statuses.push(t_dto);
                            }
                            Err(err) => {
                                st.log_app_event(
                                    "error",
                                    "保号守卫",
                                    &format!("{target_label}负载均衡组严格熔断失败：{err}"),
                                );
                                let mut t_dto = build_target_status_from_verdict(
                                    target,
                                    &report.verdict,
                                    Some("risk_alert"),
                                    None,
                                    None,
                                    0,
                                );
                                t_dto.node_name = Some(active_display_name.clone());
                                target_statuses.push(t_dto);
                            }
                        }
                    } else {
                        let summary = format!(
                            "{target_label}（负载均衡组）成员「{active_display_name}」检出账号风险（{reasons_joined}），请到「智能多选组」移出该成员"
                        );
                        last_action_summary = Some(summary.clone());
                        cycle_risk_summary = Some(summary.clone());
                        st.log_app_event("warning", "保号守卫", &summary);
                        let mut t_dto = build_target_status_from_verdict(
                            target,
                            &report.verdict,
                            Some("risk_alert"),
                            None,
                            None,
                            0,
                        );
                        t_dto.node_name = Some(active_display_name.clone());
                        target_statuses.push(t_dto);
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
                let (latest_snaps, failover_nodes) = st
                    .storage
                    .lock()
                    .ok()
                    .map(|db| {
                        let ids: Vec<String> = all_nodes.iter().map(|n| n.id.clone()).collect();
                        let snaps = db
                            .get_probe_snapshots_batch(&ids, group.primary_probe_id.as_deref())
                            .unwrap_or_else(|_| all_snaps.clone());
                        let subs = db.list_subscriptions().unwrap_or_default();
                        let groups_snap = db.list_multi_groups().unwrap_or_default();
                        let (eff, _) = commands::effective_nodes_for_group_selection(
                            group,
                            &all_nodes,
                            &subs,
                            &groups_snap,
                            Utc::now(),
                        );
                        (snaps, eff)
                    })
                    .unwrap_or_else(|| (all_snaps.clone(), all_nodes.clone()));
                let health_pool = st.snapshot_node_health_pool();
                let switch_cooldowns =
                    st.active_recently_switched_out_for_group(&group.id, Instant::now());
                // Request `ACCOUNT_GUARD_MAX_FAILOVER_SCAN_TOTAL + 1` to detect whether the
                // unflagged pool was truncated by the scan cap (never trigger `StrictCircuitBreak`
                // if untested unflagged backups remain beyond the scan cap or in cooldown).
                let mut candidate_ids = commands::pick_strictly_clean_group_candidates_with_runtime(
                    group,
                    &failover_nodes,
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
                    let csnap = latest_snaps.get(cid);
                    // Enforce chronic 24h Google-dirty ban (>=3 hits) BEFORE reusing any in-round
                    // report so multi-group shared prewarm can never bypass it.
                    let is_chronic_dirty_repeater = target
                        .required_services
                        .contains(&AccountGuardService::GoogleClean)
                        && csnap.is_some_and(|s| s.recent_google_dirty_count >= 3);
                    if is_chronic_dirty_repeater {
                        continue;
                    }
                    if let Some(pre_rep) = reports.get(cid) {
                        match classify_in_round_backup_report(
                            &pre_rep.verdict,
                            &target.required_services,
                        ) {
                            InRoundBackupReportAction::AcceptClean => {
                                verified_clean_candidate =
                                    Some((cnode.clone(), Some(pre_rep.verdict.clone())));
                                break;
                            }
                            InRoundBackupReportAction::NeedReprobeForMissingServices => {
                                // Shared node was only probed for a subset of services in another
                                // group -> fall through to probe all required services for this group.
                            }
                            InRoundBackupReportAction::SkipInconclusive => {
                                backup_inconclusive_or_aborted = true;
                                continue;
                            }
                            InRoundBackupReportAction::SkipRisk => {
                                continue;
                            }
                        }
                    }
                    // Strictly honor the same 0 ms fast-path gate as `watchdog` so nodes with any
                    // 24h Google-dirty history (`recent_google_dirty_count > 0`) NEVER bypass live
                    // 3-pass verification, and chronic repeat offenders (`>= 3`) are blocked outright.
                    match evaluate_pre_switch_fresh_snapshot(
                        csnap,
                        &target.required_services,
                        guard_cfg.stale_snapshot_min,
                        Utc::now(),
                    ) {
                        Some(PreSwitchVerifyOutcome::Clean) => {
                            verified_clean_candidate = Some((cnode.clone(), None));
                            break;
                        }
                        Some(PreSwitchVerifyOutcome::RiskDetected { .. }) => {
                            continue;
                        }
                        Some(PreSwitchVerifyOutcome::Inconclusive { .. }) | None => {}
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
                        &failover_nodes,
                        &latest_snaps,
                        &target.required_services,
                        &probed_or_seen_ids,
                        min_dirty_age_secs,
                        Utc::now(),
                        ACCOUNT_GUARD_MAX_FAILOVER_CANDIDATES,
                        true,
                    ) {
                        if let Some(pre_rep) = reports.get(&rescue_node.id) {
                            match classify_in_round_backup_report(
                                &pre_rep.verdict,
                                &target.required_services,
                            ) {
                                InRoundBackupReportAction::AcceptClean => {
                                    verified_clean_candidate =
                                        Some((rescue_node.clone(), Some(pre_rep.verdict.clone())));
                                    break;
                                }
                                InRoundBackupReportAction::NeedReprobeForMissingServices => {
                                    // Shared node was only probed for a subset of services in another
                                    // group -> fall through to `candidates_to_probe` to verify all
                                    // required services for this group.
                                }
                                InRoundBackupReportAction::SkipRisk => {
                                    continue;
                                }
                                InRoundBackupReportAction::SkipInconclusive => {
                                    backup_inconclusive_or_aborted = true;
                                    continue;
                                }
                            }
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
                            st.cancel_in_flight_pool_maintenance();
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
                    let clean_display_name =
                        crate::watchdog::disambiguate_node_display_name_with_map(
                            &clean_node.id,
                            &all_nodes,
                            Some(&compiled_name_map_for_log),
                        );
                    let switch_res = commands::select_group_node_in_place_checked_with_origin_internal(
                        app,
                        st,
                        group.id.clone(),
                        clean_node.id.clone(),
                        Some(guard_cfg.force_close_old_on_risk),
                        Some(active_display_name.clone()),
                        target.active_node_id_in_db.as_deref(),
                        commands::SwitchOriginIntent::AutoFailover,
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
                            backoffs.clear_scope_node(scope_id, &clean_node.id);
                            backoffs.clear_group_all_dirty(&group.id);
                            final_active_node_ids.push(clean_node.id.clone());
                            final_active_scopes.push((scope_id.to_string(), clean_node.id.clone()));
                            total_closed_connections =
                                total_closed_connections.saturating_add(sw.closed_connections);

                            let summary = format!(
                                "已自动保号切离：{target_label}「{active_display_name}」→「{clean_display_name}」（原节点风险：{reasons_joined}，强制断开旧连接 {} 条）",
                                sw.closed_connections
                            );
                            last_action_summary = Some(summary.clone());
                            cycle_emitted_switch_summary = true;
                            last_switched_from = Some(active_display_name.clone());
                            last_switched_to = Some(clean_display_name.clone());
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
                                from_node_name: Some(active_display_name.clone()),
                                to_node_id: Some(clean_node.id.clone()),
                                to_node_name: Some(clean_display_name.clone()),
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
                                    "from_node": active_display_name,
                                    "to_node": clean_display_name,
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
                                Some(active_display_name.clone()),
                                Some(clean_display_name.clone()),
                                sw.closed_connections,
                            );
                            t_dto.node_id = Some(clean_node.id.clone());
                            t_dto.node_name = Some(clean_display_name.clone());
                            t_dto.reasons = reasons.clone();
                            target_statuses.push(t_dto);

                            push_recent_event(
                                &mut prev_status.recent_events,
                                AccountGuardEventDto {
                                    timestamp: Utc::now().to_rfc3339(),
                                    kind: "switched".to_string(),
                                    target_label,
                                    from_node_name: Some(active_display_name.clone()),
                                    to_node_name: Some(clean_display_name.clone()),
                                    reasons: reasons.clone(),
                                    closed_connections: sw.closed_connections,
                                    summary,
                                },
                            );
                        }
                        Err(err) if err.starts_with("ACTIVE_NODE_CHANGED") => {
                            let (latest_node_id, t_dto) = build_active_node_changed_target_status(
                                st,
                                target,
                                group,
                                &all_nodes,
                                &compiled_name_map_for_log,
                                &active_display_name,
                            );
                            final_active_node_ids.push(latest_node_id.clone());
                            final_active_scopes.push((scope_id.to_string(), latest_node_id));
                            if last_action_summary == prev_status.last_action_summary {
                                last_action_summary = Some(format!(
                                    "{target_label}在保号复核期间已手动切换节点，待下一轮验净"
                                ));
                                cycle_emitted_pending_summary = true;
                            }
                            st.log_app_event(
                                "info",
                                "保号守卫",
                                &format!(
                                    "{target_label}在保号复核期间已手动切换节点，放弃覆盖原自动切换"
                                ),
                            );
                            target_statuses.push(t_dto);
                        }
                        Err(err) => {
                            final_active_node_ids.push(target.active_node.id.clone());
                            final_active_scopes
                                .push((scope_id.to_string(), target.active_node.id.clone()));
                            let summary = format!(
                                "{target_label}检出风险但自动切离至「{clean_display_name}」失败：{err}"
                            );
                            last_action_summary = Some(summary.clone());
                            cycle_risk_summary = Some(summary.clone());
                            st.log_app_event("error", "保号守卫", &summary);
                            let mut t_dto = build_target_status_from_verdict(
                                target,
                                &report.verdict,
                                Some("risk_alert"),
                                None,
                                None,
                                0,
                            );
                            t_dto.node_name = Some(active_display_name.clone());
                            target_statuses.push(t_dto);
                        }
                    }
                } else if !backup_inconclusive_or_aborted
                    && group.fallback_policy == FallbackPolicy::StrictCircuitBreak
                {
                    final_active_node_ids.push(target.active_node.id.clone());
                    final_active_scopes.push((scope_id.to_string(), target.active_node.id.clone()));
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
                            cycle_risk_summary = Some(summary.clone());
                            last_switched_from = Some(active_display_name.clone());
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
                                from_node_name: Some(active_display_name.clone()),
                                to_node_id: Some("REJECT".to_string()),
                                to_node_name: Some("REJECT".to_string()),
                                current_probe_summary: reasons_joined.clone(),
                                candidates: Vec::new(),
                                next_recheck_at: None,
                                keep_existing_connections: false,
                            };
                            let _ = st.record_watchdog_decision_event(wd_event, None, None);
                            let mut t_dto = build_target_status_from_verdict(
                                target,
                                &report.verdict,
                                Some("risk_alert"),
                                Some(active_display_name.clone()),
                                Some("REJECT".to_string()),
                                closed,
                            );
                            t_dto.node_name = Some(active_display_name.clone());
                            target_statuses.push(t_dto);
                            push_recent_event(
                                &mut prev_status.recent_events,
                                AccountGuardEventDto {
                                    timestamp: Utc::now().to_rfc3339(),
                                    kind: "circuit_break".to_string(),
                                    target_label,
                                    from_node_name: Some(active_display_name.clone()),
                                    to_node_name: Some("REJECT".to_string()),
                                    reasons: reasons.clone(),
                                    closed_connections: closed,
                                    summary,
                                },
                            );
                        }
                        Err(err) if err.starts_with("ACTIVE_NODE_CHANGED") => {
                            let (latest_node_id, t_dto) = build_active_node_changed_target_status(
                                st,
                                target,
                                group,
                                &all_nodes,
                                &compiled_name_map_for_log,
                                &active_display_name,
                            );
                            if let Some(last) = final_active_node_ids.last_mut() {
                                *last = latest_node_id.clone();
                            }
                            if let Some(last) = final_active_scopes.last_mut() {
                                *last = (scope_id.to_string(), latest_node_id);
                            }
                            if last_action_summary == prev_status.last_action_summary {
                                last_action_summary = Some(format!(
                                    "{target_label}在保号复核期间已手动切换节点，待下一轮验净"
                                ));
                                cycle_emitted_pending_summary = true;
                            }
                            st.log_app_event(
                                "info",
                                "保号守卫",
                                &format!("{target_label}在熔断前已由用户手动切换，跳过 REJECT 熔断"),
                            );
                            target_statuses.push(t_dto);
                        }
                        Err(err) => {
                            st.log_app_event(
                                "error",
                                "保号守卫",
                                &format!("{target_label}严格熔断切至 REJECT 失败：{err}"),
                            );
                            let mut t_dto = build_target_status_from_verdict(
                                target,
                                &report.verdict,
                                Some("risk_alert"),
                                None,
                                None,
                                0,
                            );
                            t_dto.node_name = Some(active_display_name.clone());
                            target_statuses.push(t_dto);
                        }
                    }
                } else {
                    final_active_node_ids.push(target.active_node.id.clone());
                    final_active_scopes.push((scope_id.to_string(), target.active_node.id.clone()));
                    if !backup_inconclusive_or_aborted {
                        backoffs.record_group_all_dirty(&group.id, Instant::now());
                    }
                    let summary = if backup_inconclusive_or_aborted {
                        format!(
                            "{target_label}当前节点「{active_display_name}」检出账号风险（{reasons_joined}），备用复核遇网络抖动暂未确认干净，请及时手动切换干净节点"
                        )
                    } else {
                        format!(
                            "{target_label}当前节点「{active_display_name}」检出账号风险（{reasons_joined}），且组内暂无已验净备用节点，请尽快切换其他干净分组或订阅"
                        )
                    };
                    last_action_summary = Some(summary.clone());
                    cycle_risk_summary = Some(summary.clone());
                    if !suppress_repeat_risk_log {
                        backoffs.record_unsettled_risk_log(scope_id, risk_log_fp.clone(), risk_log_now);
                        st.log_app_event("warning", "保号守卫", &summary);
                    }
                    let mut t_dto = build_target_status_from_verdict(
                        target,
                        &report.verdict,
                        Some("risk_alert"),
                        None,
                        None,
                        0,
                    );
                    t_dto.node_name = Some(active_display_name.clone());
                    target_statuses.push(t_dto);
                    push_recent_event(
                        &mut prev_status.recent_events,
                        AccountGuardEventDto {
                            timestamp: Utc::now().to_rfc3339(),
                            kind: "risk_alert".to_string(),
                            target_label,
                            from_node_name: Some(active_display_name.clone()),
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
    let had_unsettled_risk_alert =
        pre_cycle_guard_state == "risk_alert" || backoffs.has_unsettled_risk_alert();
    let (updated_summary, next_unsettled_risk_alert, next_pending_recheck) =
        resolve_post_cycle_summary(
            had_unsettled_risk_alert,
            backoffs.has_pending_recheck_summary(),
            targets.len(),
            &target_statuses,
            &prev_status.targets,
            cycle_risk_summary.as_deref(),
            cycle_emitted_switch_summary,
            cycle_emitted_pending_summary,
        );
    backoffs.set_unsettled_risk_alert(next_unsettled_risk_alert);
    backoffs.set_pending_recheck_summary(next_pending_recheck);
    if let Some(summary) = updated_summary {
        last_action_summary = Some(summary);
    }
    let interval = Duration::from_secs((guard_cfg.interval_min.clamp(3, 120) as u64) * 60);
    let now_after = Instant::now();
    let final_active_set: HashSet<&str> = final_active_node_ids
        .iter()
        .map(String::as_str)
        .collect();
    backoffs.prune_inactive(&final_active_set);
    let final_active_scope_set: HashSet<(&str, &str)> = final_active_scopes
        .iter()
        .map(|(s, n)| (s.as_str(), n.as_str()))
        .collect();
    backoffs.prune_inactive_scopes(&final_active_scope_set);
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

#[cfg(test)]
mod widespread_escalation_tests {
    use super::*;
    use catcloud_core::models::AppConfig;

    #[test]
    fn widespread_l1_timeout_escalates_only_when_preaccel_active_with_backup_relays() {
        let mut cfg = AppConfig::default();
        cfg.proxy_mode = ProxyMode::Rule;
        cfg.preaccel.enabled = true;
        cfg.preaccel.auto_failover = true;

        assert!(should_escalate_widespread_l1_timeout_to_preaccel(
            &cfg, false, 4, true, false
        ));
        // Already notified in this cycle -> rate-limit to once per cycle.
        assert!(!should_escalate_widespread_l1_timeout_to_preaccel(
            &cfg, false, 4, true, true
        ));
        // Bare-direct overseas node (does NOT use domestic preaccel) -> never falsely wake relays.
        assert!(!should_escalate_widespread_l1_timeout_to_preaccel(
            &cfg, false, 4, false, false
        ));
        // Single domestic relay -> no alternative relay for cross-cloud comparison or failover.
        assert!(!should_escalate_widespread_l1_timeout_to_preaccel(
            &cfg, false, 1, true, false
        ));
        // Already degraded to DIRECT -> do not escalate.
        assert!(!should_escalate_widespread_l1_timeout_to_preaccel(
            &cfg, true, 4, true, false
        ));
        // Direct mode / auto_failover disabled / preaccel disabled -> reject.
        cfg.preaccel.auto_failover = false;
        assert!(!should_escalate_widespread_l1_timeout_to_preaccel(
            &cfg, false, 4, true, false
        ));
        cfg.preaccel.auto_failover = true;
        cfg.preaccel.enabled = false;
        assert!(!should_escalate_widespread_l1_timeout_to_preaccel(
            &cfg, false, 4, true, false
        ));
        cfg.preaccel.enabled = true;
        cfg.proxy_mode = ProxyMode::Direct;
        assert!(!should_escalate_widespread_l1_timeout_to_preaccel(
            &cfg, false, 4, true, false
        ));
    }

    fn make_target_dto(
        target_kind: &str,
        group_id: Option<&str>,
        group_name: Option<&str>,
        node_id: &str,
        node_name: &str,
        state: &str,
    ) -> AccountGuardTargetStatusDto {
        AccountGuardTargetStatusDto {
            target_kind: target_kind.to_string(),
            group_id: group_id.map(str::to_string),
            group_name: group_name.map(str::to_string),
            node_id: Some(node_id.to_string()),
            node_name: Some(node_name.to_string()),
            state: state.to_string(),
            exit_country: None,
            ip_risk_level: None,
            checked_services: Vec::new(),
            failed_services: Vec::new(),
            reasons: Vec::new(),
            checked_at: None,
            last_switched_from: None,
            last_switched_to: None,
            closed_connections: 0,
        }
    }

    #[test]
    fn post_cycle_alert_clear_summary_handles_group_kinds_switched_state_and_incomplete_targets() {
        // 1. Primary group target must be labeled as 分组「...」, never 单节点模式;
        //    missing previous scope must NOT falsely claim a switch.
        let single_group = vec![make_target_dto(
            "primary_group",
            Some("grp-tw"),
            Some("台湾多选组"),
            "n-clean",
            "台湾HiNet",
            "protected",
        )];
        let (msg_no_prev, next_unsettled, _) =
            resolve_post_cycle_summary(true, false, 1, &single_group, &[], None, false, false);
        assert!(!next_unsettled);
        let msg_no_prev = msg_no_prev.expect("should clear when single group is clean");
        assert!(msg_no_prev.contains("分组「台湾多选组」"));
        assert!(!msg_no_prev.contains("单节点模式"));
        assert!(msg_no_prev.contains("当前节点「台湾HiNet」已确认纯净"));

        // 1b. Same group scope with prior `risk_alert` and changed node_id accurately reports switch.
        let prev_same_group_diff_node = vec![make_target_dto(
            "primary_group",
            Some("grp-tw"),
            Some("台湾多选组"),
            "n-dirty",
            "脏节点",
            "risk_alert",
        )];
        let (msg_switched, next_unsettled, _) = resolve_post_cycle_summary(
            true,
            false,
            1,
            &single_group,
            &prev_same_group_diff_node,
            None,
            false,
            false,
        );
        assert!(!next_unsettled);
        assert!(msg_switched
            .unwrap()
            .contains("已切至分组「台湾多选组」近期已验净节点「台湾HiNet」"));

        // 1c. When old red group A leaves scope and only always-green group B remains,
        //     B must use neutral wording rather than claiming B itself "recovered".
        let prev_always_green_b = vec![make_target_dto(
            "primary_group",
            Some("grp-tw"),
            Some("台湾多选组"),
            "n-clean",
            "台湾HiNet",
            "protected",
        )];
        let (msg_neutral, next_unsettled, _) = resolve_post_cycle_summary(
            true,
            false,
            1,
            &single_group,
            &prev_always_green_b,
            None,
            false,
            false,
        );
        assert!(!next_unsettled);
        let msg_neutral = msg_neutral.unwrap();
        assert!(msg_neutral.contains("当前节点「台湾HiNet」已确认纯净"));
        assert!(!msg_neutral.contains("恢复纯净"));

        // 2. Multi-target where one sibling retains historical `switched` while the alerted group
        //    recovers to `protected` must STILL clear the stale alert summary.
        let multi_with_hist_switched = vec![
            make_target_dto(
                "primary_group",
                Some("grp-a"),
                Some("主组"),
                "n-a",
                "节点A",
                "protected",
            ),
            make_target_dto(
                "independent_group",
                Some("grp-b"),
                Some("独立组"),
                "n-b",
                "节点B",
                "switched",
            ),
        ];
        let (msg_multi, next_unsettled, _) = resolve_post_cycle_summary(
            true,
            false,
            2,
            &multi_with_hist_switched,
            &prev_same_group_diff_node,
            None,
            false,
            false,
        );
        assert!(!next_unsettled);
        assert!(msg_multi.unwrap().contains("当前全部受保护目标均已恢复纯净"));

        // 3. Incomplete target_statuses or ANY inconclusive target preserves unsettled state and
        //    must NEVER declare alert cleared.
        let (msg_incomplete, still_unsettled, _) = resolve_post_cycle_summary(
            true,
            false,
            2,
            &single_group,
            &prev_same_group_diff_node,
            None,
            false,
            false,
        );
        assert!(msg_incomplete.is_none());
        assert!(still_unsettled);

        let with_inconclusive = vec![
            make_target_dto(
                "primary_group",
                Some("grp-a"),
                Some("主组"),
                "n-a",
                "节点A",
                "protected",
            ),
            make_target_dto(
                "independent_group",
                Some("grp-b"),
                Some("独立组"),
                "n-b",
                "节点B",
                "inconclusive",
            ),
        ];
        let (msg_inc, still_unsettled, _) = resolve_post_cycle_summary(
            true,
            false,
            2,
            &with_inconclusive,
            &prev_same_group_diff_node,
            None,
            false,
            false,
        );
        assert!(msg_inc.is_none());
        assert!(still_unsettled);

        // 4. Mixed-group same-cycle conflict in BOTH actual target orders (`[green_b, red_a]` and
        //    `[red_a, green_b]`): active risk ALWAYS supersedes B's green summary.
        let mut red_a = make_target_dto(
            "primary_group",
            Some("grp-a"),
            Some("主组A"),
            "n-dirty",
            "送中节点",
            "risk_alert",
        );
        red_a.reasons = vec!["Google 疑似送中（CN）".to_string()];
        let green_b = make_target_dto(
            "independent_group",
            Some("grp-b"),
            Some("独立组B"),
            "n-b",
            "健康节点B",
            "protected",
        );
        let (msg_mixed_green_first, unsettled_after_red, _) = resolve_post_cycle_summary(
            false,
            false,
            2,
            &[green_b.clone(), red_a.clone()],
            &multi_with_hist_switched,
            None,
            false,
            false,
        );
        assert!(unsettled_after_red);
        let msg_mixed_green_first =
            msg_mixed_green_first.expect("cache-red target A must override B's green summary");
        assert!(msg_mixed_green_first.contains("分组「主组A」"));
        assert!(msg_mixed_green_first.contains("检出账号风险"));

        let explicit_a_risk = "分组「主组A」节点「送中节点」已检出异常（Google 疑似送中（CN）），当前已关闭自动切离";
        let (msg_mixed_red_first, unsettled_red_first, _) = resolve_post_cycle_summary(
            false,
            false,
            2,
            &[red_a, green_b.clone()],
            &multi_with_hist_switched,
            Some(explicit_a_risk),
            false,
            false,
        );
        assert!(unsettled_red_first);
        assert_eq!(msg_mixed_red_first.as_deref(), Some(explicit_a_risk));

        // 5. Cross-round mixed-group handoff + manual backoff clear preserves unsettled risk alert:
        let mut tracker = GuardBackoffTracker::default();
        tracker.set_unsettled_risk_alert(unsettled_after_red);
        tracker.clear_backoffs_only();
        assert!(
            tracker.has_unsettled_risk_alert(),
            "manual round backoff reset must preserve unsettled_risk_alert"
        );
        let round2_targets = vec![
            make_target_dto(
                "primary_group",
                Some("grp-a"),
                Some("主组A"),
                "n-a-new",
                "手动新节点A",
                "inconclusive",
            ),
            green_b.clone(),
        ];
        let (msg_r2, unsettled_after_r2, pending_after_r2) = resolve_post_cycle_summary(
            tracker.has_unsettled_risk_alert(),
            false,
            2,
            &round2_targets,
            &multi_with_hist_switched,
            None,
            false,
            true,
        );
        assert!(msg_r2.is_none());
        assert!(unsettled_after_r2);
        assert!(pending_after_r2);

        let round3_targets = vec![
            make_target_dto(
                "primary_group",
                Some("grp-a"),
                Some("主组A"),
                "n-a-new",
                "手动新节点A",
                "protected",
            ),
            green_b,
        ];
        let (msg_r3, unsettled_after_r3, pending_after_r3) = resolve_post_cycle_summary(
            unsettled_after_r2,
            pending_after_r2,
            2,
            &round3_targets,
            &round2_targets,
            None,
            false,
            false,
        );
        assert!(!unsettled_after_r3);
        assert!(!pending_after_r3);
        assert!(msg_r3.unwrap().contains("原账号风险警报已解除"));

        // 6. ACTIVE_NODE_CHANGED with NO prior risk alert emits neutral pass summary next round
        //    (clearing stale "待下一轮验净" without fabricating a prior risk alert).
        let (msg_pending_only, u_p, p_p) = resolve_post_cycle_summary(
            false,
            false,
            1,
            &[make_target_dto(
                "primary_group",
                Some("grp-tw"),
                Some("台湾多选组"),
                "n-clean",
                "台湾HiNet",
                "inconclusive",
            )],
            &single_group,
            None,
            false,
            true,
        );
        assert!(msg_pending_only.is_none());
        assert!(!u_p);
        assert!(p_p);
        let (msg_pending_resolved, u_res, p_res) = resolve_post_cycle_summary(
            u_p,
            p_p,
            1,
            &single_group,
            &single_group,
            None,
            false,
            false,
        );
        assert!(!u_res);
        assert!(!p_res);
        let msg_pending_resolved =
            msg_pending_resolved.expect("pending-recheck summary must clear to neutral pass");
        assert!(msg_pending_resolved.contains("已验净通过"));
        assert!(!msg_pending_resolved.contains("警报已解除"));
    }

    #[test]
    fn v0326_global_preaccel_l1_suspect_dedups_exits_and_isolates_domains() {
        use catcloud_core::core_adapter::config_compiler::{
            CompiledDialerBinding, CompiledRoutingTopology,
        };

        let mk_node = |id: &str, server: &str, port: u16| {
            let mut n = ProxyNode::default();
            n.id = id.to_string();
            n.name = id.to_string();
            n.server = server.to_string();
            n.port = port;
            n.enabled = true;
            n
        };
        let active = mk_node("n-act", "198.51.100.1", 443);
        let g1 = mk_node("n-g1", "198.51.100.2", 443);
        let g1_alias = mk_node("n-g1-dup", "198.51.100.2", 443);
        let g2 = mk_node("n-g2", "198.51.100.3", 443);
        let g3 = mk_node("n-g3", "198.51.100.4", 443);
        let direct = mk_node("n-dir", "198.51.100.5", 443);
        let aff = mk_node("n-aff", "198.51.100.6", 443);
        let all_nodes = vec![
            active.clone(),
            g1.clone(),
            g1_alias.clone(),
            g2.clone(),
            g3.clone(),
            direct.clone(),
            aff.clone(),
        ];
        let mut group = MultiGroup::default();
        group.id = "grp-global".to_string();
        group.name = "Global Group".to_string();
        group.member_node_ids = all_nodes.iter().map(|n| n.id.clone()).collect();
        let all_groups = vec![group.clone()];

        let mut topo = CompiledRoutingTopology::default();
        for id in ["n-act", "n-g1", "n-g1-dup", "n-g2", "n-g3"] {
            topo.bindings
                .insert(id.to_string(), CompiledDialerBinding::GlobalPreAccel);
        }
        topo.bindings
            .insert("n-dir".to_string(), CompiledDialerBinding::Direct);
        topo.bindings.insert(
            "n-aff".to_string(),
            CompiledDialerBinding::AffinityPreAccel("aff-grp".to_string()),
        );

        let req_svcs = vec![AccountGuardService::Gemini, AccountGuardService::Claude];
        let mk_rep = |stalled: bool| AccountGuardNodeCheckReport {
            node_id: String::new(),
            verdict: if stalled {
                AccountGuardVerdict::Inconclusive {
                    checked_services: vec!["gemini".into(), "claude".into()],
                    reasons: vec!["gemini: timeout".into(), "claude: timeout".into()],
                    exit_country: None,
                    ip_risk_level: None,
                    checked_at: "2026-12-21T00:00:00Z".into(),
                }
            } else {
                AccountGuardVerdict::Clean {
                    exit_country: Some("TW".into()),
                    ip_risk_level: Some("clean".into()),
                    checked_services: vec!["gemini".into(), "claude".into()],
                    checked_at: "2026-12-21T00:00:00Z".into(),
                }
            },
            records: Vec::new(),
        };

        // 1. 2 stalled distinct GlobalPreAccel exits + 1 passed GlobalPreAccel exit -> triggers
        //    read-only suspect signal, while strict `batch_shows_widespread_group_l1_timeout` stays None!
        let mut reports = HashMap::new();
        reports.insert("n-g1".into(), mk_rep(true));
        reports.insert("n-g2".into(), mk_rep(true));
        reports.insert("n-g3".into(), mk_rep(false));
        assert_eq!(
            batch_shows_widespread_group_l1_timeout(
                &group,
                &active.id,
                &all_nodes,
                &reports,
                &req_svcs,
            ),
            None,
            "strict single-exit exemption must remain unchanged when any standby passed"
        );
        assert_eq!(
            batch_suggests_global_preaccel_l1_suspect(
                &group,
                &active,
                &all_nodes,
                &all_groups,
                &topo,
                &reports,
                &req_svcs,
            ),
            Some((2, 1))
        );

        // 2. Duplicate aliases sharing one physical exit (`n-g1` + `n-g1-dup`) count as only 1 exit.
        let mut alias_reports = HashMap::new();
        alias_reports.insert("n-g1".into(), mk_rep(true));
        alias_reports.insert("n-g1-dup".into(), mk_rep(true));
        alias_reports.insert("n-dir".into(), mk_rep(true));
        alias_reports.insert("n-aff".into(), mk_rep(true));
        assert_eq!(
            batch_suggests_global_preaccel_l1_suspect(
                &group,
                &active,
                &all_nodes,
                &all_groups,
                &topo,
                &alias_reports,
                &req_svcs,
            ),
            None,
            "duplicate aliases, Direct, and AffinityPreAccel standbys must NOT inflate GlobalPreAccel count"
        );

        // 3. 1 stalled + 1 passed -> must NOT trigger.
        let mut one_each = HashMap::new();
        one_each.insert("n-g1".into(), mk_rep(true));
        one_each.insert("n-g2".into(), mk_rep(false));
        assert_eq!(
            batch_suggests_global_preaccel_l1_suspect(
                &group,
                &active,
                &all_nodes,
                &all_groups,
                &topo,
                &one_each,
                &req_svcs,
            ),
            None
        );

        // 4. Direct or Affinity active node must NEVER trigger global preaccel suspect signal.
        assert_eq!(
            batch_suggests_global_preaccel_l1_suspect(
                &group,
                &direct,
                &all_nodes,
                &all_groups,
                &topo,
                &reports,
                &req_svcs,
            ),
            None
        );
        assert_eq!(
            batch_suggests_global_preaccel_l1_suspect(
                &group,
                &aff,
                &all_nodes,
                &all_groups,
                &topo,
                &reports,
                &req_svcs,
            ),
            None
        );
    }
}
