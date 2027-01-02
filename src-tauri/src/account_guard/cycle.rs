use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use catcloud_core::models::{
    AccountGuardConfig, FallbackPolicy, MultiGroup, MultiGroupMode, MultiGroupState,
    ProbeDefinition, ProbeSnapshot, ProxyMode, ProxyNode, RouteTargetMode, SubscriptionRecord,
};
use catcloud_core::preaccel::DEFAULT_DOMESTIC_204_FALLBACK;
use catcloud_core::probe::account_guard::{
    AccountGuardNodeCheckReport, AccountGuardService, AccountGuardVerdict,
    GEMINI_WEB_SORRY_CAPTCHA_REASON_ZH, is_verdict_gemini_web_sorry_captcha_only,
};
use catcloud_core::strategy::health_pool::{
    NodeHealthPool, RuntimeDualHealth, WatchdogDecisionEvent,
};
use chrono::{DateTime, Utc};
use tauri::{AppHandle, Emitter};

use crate::commands::{
    self, AccountGuardEventDto, AccountGuardStatusDto, AccountGuardTargetStatusDto, AppState,
    EVENT_STRATEGY_SWITCH, L1VerifyOnlyAlert,
};

use super::policy::{
    GuardBackoffTracker, GuardCycleMode, GuardCycleOutcome, GuardTargetSpec,
    build_target_status_from_verdict, compute_next_check_remaining,
    evaluate_fresh_snapshot_risk, evaluate_pre_switch_fresh_snapshot,
    google_home_passes_for_snapshot, pick_stale_dirty_recheck_candidates,
    project_report_verdict_for_services, push_recent_event, push_unique_service,
    report_indicates_channel_l1_stall, select_pool_sweep_candidates,
    select_target_indices_for_guard_cycle, state_severity,
};
use super::probe_exec::{
    CancelSlotGuard, L0ProbeObservation, ProbeBatchReceipt, emit_guard_status,
    is_high_throughput_busy, persist_confirmed_reports, probe_nodes_batch_locked,
    probe_nodes_batch_locked_detailed,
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

/// Secondary global pre-acceleration wake gate (#4):
/// Even when intra-group widespread L1 suppression triggers, escalating to **global** domestic
/// pre-acceleration diagnostics additionally requires ALL of:
/// 1. The target is the verified primary route (`is_verified_primary == true`), never an
///    independent auxiliary group;
/// 2. The active node actually produced a measured report in this round (missing active reports
///    only schedule a re-probe and never blindly wake global relays);
/// 3. Routing topology version & local network epoch match the probe start with no local-network
///    suppression;
/// 4. Same-domain (`GlobalPreAccel`) physical-endpoint-deduplicated standby fault evidence holds
///    (`has_same_domain_deduped_suspect == true`).
#[allow(clippy::too_many_arguments)]
pub(super) fn should_escalate_verified_primary_global_preaccel_timeout(
    cfg: &catcloud_core::models::AppConfig,
    last_known_degraded_direct: bool,
    enabled_relay_count: usize,
    active_uses_preaccel: bool,
    already_notified_this_cycle: bool,
    is_verified_primary: bool,
    has_measured_active_report: bool,
    same_generation_and_no_suppression: bool,
    has_same_domain_deduped_suspect: bool,
) -> bool {
    is_verified_primary
        && has_measured_active_report
        && same_generation_and_no_suppression
        && has_same_domain_deduped_suspect
        && should_escalate_widespread_l1_timeout_to_preaccel(
            cfg,
            last_known_degraded_direct,
            enabled_relay_count,
            active_uses_preaccel,
            already_notified_this_cycle,
        )
}

#[allow(clippy::too_many_arguments)]
fn maybe_notify_preaccel_on_widespread_l1_timeout(
    st: &AppState,
    cfg: &catcloud_core::models::AppConfig,
    target: &GuardTargetSpec,
    all_nodes: &[ProxyNode],
    reports: &HashMap<String, AccountGuardNodeCheckReport>,
    cycle_start_version: crate::commands::TopologyVersion,
    cycle_start_net_epoch: u64,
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
    if target.target_kind != "primary_group" {
        return false;
    }
    let Some(ref group) = target.group else {
        return false;
    };
    let Some(active_report) = reports.get(&target.active_node.id) else {
        return false;
    };
    if !report_indicates_channel_l1_stall(Some(active_report), &target.required_services) {
        return false;
    }
    let same_gen_ok = st.is_routing_version(cycle_start_version)
        && st.local_network_epoch() == cycle_start_net_epoch
        && !st.has_local_network_suppression();
    if !same_gen_ok {
        return false;
    }
    let (enabled_relay_count, all_groups) = match st.storage.lock() {
        Ok(db) => {
            let Ok(relays_raw) = db.list_preaccel_relays(true) else {
                return false;
            };
            let Ok(groups) = db.list_multi_groups() else {
                return false;
            };
            let relays = relays_raw
                .into_iter()
                .filter(|r| r.enabled && !r.server.trim().is_empty() && r.port > 0)
                .count();
            (relays, groups)
        }
        Err(_) => return false,
    };
    let (_, topology) = st.routing_snapshot();
    let is_verified_primary =
        commands::resolve_verified_primary_group_id(cfg, &all_groups, all_nodes, Some(&topology))
            .as_deref()
            == Some(group.id.as_str());
    let node_by_id: HashMap<&str, &ProxyNode> =
        all_nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let active_uses_preaccel = crate::watchdog::node_uses_global_domestic_preaccel(
        &target.active_node,
        &node_by_id,
        &topology,
        &all_groups,
    );
    let has_same_domain_deduped_suspect = batch_suggests_global_preaccel_l1_suspect(
        group,
        &target.active_node,
        all_nodes,
        &all_groups,
        &topology,
        reports,
        &target.required_services,
    )
    .is_some();
    if !should_escalate_verified_primary_global_preaccel_timeout(
        cfg,
        false,
        enabled_relay_count,
        active_uses_preaccel,
        *notified_this_cycle,
        is_verified_primary,
        true,
        same_gen_ok,
        has_same_domain_deduped_suspect,
    ) {
        return false;
    }
    let active_relay_hint = st
        .chain_runtime
        .live_preaccel_relay_guidance(Duration::from_secs(180))
        .and_then(|g| g.active_relay_name);
    st.request_urgent_multi_exit_preaccel_e2e_check(active_relay_hint.clone());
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
    let projected = project_report_verdict_for_services(rep, required_services);
    if !matches!(projected, AccountGuardVerdict::Inconclusive { .. }) {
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
        let projected = project_report_verdict_for_services(rep, required_services);
        if matches!(
            projected,
            AccountGuardVerdict::Clean { .. } | AccountGuardVerdict::RiskDetected { .. }
        ) {
            return true;
        }
    }
    false
}

const ACCOUNT_GUARD_L1_VERIFY_ONLY_TTL_SECS: u64 = 90;

/// Strict gate deciding whether a 1st-round (pre-threshold) `L1VerifyOnlyAlert` may be emitted:
/// requires ALL of:
/// 1. The active node actually attempted and failed L0 (`Timeout` / `TransportError`, never
///    `NotMeasuredOrUnknown` or HTTP 401/403/407/429);
/// 2. The active node failed ALL required L1 services with pure channel/transport timeouts;
/// 3. At least one distinct standby member in the same group positively passed ALL required L1
///    services in the exact same probe batch (`Clean` or `RiskDetected`).
pub(super) fn should_emit_l1_verify_only_alert(
    group: &MultiGroup,
    active_node_id: &str,
    all_nodes: &[ProxyNode],
    reports: &HashMap<String, AccountGuardNodeCheckReport>,
    l0_observations: &HashMap<String, L0ProbeObservation>,
    required_services: &[AccountGuardService],
) -> bool {
    let active_l0_failed = l0_observations
        .get(active_node_id)
        .copied()
        .is_some_and(L0ProbeObservation::is_attempted_channel_failure);
    if !active_l0_failed {
        return false;
    }
    if !report_indicates_all_required_channel_timeout(
        reports.get(active_node_id),
        required_services,
    ) {
        return false;
    }
    batch_has_positive_standby_l1_control(
        group,
        active_node_id,
        all_nodes,
        reports,
        required_services,
    )
}

/// Collect subscription IDs from an account-guard batch that show strong isolated channel-failure
/// evidence (while at least one node from a DIFFERENT subscription positively passed in the same
/// batch, ruling out host/ISP/shared-cloud outages) so the dedicated concurrency-1 background
/// worker can verify official subscription traffic metadata via one conservative `HEAD`.
pub(super) fn collect_expedited_sub_ids_from_l1_batch(
    targets: &[GuardTargetSpec],
    selected_indices: &[usize],
    all_nodes: &[ProxyNode],
    reports: &HashMap<String, AccountGuardNodeCheckReport>,
    l0_observations: &HashMap<String, L0ProbeObservation>,
) -> Vec<String> {
    let node_by_id: HashMap<&str, &ProxyNode> =
        all_nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let mut passed_subs: HashSet<&str> = HashSet::new();
    let mut sub_channel_failed_nodes: HashMap<&str, HashSet<&str>> = HashMap::new();

    for (nid, rep) in reports {
        let Some(&node) = node_by_id.get(nid.as_str()) else {
            continue;
        };
        let sid = node.sub_id.trim();
        if sid.is_empty() || commands::is_local_chain_clones_sub(sid) {
            continue;
        }
        let l1_passed = matches!(
            rep.verdict,
            AccountGuardVerdict::Clean { .. } | AccountGuardVerdict::RiskDetected { .. }
        );
        let l0_passed = matches!(
            l0_observations.get(nid).copied(),
            Some(L0ProbeObservation::Passed { .. })
        ) || rep
            .records
            .iter()
            .any(|r| r.probe_id == "builtin_latency" && r.ok);
        if l1_passed || l0_passed {
            passed_subs.insert(sid);
        } else {
            let l0_failed = l0_observations
                .get(nid)
                .copied()
                .is_some_and(L0ProbeObservation::is_attempted_channel_failure);
            let all_rec_failed = !rep.records.is_empty()
                && rep.records.iter().all(|r| !r.ok);
            if l0_failed || all_rec_failed {
                sub_channel_failed_nodes
                    .entry(sid)
                    .or_default()
                    .insert(nid.as_str());
            }
        }
    }

    if passed_subs.is_empty() {
        return Vec::new();
    }

    let mut out: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    // Case 1: Active target suffered both attempted L0 failure and all-service channel L1 timeout,
    // while at least one DIFFERENT subscription succeeded in the same batch.
    for &idx in selected_indices {
        let Some(target) = targets.get(idx) else {
            continue;
        };
        let sid = target.active_node.sub_id.trim();
        if sid.is_empty()
            || commands::is_local_chain_clones_sub(sid)
            || passed_subs.contains(sid)
        {
            continue;
        }
        let other_sub_passed = passed_subs.iter().any(|&other| other != sid);
        if !other_sub_passed {
            continue;
        }
        let active_id = target.active_node.id.as_str();
        let active_l0_failed = l0_observations
            .get(active_id)
            .copied()
            .is_some_and(L0ProbeObservation::is_attempted_channel_failure);
        let active_all_l1_timeout = report_indicates_all_required_channel_timeout(
            reports.get(active_id),
            &target.required_services,
        );
        if active_l0_failed && active_all_l1_timeout && seen.insert(sid.to_string()) {
            out.push(sid.to_string());
        }
    }

    // Case 2: >= 2 distinct nodes from the same subscription all suffered channel failures with
    // zero passes for that subscription while another subscription passed in the same batch.
    let mut multi_failed_subs: Vec<&str> = sub_channel_failed_nodes
        .iter()
        .filter(|&(&sid, ref failed_nids)| {
            failed_nids.len() >= 2
                && !passed_subs.contains(sid)
                && passed_subs.iter().any(|&other| other != sid)
        })
        .map(|(&sid, _)| sid)
        .collect();
    multi_failed_subs.sort_unstable();
    for sid in multi_failed_subs {
        if seen.insert(sid.to_string()) {
            out.push(sid.to_string());
        }
    }
    out
}

/// Return true when `group` currently has at least one distinct effective candidate member
/// (excluding `active_node_id`) using subscription-filtered effective nodes rather than raw
/// `member_node_ids.len()` so dynamic/filtered groups and groups with disabled or exhausted
/// peers never falsely advertise failover alerts.
pub(super) fn has_distinct_effective_failover_member(
    group: &MultiGroup,
    active_node_id: &str,
    effective_nodes: &[ProxyNode],
    all_nodes: &[ProxyNode],
    all_excluded_fallback: bool,
) -> bool {
    if all_excluded_fallback {
        return false;
    }
    effective_nodes.iter().any(|n| {
        n.enabled
            && n.id != active_node_id
            && commands::is_valid_group_member(group, &n.id, all_nodes)
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum L1StallAlertEligibility {
    EligibleFailoverAlert,
    SingleEffectiveMemberOnly,
    IneligibleGroupOrState,
    StaleGenerationOrSuppressed,
}

/// Pure eligibility gate deciding whether a group reaching the L1 stall failover threshold may
/// actually emit a watchdog failover alert ("已通知自动切优巡检验净热备安全切离") vs. recording a
/// throttled single-member hint ("单成员不可自动切离，保留现状") (#14).
pub(super) fn evaluate_l1_stall_group_alert_eligibility(
    group: &MultiGroup,
    active_node_id: &str,
    effective_nodes: &[ProxyNode],
    all_nodes: &[ProxyNode],
    all_excluded_fallback: bool,
    same_generation_and_no_suppression: bool,
) -> L1StallAlertEligibility {
    if group.state == MultiGroupState::CircuitOpen
        || !matches!(
            group.mode,
            MultiGroupMode::StickyBest | MultiGroupMode::ConditionalPool
        )
    {
        return L1StallAlertEligibility::IneligibleGroupOrState;
    }
    if !same_generation_and_no_suppression {
        return L1StallAlertEligibility::StaleGenerationOrSuppressed;
    }
    if !has_distinct_effective_failover_member(
        group,
        active_node_id,
        effective_nodes,
        all_nodes,
        all_excluded_fallback,
    ) {
        return L1StallAlertEligibility::SingleEffectiveMemberOnly;
    }
    L1StallAlertEligibility::EligibleFailoverAlert
}

pub(super) fn format_single_member_l1_stall_hint(
    target_label: &str,
    active_display_name: &str,
    stall_count: usize,
) -> String {
    format!(
        "{target_label}现役节点「{active_display_name}」已连续 {stall_count} 轮保号验净超时，单成员不可自动切离，保留现状"
    )
}

/// When an active node in a `StickyBest` / `ConditionalPool` group hits `>= 3` consecutive
/// channel-level L1 `Inconclusive` timeouts outside its 15-minute alert throttle window (OR hits
/// 1 full all-service channel timeout corroborated by a recent same-version 1st-strike silent drop
/// AND a positive in-batch standby control), run the group-wide L1 timeout guard and 3-way
/// anti-full-outage check before waking `watchdog` via `push_l1_stall_alert`.
/// When the legacy threshold is not yet reached, emits a strictly separated `L1VerifyOnlyAlert`
/// (never triggering failover on its own) if L0 + all-service L1 failed alongside a positive
/// in-batch standby control.
#[allow(clippy::too_many_arguments)]
async fn maybe_emit_l1_stall_alert_for_group(
    st: &AppState,
    cfg: &catcloud_core::models::AppConfig,
    target: &GuardTargetSpec,
    target_label: &str,
    active_display_name: &str,
    all_nodes: &[ProxyNode],
    reports: &HashMap<String, AccountGuardNodeCheckReport>,
    l0_observations: &HashMap<String, L0ProbeObservation>,
    backoffs: &mut GuardBackoffTracker,
    cycle_start_version: crate::commands::TopologyVersion,
    cycle_start_net_epoch: u64,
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
        if stall_count >= 1
            && backoffs.can_emit_l1_verify_only_for_scope(scope_id, active_id, alert_now)
            && st.is_routing_version(cycle_start_version)
            && st.local_network_epoch() == cycle_start_net_epoch
            && !st.has_local_network_suppression()
            && should_emit_l1_verify_only_alert(
                group,
                active_id,
                all_nodes,
                reports,
                l0_observations,
                &target.required_services,
            )
        {
            // Domain-aligned positive control guard: when the active node routes through
            // `GlobalPreAccel`, require at least one positive standby in the same batch that also
            // routes through `GlobalPreAccel` (and no active global-preaccel L1 suspect) so a
            // domestic relay hiccup is never blamed on an overseas exit via a Direct/Affinity peer.
            let (same_domain_control_ok, has_backup_member) = {
                let (_, cur_topology) = st.routing_snapshot();
                let (all_groups_snap, subs_snap) = match st.storage.lock() {
                    Ok(db) => {
                        let Ok(groups) = db.list_multi_groups() else {
                            return;
                        };
                        let Ok(subs) = db.list_subscriptions() else {
                            return;
                        };
                        (groups, subs)
                    }
                    Err(_) => return,
                };
                let (eff_nodes, excl) = commands::effective_nodes_for_group_selection(
                    group,
                    all_nodes,
                    &subs_snap,
                    &all_groups_snap,
                    Utc::now(),
                );
                let has_backup = has_distinct_effective_failover_member(
                    group,
                    active_id,
                    &eff_nodes,
                    all_nodes,
                    excl.all_excluded_fallback,
                );
                let node_by_id: HashMap<&str, &ProxyNode> =
                    all_nodes.iter().map(|n| (n.id.as_str(), n)).collect();
                let domain_ok = if crate::watchdog::node_uses_global_domestic_preaccel(
                    &target.active_node,
                    &node_by_id,
                    &cur_topology,
                    &all_groups_snap,
                ) {
                    let global_suspect = batch_suggests_global_preaccel_l1_suspect(
                        group,
                        &target.active_node,
                        all_nodes,
                        &all_groups_snap,
                        &cur_topology,
                        reports,
                        &target.required_services,
                    )
                    .is_some();
                    !global_suspect
                        && reports.iter().any(|(nid, rep)| {
                            nid != active_id
                                && commands::is_valid_group_member(group, nid, all_nodes)
                                && verdict_covers_required_services(
                                    &rep.verdict,
                                    &target.required_services,
                                )
                                && matches!(
                                    project_report_verdict_for_services(
                                        rep,
                                        &target.required_services
                                    ),
                                    AccountGuardVerdict::Clean { .. }
                                        | AccountGuardVerdict::RiskDetected { .. }
                                )
                                && node_by_id.get(nid.as_str()).is_some_and(|cand| {
                                    crate::watchdog::node_uses_global_domestic_preaccel(
                                        cand,
                                        &node_by_id,
                                        &cur_topology,
                                        &all_groups_snap,
                                    )
                                })
                        })
                } else {
                    true
                };
                (domain_ok, has_backup)
            };
            if !same_domain_control_ok || !has_backup_member {
                return;
            }
            let now_emit = Instant::now();
            if st.is_routing_version(cycle_start_version)
                && st.local_network_epoch() == cycle_start_net_epoch
                && !st.has_local_network_suppression()
                && st.push_l1_verify_only_alert(L1VerifyOnlyAlert {
                    group_id: group.id.clone(),
                    active_node_id: active_id.to_string(),
                    routing_version: cycle_start_version,
                    local_network_epoch: cycle_start_net_epoch,
                    observed_at: now_emit,
                    expires_at: now_emit + Duration::from_secs(ACCOUNT_GUARD_L1_VERIFY_ONLY_TTL_SECS),
                })
            {
                backoffs.mark_l1_verify_only_emitted_for_scope(scope_id, active_id, now_emit);
                st.log_app_event(
                    "info",
                    "保号守卫",
                    &format!(
                        "{target_label}现役节点「{active_display_name}」本轮隔离 L0 连通与全部必需 L1 服务均通道超时（同批备用正常通过），已通知自动切优立即执行实时双源复测确认"
                    ),
                );
            }
        }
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
            reports,
            cycle_start_version,
            cycle_start_net_epoch,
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

    let same_gen_ok = st.is_routing_version(cycle_start_version)
        && st.local_network_epoch() == cycle_start_net_epoch
        && !st.has_local_network_suppression();
    let (effective_nodes, all_excluded_fallback) = match st.storage.lock() {
        Ok(db) => {
            let Ok(subs) = db.list_subscriptions() else {
                return;
            };
            let Ok(groups_snap) = db.list_multi_groups() else {
                return;
            };
            let (eff, excl) = commands::effective_nodes_for_group_selection(
                group,
                all_nodes,
                &subs,
                &groups_snap,
                Utc::now(),
            );
            (eff, excl.all_excluded_fallback)
        }
        Err(_) => return,
    };

    match evaluate_l1_stall_group_alert_eligibility(
        group,
        active_id,
        &effective_nodes,
        all_nodes,
        all_excluded_fallback,
        same_gen_ok,
    ) {
        L1StallAlertEligibility::EligibleFailoverAlert => {}
        L1StallAlertEligibility::SingleEffectiveMemberOnly => {
            backoffs.mark_l1_stall_alert_emitted_for_scope(scope_id, active_id, Instant::now());
            if corroborated_by_silent_drop {
                st.clear_silent_drop_first_strike(scope_id, active_id);
            }
            st.log_app_event(
                "info",
                "保号守卫",
                &format_single_member_l1_stall_hint(target_label, active_display_name, stall_count),
            );
            return;
        }
        L1StallAlertEligibility::IneligibleGroupOrState
        | L1StallAlertEligibility::StaleGenerationOrSuppressed => {
            return;
        }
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

fn domain_boundary_matches(host: &str, target_domain: &str) -> bool {
    if host == target_domain {
        return true;
    }
    host.len() > target_domain.len()
        && host.ends_with(target_domain)
        && host.as_bytes()[host.len() - target_domain.len() - 1] == b'.'
}

fn host_has_deepmind_domain_label(host: &str) -> bool {
    let mut parts = host.split('.').peekable();
    while let Some(label) = parts.next() {
        if label == "deepmind" && parts.peek().is_some() {
            return true;
        }
    }
    false
}

fn normalize_rule_domain_operand(raw: &str) -> &str {
    let mut s = raw.trim().trim_end_matches('.');
    loop {
        if let Some(rest) = s.strip_prefix("*.") {
            s = rest;
        } else if let Some(rest) = s.strip_prefix("+.") {
            s = rest;
        } else if let Some(rest) = s.strip_prefix('.') {
            s = rest;
        } else {
            break;
        }
    }
    s.trim()
}

fn match_domain_operand_services(
    host: &str,
    enabled_global: &HashSet<AccountGuardService>,
    selected: &mut HashSet<AccountGuardService>,
) {
    if host.is_empty() {
        return;
    }
    const GEMINI_DOMAINS: &[&str] = &[
        "gemini.google.com",
        "generativelanguage.googleapis.com",
        "aistudio.google.com",
        "antigravity.google",
        "cloudcode-pa.googleapis.com",
        "aicode.googleapis.com",
        "aiplatform.googleapis.com",
        "ai.google.dev",
        "makersuite.google.com",
        "googleapis.com",
    ];
    if GEMINI_DOMAINS
        .iter()
        .any(|d| domain_boundary_matches(host, d))
        || host_has_deepmind_domain_label(host)
    {
        if enabled_global.contains(&AccountGuardService::Gemini) {
            selected.insert(AccountGuardService::Gemini);
        }
        if enabled_global.contains(&AccountGuardService::GoogleClean) {
            selected.insert(AccountGuardService::GoogleClean);
        }
    }
    const GOOGLE_DOMAINS: &[&str] = &[
        "google.com",
        "gstatic.com",
        "googleusercontent.com",
        "accounts.google.com",
    ];
    if GOOGLE_DOMAINS
        .iter()
        .any(|d| domain_boundary_matches(host, d))
    {
        if enabled_global.contains(&AccountGuardService::GoogleClean) {
            selected.insert(AccountGuardService::GoogleClean);
        }
    }
    const CLAUDE_DOMAINS: &[&str] = &[
        "anthropic.com",
        "claude.ai",
        "claude.com",
        "clau.de",
        "claudeusercontent.com",
    ];
    if CLAUDE_DOMAINS
        .iter()
        .any(|d| domain_boundary_matches(host, d))
    {
        if enabled_global.contains(&AccountGuardService::Claude) {
            selected.insert(AccountGuardService::Claude);
        }
    }
    const CHATGPT_DOMAINS: &[&str] = &[
        "openai.com",
        "chatgpt.com",
        "oaistatic.com",
        "oaiusercontent.com",
    ];
    if CHATGPT_DOMAINS
        .iter()
        .any(|d| domain_boundary_matches(host, d))
    {
        if enabled_global.contains(&AccountGuardService::ChatGpt) {
            selected.insert(AccountGuardService::ChatGpt);
        }
    }
    const WINDSURF_DOMAINS: &[&str] = &[
        "windsurf.com",
        "codeium.com",
        "devin.ai",
        "cognition.ai",
        "exafunction.com",
    ];
    if WINDSURF_DOMAINS
        .iter()
        .any(|d| domain_boundary_matches(host, d))
    {
        if enabled_global.contains(&AccountGuardService::Windsurf) {
            selected.insert(AccountGuardService::Windsurf);
        }
    }
}

fn keyword_has_token(operand: &str, token: &str) -> bool {
    operand
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|part| part == token)
}

fn match_keyword_operand_services(
    operand: &str,
    enabled_global: &HashSet<AccountGuardService>,
    selected: &mut HashSet<AccountGuardService>,
) {
    let trimmed = normalize_rule_domain_operand(operand);
    if trimmed.is_empty() {
        return;
    }
    match_domain_operand_services(trimmed, enabled_global, selected);
    if ["gemini", "aistudio", "makersuite", "deepmind", "antigravity", "googleapis"]
        .iter()
        .any(|kw| keyword_has_token(trimmed, kw))
    {
        if enabled_global.contains(&AccountGuardService::Gemini) {
            selected.insert(AccountGuardService::Gemini);
        }
        if enabled_global.contains(&AccountGuardService::GoogleClean) {
            selected.insert(AccountGuardService::GoogleClean);
        }
    }
    if ["google", "gstatic", "googleusercontent"]
        .iter()
        .any(|kw| keyword_has_token(trimmed, kw))
    {
        if enabled_global.contains(&AccountGuardService::GoogleClean) {
            selected.insert(AccountGuardService::GoogleClean);
        }
    }
    if ["anthropic", "claude"]
        .iter()
        .any(|kw| keyword_has_token(trimmed, kw))
    {
        if enabled_global.contains(&AccountGuardService::Claude) {
            selected.insert(AccountGuardService::Claude);
        }
    }
    if ["openai", "chatgpt", "oaistatic", "oaiusercontent"]
        .iter()
        .any(|kw| keyword_has_token(trimmed, kw))
    {
        if enabled_global.contains(&AccountGuardService::ChatGpt) {
            selected.insert(AccountGuardService::ChatGpt);
        }
    }
    if ["windsurf", "codeium", "devin", "cognition", "exafunction"]
        .iter()
        .any(|kw| keyword_has_token(trimmed, kw))
    {
        if enabled_global.contains(&AccountGuardService::Windsurf) {
            selected.insert(AccountGuardService::Windsurf);
        }
    }
}

/// Resolve the exact `AccountGuardService` set required for a multi-group:
/// - The primary group (`is_primary == true`) always guards the full global `protected_services`
///   union with `group.hard_gates`.
/// - Non-primary `independent_routing` groups guard services explicitly declared in their
///   `hard_gates` or matched by domain-boundary-parsed `match_rules` (intersected with enabled
///   global `protected_services`), AND whenever any opaque/process/composite rule is present
///   (even alongside recognizable domain rules), fail-closed by unioning the full global
///   protected service set so mixed-rule groups never leave opaque traffic unprotected (#11).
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
        let mut parts = lower.split(',');
        let rule_type = parts.next().unwrap_or("").trim();
        let operand = parts.next().unwrap_or("").trim();
        if matches!(
            rule_type,
            "process-name"
                | "process-name-regex"
                | "process-path"
                | "process-path-regex"
                | "rule-set"
                | "geosite"
                | "domain-regex"
                | "and"
                | "or"
                | "not"
                | "sub-rule"
                | "match"
        ) {
            has_opaque_or_process_rule = true;
            continue;
        }
        match rule_type {
            "domain" | "domain-suffix" | "domain-wildcard" => {
                let host = normalize_rule_domain_operand(operand);
                match_domain_operand_services(host, &enabled_global, &mut selected);
            }
            "domain-keyword" => {
                match_keyword_operand_services(operand, &enabled_global, &mut selected);
            }
            _ => {}
        }
    }

    if has_opaque_or_process_rule {
        for svc in
            AccountGuardService::collect_from_tokens_and_gates(protected_services, &group.hard_gates)
        {
            selected.insert(svc);
        }
    }

    if selected.is_empty() {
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

#[derive(Debug, Clone)]
pub(super) struct CircuitOpenTarget {
    pub(super) target_kind: &'static str,
    pub(super) group: MultiGroup,
    pub(super) required_services: Vec<AccountGuardService>,
}

#[derive(Debug, Clone)]
pub(super) struct UnavailableActiveTarget {
    pub(super) target_kind: &'static str,
    pub(super) group: Option<MultiGroup>,
    pub(super) active_node: ProxyNode,
    pub(super) required_services: Vec<AccountGuardService>,
    pub(super) reason: String,
}

pub(super) struct CollectedGuardTargets {
    pub(super) targets: Vec<GuardTargetSpec>,
    pub(super) circuit_open_targets: Vec<CircuitOpenTarget>,
    pub(super) unavailable_targets: Vec<UnavailableActiveTarget>,
    pub(super) nodes: Vec<ProxyNode>,
    pub(super) snaps: HashMap<String, ProbeSnapshot>,
    pub(super) probe_defs: Vec<ProbeDefinition>,
}

impl CollectedGuardTargets {
    pub(super) fn has_any_scope(&self) -> bool {
        !self.targets.is_empty()
            || !self.circuit_open_targets.is_empty()
            || !self.unavailable_targets.is_empty()
    }
}

pub(super) fn build_circuit_open_target_status_dto(
    co: &CircuitOpenTarget,
) -> AccountGuardTargetStatusDto {
    AccountGuardTargetStatusDto {
        target_kind: co.target_kind.to_string(),
        group_id: Some(co.group.id.clone()),
        group_name: Some(co.group.name.clone()),
        node_id: None,
        node_name: Some("REJECT".to_string()),
        state: "risk_alert".to_string(),
        exit_country: None,
        ip_risk_level: None,
        checked_services: co
            .required_services
            .iter()
            .map(|s| s.as_str().to_string())
            .collect(),
        failed_services: Vec::new(),
        reasons: vec!["分组已按严格策略熔断至 REJECT，当前无现役代理出口".to_string()],
        checked_at: Some(Utc::now().to_rfc3339()),
        last_switched_from: None,
        last_switched_to: Some("REJECT".to_string()),
        closed_connections: 0,
    }
}

pub(super) fn build_unavailable_active_target_status_dto(
    ua: &UnavailableActiveTarget,
    all_nodes: &[ProxyNode],
    compiled_name_map: Option<&HashMap<String, String>>,
) -> AccountGuardTargetStatusDto {
    let display_name = crate::watchdog::disambiguate_node_display_name_with_map(
        &ua.active_node.id,
        all_nodes,
        compiled_name_map,
    );
    AccountGuardTargetStatusDto {
        target_kind: ua.target_kind.to_string(),
        group_id: ua.group.as_ref().map(|g| g.id.clone()),
        group_name: ua.group.as_ref().map(|g| g.name.clone()),
        node_id: Some(ua.active_node.id.clone()),
        node_name: Some(display_name),
        state: "inconclusive".to_string(),
        exit_country: None,
        ip_risk_level: None,
        checked_services: ua
            .required_services
            .iter()
            .map(|s| s.as_str().to_string())
            .collect(),
        failed_services: Vec::new(),
        reasons: vec![format!("现役节点订阅不可用或链式前置失效：{}", ua.reason)],
        checked_at: Some(Utc::now().to_rfc3339()),
        last_switched_from: None,
        last_switched_to: None,
        closed_connections: 0,
    }
}

pub(super) fn collect_active_guard_targets(
    st: &AppState,
    cfg: &catcloud_core::models::AppConfig,
    now_utc: DateTime<Utc>,
    mode: GuardCycleMode,
) -> Result<CollectedGuardTargets, String> {
    let health_pool = st.snapshot_node_health_pool();
    let now_inst = Instant::now();
    let guard_cfg = &cfg.account_guard;
    let (_, topology) = st.routing_snapshot();

    let (nodes, subs, groups, probe_defs, snaps) = {
        let db = st
            .storage
            .lock()
            .map_err(|e| format!("读取本地存储锁失败：{e}"))?;
        let nodes = db
            .list_nodes()
            .map_err(|e| format!("读取节点列表失败：{e}"))?;
        if nodes.is_empty() {
            return Ok(CollectedGuardTargets {
                targets: Vec::new(),
                circuit_open_targets: Vec::new(),
                unavailable_targets: Vec::new(),
                nodes,
                snaps: HashMap::new(),
                probe_defs: Vec::new(),
            });
        }
        let subs: Vec<SubscriptionRecord> = db
            .list_subscriptions()
            .map_err(|e| format!("读取订阅列表失败：{e}"))?;
        let groups = db
            .list_multi_groups()
            .map_err(|e| format!("读取分组列表失败：{e}"))?;
        let probe_defs = db
            .list_probe_definitions()
            .map_err(|e| format!("读取探针配置失败：{e}"))?;
        let node_ids: Vec<String> = nodes.iter().map(|n| n.id.clone()).collect();
        let snaps = db
            .get_probe_snapshots_batch(&node_ids, None)
            .map_err(|e| format!("读取探测快照失败：{e}"))?;
        (nodes, subs, groups, probe_defs, snaps)
    };

    let mut targets: Vec<GuardTargetSpec> = Vec::new();
    let mut circuit_open_targets: Vec<CircuitOpenTarget> = Vec::new();
    let mut unavailable_targets: Vec<UnavailableActiveTarget> = Vec::new();

    if cfg.route_mode == RouteTargetMode::Single {
        let required_services =
            AccountGuardService::collect_from_tokens_and_gates(&guard_cfg.protected_services, &[]);
        if !required_services.is_empty() {
            let explicit_id = cfg
                .active_single_node_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            // Preserve the true configured active node identity without masquerading as the first
            // enabled node in DB when the configured active ID is missing/disabled/exhausted (#12).
            let active_opt = if let Some(id) = explicit_id {
                nodes.iter().find(|n| n.id == id && n.enabled)
            } else {
                let filtered =
                    commands::effective_nodes_for_single_selection(&nodes, &subs, &groups, now_utc);
                filtered
                    .into_iter()
                    .find(|n| {
                        n.enabled
                            && (topology.node_names.is_empty()
                                || topology.node_names.contains_key(n.id.as_str()))
                            && commands::active_node_unavailable_reason_zh(
                                &n.id, &nodes, &subs, &groups, now_utc,
                            )
                            .is_none()
                    })
                    .and_then(|chosen| nodes.iter().find(|n| n.id == chosen.id))
            };
            if let Some(node) = active_opt {
                if let Some(unavail_reason) = commands::active_node_unavailable_reason_zh(
                    &node.id, &nodes, &subs, &groups, now_utc,
                ) {
                    unavailable_targets.push(UnavailableActiveTarget {
                        target_kind: "single",
                        group: None,
                        active_node: node.clone(),
                        required_services,
                        reason: unavail_reason,
                    });
                } else {
                    targets.push(GuardTargetSpec {
                        target_kind: "single",
                        group: None,
                        active_node: node.clone(),
                        active_node_id_in_db: Some(node.id.clone()),
                        required_services,
                        prewarm_candidates: Vec::new(),
                    });
                }
            }
        }
        // Do NOT early-return in Single mode: continue below so `independent_routing == true`
        // split-routing groups remain guarded while `resolve_verified_primary_group_id` strictly
        // returns `None` (never promoting any independent group into a primary group).
    }

    if groups.is_empty() {
        return Ok(CollectedGuardTargets {
            targets,
            circuit_open_targets,
            unavailable_targets,
            nodes,
            snaps,
            probe_defs,
        });
    }

    // Verified primary group resolution (#3): never manufacture a primary group from `groups.first()`
    // and strictly exclude `chain_only` front-end groups.
    let primary_gid =
        commands::resolve_verified_primary_group_id(cfg, &groups, &nodes, Some(&topology));
    let stored_chain_only =
        catcloud_core::storage::Storage::chain_only_group_ids(&groups, &nodes, Some(cfg));

    let mut seen_gids: HashSet<String> = HashSet::new();
    for g in &groups {
        let is_primary = primary_gid.as_deref() == Some(g.id.as_str());
        if !(is_primary || g.independent_routing) {
            continue;
        }
        let is_chain_only = !g.independent_routing
            && (topology.chain_only_group_ids.contains(g.id.trim())
                || stored_chain_only.contains(g.id.trim()));
        if is_chain_only {
            continue;
        }
        if !topology.group_names.is_empty() && !topology.group_names.contains_key(g.id.trim()) {
            continue;
        }
        if !seen_gids.insert(g.id.clone()) {
            continue;
        }
        let required_services = resolve_group_required_account_guard_services(
            is_primary,
            g,
            &guard_cfg.protected_services,
        );
        if required_services.is_empty() {
            continue;
        }
        let target_kind = if is_primary {
            "primary_group"
        } else {
            "independent_group"
        };
        // Never treat a `CircuitOpen` (`REJECT`) group's historical node as an active egress (#13).
        if g.state == MultiGroupState::CircuitOpen {
            circuit_open_targets.push(CircuitOpenTarget {
                target_kind,
                group: g.clone(),
                required_services,
            });
            continue;
        }

        let (effective_nodes, exclusion) =
            commands::effective_nodes_for_group_selection(g, &nodes, &subs, &groups, now_utc);
        // Preserve explicit active node identity when configured and valid; only fall back to
        // subscription-filtered effective nodes when `active_node_id` is unset/invalid (#12).
        let explicit_active_node = g
            .active_node_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .filter(|aid| commands::is_valid_group_member(g, aid, &nodes))
            .and_then(|aid| nodes.iter().find(|n| n.id == aid && n.enabled));
        let active_node = if let Some(n) = explicit_active_node {
            n
        } else if exclusion.all_excluded_fallback {
            let Some(n) = commands::resolve_valid_group_active_node(g, &nodes) else {
                continue;
            };
            n
        } else {
            let Some(eff_n) = commands::resolve_valid_group_active_node(g, &effective_nodes) else {
                continue;
            };
            let Some(orig_n) = nodes.iter().find(|n| n.id == eff_n.id) else {
                continue;
            };
            orig_n
        };

        if let Some(unavail_reason) = commands::active_node_unavailable_reason_zh(
            &active_node.id,
            &nodes,
            &subs,
            &groups,
            now_utc,
        ) {
            unavailable_targets.push(UnavailableActiveTarget {
                target_kind,
                group: Some(g.clone()),
                active_node: active_node.clone(),
                required_services,
                reason: unavail_reason,
            });
            continue;
        }

        let prewarm_candidates =
            if exclusion.all_excluded_fallback || !group_allows_account_guard_auto_failover(g) {
                Vec::new()
            } else {
            let cooldowns = st.active_recently_switched_out_for_group(&g.id, now_inst);
            let ranked_ids =
                commands::pick_group_candidates_with_cooldown_and_runtime_and_subs_and_groups(
                    g,
                    &effective_nodes,
                    &snaps,
                    Some(&active_node.id),
                    &cooldowns,
                    Some(&health_pool),
                    now_inst,
                    ACCOUNT_GUARD_FULL_POOL_SWEEP_MAX.saturating_add(4),
                    Some(&subs),
                    Some(&nodes),
                    Some(&groups),
                    now_utc,
                );
            select_pool_sweep_candidates(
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
            )
        };
        targets.push(GuardTargetSpec {
            target_kind,
            group: Some(g.clone()),
            active_node: active_node.clone(),
            active_node_id_in_db: g.active_node_id.clone(),
            required_services,
            prewarm_candidates,
        });
    }

    Ok(CollectedGuardTargets {
        targets,
        circuit_open_targets,
        unavailable_targets,
        nodes,
        snaps,
        probe_defs,
    })
}

/// Whether `account_guard` is permitted to automatically switch a group away from its active
/// node on risk detection. `MultiGroupMode::Manual` allows read-only risk checks and alerts,
/// while strictly forbidding automatic failover or `REJECT` circuit-breaking.
pub(super) fn group_allows_account_guard_auto_failover(group: &MultiGroup) -> bool {
    matches!(
        group.mode,
        MultiGroupMode::StickyBest | MultiGroupMode::ConditionalPool
    )
}

#[derive(Debug, Clone, PartialEq)]
pub(super) enum ReconcileLiveGroupResolution<'a> {
    Matched(&'a ProxyNode),
    CircuitReject,
    UnresolvedOrAmbiguous,
}

/// Resolve the compiled Mihomo group name for live controller alignment (#13):
/// - Prefer `topology.group_names[group.id]` when topology is populated, never falling back to a
///   colliding raw display name when the group is missing from compiled topology.
/// - Skip `CircuitOpen` groups and non-`select` (load-balance) groups so a single `now` reading
///   never masquerades as a fixed single active egress.
pub(super) fn resolve_compiled_select_group_name_for_reconcile(
    group: &MultiGroup,
    topology: &catcloud_core::core_adapter::config_compiler::CompiledRoutingTopology,
) -> Option<String> {
    if group.state == MultiGroupState::CircuitOpen
        || matches!(
            group.mode,
            MultiGroupMode::LoadBalanceConsistentHash | MultiGroupMode::LoadBalanceRoundRobin
        )
    {
        return None;
    }
    if !topology.group_names.is_empty() {
        if !topology.select_group_ids.is_empty() && !topology.select_group_ids.contains(&group.id) {
            return None;
        }
        return topology
            .group_names
            .get(&group.id)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
    }
    let trimmed = group.name.trim();
    let fallback = if trimmed.is_empty() {
        group.id.trim()
    } else {
        trimmed
    };
    (!fallback.is_empty()).then(|| fallback.to_string())
}

/// Resolve a live controller `now` proxy name back to a unique enabled compiled member of `group`
/// (#13):
/// - Explicitly detects `REJECT` as `CircuitReject` instead of ignoring it and treating the old
///   node as still active;
/// - Uses compiled proxy name maps (`topology.node_names` / `compiled_name_map`) constrained to
///   compiled group members;
/// - Refuses ambiguous duplicate raw display names rather than arbitrarily writing the first hit
///   to DB.
pub(super) fn resolve_reconcile_live_group_member<'a>(
    group: &MultiGroup,
    live_now: &str,
    all_nodes: &'a [ProxyNode],
    topology: &catcloud_core::core_adapter::config_compiler::CompiledRoutingTopology,
    compiled_name_map: &HashMap<String, String>,
) -> ReconcileLiveGroupResolution<'a> {
    let live_now_trimmed = live_now.trim();
    if live_now_trimmed.is_empty() {
        return ReconcileLiveGroupResolution::UnresolvedOrAmbiguous;
    }
    if live_now_trimmed.eq_ignore_ascii_case("REJECT") {
        return ReconcileLiveGroupResolution::CircuitReject;
    }
    let compiled_members = topology.group_members.get(&group.id);
    let matches_member = |n: &ProxyNode| -> bool {
        n.enabled
            && commands::is_valid_group_member(group, &n.id, all_nodes)
            && compiled_members.is_none_or(|mids| mids.iter().any(|m| m == &n.id))
    };

    let lookup_unique_in_map = |name_map: &HashMap<String, String>| -> Option<&'a ProxyNode> {
        let mut matched: Option<&'a ProxyNode> = None;
        for (nid, compiled) in name_map {
            if compiled.as_str() != live_now_trimmed {
                continue;
            }
            let Some(node) = all_nodes.iter().find(|n| n.id == *nid && matches_member(n)) else {
                continue;
            };
            if matched.is_some() {
                return None;
            }
            matched = Some(node);
        }
        matched
    };

    if !topology.node_names.is_empty() {
        return match lookup_unique_in_map(&topology.node_names) {
            Some(node) => ReconcileLiveGroupResolution::Matched(node),
            None => ReconcileLiveGroupResolution::UnresolvedOrAmbiguous,
        };
    }
    if !compiled_name_map.is_empty() {
        return match lookup_unique_in_map(compiled_name_map) {
            Some(node) => ReconcileLiveGroupResolution::Matched(node),
            None => ReconcileLiveGroupResolution::UnresolvedOrAmbiguous,
        };
    }

    // Fallback when neither topology nor compiled map exists: accept ONLY an unambiguous unique
    // raw node name match within valid members.
    let mut raw_matches = all_nodes
        .iter()
        .filter(|n| n.name == live_now_trimmed && matches_member(n));
    match (raw_matches.next(), raw_matches.next()) {
        (Some(unique), None) => ReconcileLiveGroupResolution::Matched(unique),
        _ => ReconcileLiveGroupResolution::UnresolvedOrAmbiguous,
    }
}

pub(super) struct ReconcileLiveOutcome {
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) reconciled_any: bool,
    pub(super) rejected_group_ids: HashSet<String>,
}

/// Reconcile each multi-group target's active node against the live Mihomo controller's actual
/// selected outbound (`now`). Prevents blind-checking a stale DB node if the controller was
/// switched externally or out of band, gently persists unambiguous aligned `active_node_id` to DB,
/// and surfaces groups whose live controller `now` is `REJECT` so they are never probed as active.
pub(super) async fn reconcile_live_group_active_nodes(
    app: &AppHandle,
    st: &AppState,
    targets: &mut [GuardTargetSpec],
    all_nodes: &[ProxyNode],
) -> ReconcileLiveOutcome {
    // Non-blocking lock acquisition: if a user switch or hot-reload currently owns
    // `config_transition_lock`, skip reconciliation on this tick so we never race an in-flight
    // DB + Mihomo transition or revert a user's manual selection.
    let Ok(_cfg_guard) = st.config_transition_lock.try_lock() else {
        return ReconcileLiveOutcome {
            reconciled_any: false,
            rejected_group_ids: HashSet::new(),
        };
    };

    let (snap_ver, topology) = st.routing_snapshot();
    let compiled_name_map: HashMap<String, String> = st
        .node_proxy_name_map
        .read()
        .map(|m| m.clone())
        .unwrap_or_default();
    let mut reconciled_any = false;
    let mut rejected_group_ids: HashSet<String> = HashSet::new();

    for target in targets.iter_mut() {
        let Some(ref mut group) = target.group else {
            continue;
        };
        let Some(compiled_group_name) =
            resolve_compiled_select_group_name_for_reconcile(group, &topology)
        else {
            continue;
        };
        let Ok(Some(live_now)) = st
            .adapter
            .get_group_selected_proxy(&compiled_group_name)
            .await
        else {
            continue;
        };
        if !st.is_routing_version(snap_ver) {
            break;
        }
        let live_node = match resolve_reconcile_live_group_member(
            group,
            &live_now,
            all_nodes,
            &topology,
            &compiled_name_map,
        ) {
            ReconcileLiveGroupResolution::Matched(node) => node,
            ReconcileLiveGroupResolution::CircuitReject => {
                rejected_group_ids.insert(group.id.clone());
                continue;
            }
            ReconcileLiveGroupResolution::UnresolvedOrAmbiguous => continue,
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
                if stored_group.state != MultiGroupState::CircuitOpen
                    && stored_group.active_node_id.as_deref() == expected_db_id
                {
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

        let old_node_id = target.active_node.id.clone();
        let old_name = crate::watchdog::disambiguate_node_display_name_with_map(
            &old_node_id,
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
        st.clear_silent_drop_first_strike(&group.id, &old_node_id);
        st.bump_group_external_reconcile_gen(&group.id);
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
    ReconcileLiveOutcome {
        reconciled_any,
        rejected_group_ids,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum InRoundBackupReportAction {
    AcceptClean,
    AcceptSoftWebCaptcha,
    NeedReprobeForMissingServices,
    SkipRisk,
    SkipInconclusive,
}

/// Classify a previously computed in-round `AccountGuardNodeCheckReport` when evaluating a backup
/// candidate (both normal unflagged backups and stale-dirty rescue candidates) for a group
/// requiring `required_services`. A `Clean` verdict may ONLY be reused when every service in
/// `required_services` was actually verified in `checked_services`; otherwise the caller MUST fall
/// through to probe the candidate for the full required service set.
#[cfg(test)]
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
        AccountGuardVerdict::RiskDetected {
            checked_services, ..
        } => {
            if is_verdict_gemini_web_sorry_captcha_only(verdict) {
                let covered_all_required = required_services
                    .iter()
                    .all(|svc| checked_services.iter().any(|cs| cs == svc.as_str()));
                if covered_all_required {
                    InRoundBackupReportAction::AcceptSoftWebCaptcha
                } else {
                    InRoundBackupReportAction::NeedReprobeForMissingServices
                }
            } else {
                InRoundBackupReportAction::SkipRisk
            }
        }
        AccountGuardVerdict::Inconclusive { .. } => InRoundBackupReportAction::SkipInconclusive,
    }
}

/// Group-scoped projection variant of [`classify_in_round_backup_report`] (#1):
/// Projects the shared single-probe `report` onto `required_services` before classifying it, so a
/// backup that passed this group's services (e.g. A green) while failing an unrelated service
/// required only by another group (e.g. B red) is cleanly accepted as `AcceptClean`, whereas a
/// backup that never tested one of `required_services` returns `NeedReprobeForMissingServices`
/// instead of false `AcceptClean` or premature `SkipInconclusive`.
pub(super) fn classify_in_round_backup_report_for_services(
    report: &AccountGuardNodeCheckReport,
    required_services: &[AccountGuardService],
) -> (InRoundBackupReportAction, AccountGuardVerdict) {
    let projected = project_report_verdict_for_services(report, required_services);
    let action = match &projected {
        AccountGuardVerdict::Clean { .. } => {
            if required_services.is_empty() {
                InRoundBackupReportAction::SkipInconclusive
            } else {
                InRoundBackupReportAction::AcceptClean
            }
        }
        AccountGuardVerdict::RiskDetected { .. } => {
            if is_verdict_gemini_web_sorry_captcha_only(&projected) {
                if required_services.is_empty() {
                    InRoundBackupReportAction::SkipInconclusive
                } else {
                    InRoundBackupReportAction::AcceptSoftWebCaptcha
                }
            } else {
                InRoundBackupReportAction::SkipRisk
            }
        }
        AccountGuardVerdict::Inconclusive { .. } => {
            let has_l1_records = report.records.iter().any(|r| {
                r.probe_id == "builtin_google_cn" || r.probe_id.starts_with("builtin_unlock_")
            });
            let missing_required = !required_services.is_empty()
                && required_services.iter().any(|svc| {
                    if has_l1_records {
                        !report.records.iter().any(|r| r.probe_id == svc.probe_id())
                    } else {
                        !verdict_covers_required_services(&report.verdict, &[*svc])
                    }
                });
            let any_present_required_failed = has_l1_records
                && required_services.iter().any(|svc| {
                    report
                        .records
                        .iter()
                        .find(|r| r.probe_id == svc.probe_id())
                        .is_some_and(|r| {
                            if *svc == AccountGuardService::Gemini
                                && r.detail.as_deref().is_some_and(
                                    catcloud_core::probe::is_gemini_web_sorry_captcha_only,
                                )
                            {
                                return false;
                            }
                            !r.ok
                                || (*svc == AccountGuardService::GoogleClean
                                    && r.google_clean != Some(true))
                        })
                });
            if missing_required && !any_present_required_failed {
                InRoundBackupReportAction::NeedReprobeForMissingServices
            } else {
                InRoundBackupReportAction::SkipInconclusive
            }
        }
    };
    (action, projected)
}

/// Pure per-group decision summary built strictly from projected verdicts (#1), used both to drive
/// consistent group-level risk decisions and to verify order-independence across shared-node groups.
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ProjectedGroupConsumption {
    pub(super) scope_id: String,
    pub(super) verdict: AccountGuardVerdict,
    pub(super) enters_risk_failover_or_reject: bool,
}

#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn evaluate_projected_group_consumption(
    targets: &[GuardTargetSpec],
    reports: &HashMap<String, AccountGuardNodeCheckReport>,
    auto_switch_on_risk: bool,
) -> Vec<ProjectedGroupConsumption> {
    targets
        .iter()
        .map(|target| {
            let scope_id = target
                .group
                .as_ref()
                .map(|g| g.id.clone())
                .unwrap_or_else(|| "__single__".to_string());
            let verdict = match reports.get(&target.active_node.id) {
                Some(rep) => project_report_verdict_for_services(rep, &target.required_services),
                None => AccountGuardVerdict::Inconclusive {
                    reasons: vec!["隔离探针未返回检测结果".to_string()],
                    exit_country: None,
                    ip_risk_level: None,
                    checked_services: target
                        .required_services
                        .iter()
                        .map(|s| s.as_str().to_string())
                        .collect(),
                    checked_at: String::new(),
                },
            };
            let enters_risk_failover_or_reject = auto_switch_on_risk
                && target.group.is_some()
                && matches!(verdict, AccountGuardVerdict::RiskDetected { .. })
                && !is_verdict_gemini_web_sorry_captcha_only(&verdict);
            ProjectedGroupConsumption {
                scope_id,
                verdict,
                enters_risk_failover_or_reject,
            }
        })
        .collect()
}

/// Select the top-level focus target status (#17):
/// 1. Highest state severity wins;
/// 2. On equal severity, prefer the actual primary route (`primary_group` / `single`) over
///    auxiliary `independent_group` targets;
/// 3. On equal severity and role, prefer the earlier entry (deterministic, no last-wins bias).
pub(super) fn select_focus_target_status(
    target_statuses: &[AccountGuardTargetStatusDto],
) -> Option<&AccountGuardTargetStatusDto> {
    target_statuses
        .iter()
        .enumerate()
        .max_by_key(|(idx, t)| {
            let primary_priority: u8 =
                if matches!(t.target_kind.as_str(), "primary_group" | "single") {
                    1
                } else {
                    0
                };
            (
                state_severity(&t.state),
                primary_priority,
                std::cmp::Reverse(*idx),
            )
        })
        .map(|(_, t)| t)
}

pub(super) fn is_primary_target_kind(kind: &str) -> bool {
    matches!(kind, "primary_group" | "single" | "single_node")
}

/// Select the authoritative primary-route target status for top-level `AccountGuardStatusDto`
/// fields. Strictly matches `"primary_group"` / `"single"` (plus legacy `"single_node"`) and
/// NEVER falls back to an auxiliary `"independent_group"` target, so independent-group risks stay
/// isolated inside `targets` instead of impersonating the primary route on Home / Capsule views.
pub(super) fn select_primary_target_status(
    target_statuses: &[AccountGuardTargetStatusDto],
) -> Option<&AccountGuardTargetStatusDto> {
    target_statuses
        .iter()
        .find(|t| is_primary_target_kind(&t.target_kind))
}

/// Select the primary-route target for the intermediate `"checking"` status emission.
/// Never falls back to an auxiliary `"independent_group"` target when no primary route exists.
pub(super) fn select_primary_checking_target(
    targets: &[GuardTargetSpec],
) -> Option<&GuardTargetSpec> {
    targets
        .iter()
        .find(|t| is_primary_target_kind(t.target_kind))
}

/// Resolve top-level `AccountGuardStatusDto.state` strictly from the primary-route target while
/// keeping every independent group's real status & alert intact inside `targets`.
pub(super) fn resolve_top_level_primary_guard_state(
    enabled: bool,
    running: bool,
    primary_target: Option<&AccountGuardTargetStatusDto>,
) -> String {
    if !enabled {
        return "disabled".to_string();
    }
    if running {
        return "checking".to_string();
    }
    primary_target
        .map(|t| t.state.clone())
        .unwrap_or_else(|| "idle".to_string())
}

/// Build the intermediate `"checking"` status strictly focused on the primary route.
/// When no primary target exists (e.g. only independent routing groups are active), clears stale
/// top-level primary fields so auxiliary groups never impersonate the primary route.
pub(super) fn build_checking_guard_status(
    prev: &AccountGuardStatusDto,
    enabled: bool,
    primary_node: Option<(String, String)>,
) -> AccountGuardStatusDto {
    let mut checking = prev.clone();
    checking.enabled = enabled;
    checking.running = true;
    checking.state = "checking".to_string();
    if let Some((node_id, node_name)) = primary_node {
        checking.active_node_id = Some(node_id);
        checking.active_node_name = Some(node_name);
    } else {
        checking.active_node_id = None;
        checking.active_node_name = None;
        checking.exit_country = None;
        checking.ip_risk_level = None;
        checking.checked_services.clear();
        checking.failed_services.clear();
        checking.reasons.clear();
        checking.last_switched_from = None;
        checking.last_switched_to = None;
        checking.closed_connections = 0;
    }
    checking
}

/// Assemble the final post-cycle `AccountGuardStatusDto` using unified primary-route top-level
/// semantics (matching `groups_strategy::apply_account_guard_status_switched_clean`) while
/// preserving 100% of independent-group statuses & alerts inside `targets`.
#[allow(clippy::too_many_arguments)]
pub(super) fn assemble_cycle_guard_status(
    enabled: bool,
    manual: bool,
    target_statuses: Vec<AccountGuardTargetStatusDto>,
    last_checked_at: Option<String>,
    next_check_at: Option<String>,
    last_action_summary: Option<String>,
    primary_last_switched_from: Option<String>,
    primary_last_switched_to: Option<String>,
    primary_closed_connections: usize,
    recent_events: Vec<AccountGuardEventDto>,
) -> AccountGuardStatusDto {
    let primary_target = select_primary_target_status(&target_statuses);
    let top_state =
        resolve_top_level_primary_guard_state(enabled || manual, false, primary_target);
    let (top_from, top_to, top_closed) = if let Some(pt) = primary_target {
        (
            pt.last_switched_from.clone().or(primary_last_switched_from),
            pt.last_switched_to.clone().or(primary_last_switched_to),
            if pt.closed_connections > 0 {
                pt.closed_connections
            } else {
                primary_closed_connections
            },
        )
    } else {
        (None, None, 0)
    };
    AccountGuardStatusDto {
        enabled,
        running: false,
        state: top_state,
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
        last_checked_at,
        next_check_at,
        last_action_summary,
        last_switched_from: top_from,
        last_switched_to: top_to,
        closed_connections: top_closed,
        l1_stale_hours: commands::ACCOUNT_GUARD_L1_STALE_HOURS,
        targets: target_statuses,
        recent_events,
    }
}

/// Format accurate connection teardown wording for automatic risk failover summaries and strategy
/// switch events based on `force_close_old_on_risk` and the real `closed_connections` count (#17).
pub(super) fn format_auto_switch_close_wording(
    force_close_old_on_risk: bool,
    closed_connections: usize,
) -> (String, String) {
    if !force_close_old_on_risk {
        (
            "保留既有连接（已关闭风险自动断连）".to_string(),
            "已自动切至已验净节点并保留既有连接".to_string(),
        )
    } else if closed_connections == 0 {
        (
            "当前无活跃旧连接需断开".to_string(),
            "已自动切至已验净节点（当前无活跃旧连接需断开）".to_string(),
        )
    } else {
        (
            format!("已强制断开旧连接 {closed_connections} 条"),
            format!("已自动切至已验净节点并断开 {closed_connections} 条旧连接"),
        )
    }
}

pub(super) fn format_circuit_break_close_suffix(closed_connections: usize) -> String {
    if closed_connections == 0 {
        "（当前无活跃旧连接需断开）".to_string()
    } else {
        format!("并断开 {closed_connections} 条旧连")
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
    let collected = match collect_active_guard_targets(st, &cfg, now_utc, mode) {
        Ok(c) => c,
        Err(err) => {
            let prev = st.snapshot_account_guard_status();
            let err_status = super::build_storage_error_status(&prev, &err);
            emit_guard_status(app, st, err_status);
            return Err(err);
        }
    };
    if !collected.has_any_scope() {
        let prev = st.snapshot_account_guard_status();
        if super::should_publish_empty_target_idle(&prev) {
            let idle = super::build_idle_no_target_status(&prev, &guard_cfg);
            emit_guard_status(app, st, idle);
        }
        return Err("暂无活跃代理节点可供验净".to_string());
    }
    let CollectedGuardTargets {
        mut targets,
        mut circuit_open_targets,
        unavailable_targets,
        nodes: all_nodes,
        snaps: mut all_snaps,
        probe_defs,
    } = collected;

    let reconcile_out = reconcile_live_group_active_nodes(app, st, &mut targets, &all_nodes).await;
    if !reconcile_out.rejected_group_ids.is_empty() {
        let mut kept_targets = Vec::with_capacity(targets.len());
        for t in targets {
            let is_rejected = t
                .group
                .as_ref()
                .is_some_and(|g| reconcile_out.rejected_group_ids.contains(&g.id));
            if is_rejected {
                if let Some(group) = t.group {
                    circuit_open_targets.push(CircuitOpenTarget {
                        target_kind: t.target_kind,
                        group,
                        required_services: t.required_services,
                    });
                }
            } else {
                kept_targets.push(t);
            }
        }
        targets = kept_targets;
    }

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

    // Capture pre-cycle risk state BEFORE emitting `"checking"` (inspecting BOTH top-level state
    // and per-target entries so independent-group alerts also clear `last_action_summary` once
    // recovered).
    let pre_cycle_snapshot = st.snapshot_account_guard_status();
    let pre_cycle_had_risk_alert = pre_cycle_snapshot.state == "risk_alert"
        || pre_cycle_snapshot
            .targets
            .iter()
            .any(|t| t.state == "risk_alert");

    // Emit `checking` status immediately so the home pill provides instant feedback without ever
    // impersonating the primary route with an auxiliary independent group.
    {
        let primary_checking_node = select_primary_checking_target(&targets).map(|primary| {
            let display = crate::watchdog::disambiguate_node_display_name_with_map(
                &primary.active_node.id,
                &all_nodes,
                Some(&compiled_name_map_for_log),
            );
            (primary.active_node.id.clone(), display)
        });
        let checking_status = build_checking_guard_status(
            &pre_cycle_snapshot,
            guard_cfg.enabled,
            primary_checking_node,
        );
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
        let scope_id = target
            .group
            .as_ref()
            .map(|g| g.id.as_str())
            .unwrap_or("__single__");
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
                if !manual
                    && backoffs.is_scope_node_in_inconclusive_backoff(
                        scope_id,
                        &pre.id,
                        select_now_inst,
                    )
                {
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
            if next_stall_round >= 2 || has_recent_sd {
                control_group_needed_indices.push(idx);
            }
        }
    }

    // Ensure any group target approaching the L1-stall failover threshold has at least 2 valid,
    // non-dirty standby members in the same probe batch covering ALL of `target.required_services`
    // (even during `TargetedRetryOrStale` or sustained `bypass_busy_active_only` rounds), so
    // widespread upstream/target timeouts cannot bypass `batch_shows_widespread_group_l1_timeout`.
    if !control_group_needed_indices.is_empty() {
        let ctrl_storage_snap: Option<(Vec<SubscriptionRecord>, Vec<MultiGroup>)> = st
            .storage
            .lock()
            .ok()
            .and_then(|db| {
                let subs = db.list_subscriptions().ok()?;
                let groups = db.list_multi_groups().ok()?;
                Some((subs, groups))
            });
        if let Some((subs_snap, groups_snap)) = ctrl_storage_snap {
            let ctrl_now_utc = Utc::now();
            for idx in control_group_needed_indices {
                let target = &targets[idx];
                let Some(ref group) = target.group else {
                    continue;
                };
                let (effective_nodes, exclusion) = commands::effective_nodes_for_group_selection(
                    group,
                    &all_nodes,
                    &subs_snap,
                    &groups_snap,
                    ctrl_now_utc,
                );
                if exclusion.all_excluded_fallback {
                    continue;
                }
                let effective_id_set: HashSet<&str> = effective_nodes
                    .iter()
                    .filter(|n| n.enabled)
                    .map(|n| n.id.as_str())
                    .collect();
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
    }

    let batch_items: Vec<(ProxyNode, Vec<AccountGuardService>, usize)> = node_map
        .into_iter()
        .map(|(nid, node)| {
            let svcs = svc_union.remove(&nid).unwrap_or_default();
            let home_passes = google_home_passes_for_snapshot(all_snaps.get(&nid));
            (node, svcs, home_passes)
        })
        .collect();

    // Snapshot routing topology version, local network epoch, and start timestamp before running
    // isolated L1 probes so silent-drop / L1-verify-only signals only pair on the same generation.
    let cycle_start_version = st.routing_snapshot().0;
    let cycle_start_net_epoch = st.local_network_epoch();
    let probe_started_at = Instant::now();

    // Hold `isolated_probe_lock` ONLY while the ephemeral `IsolatedProbeCore` is alive (never
    // across node switching / config reload / circuit-break operations).
    let probe_res = if batch_items.is_empty() {
        Ok(ProbeBatchReceipt {
            reports: HashMap::new(),
            l0_observations: HashMap::new(),
        })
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
                    probe_nodes_batch_locked_detailed(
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

    let ProbeBatchReceipt {
        reports,
        l0_observations,
    } = match probe_res {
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

    if !reports.is_empty()
        && st.is_routing_version(cycle_start_version)
        && st.local_network_epoch() == cycle_start_net_epoch
        && !st.has_local_network_suppression()
    {
        for expedited_sub_id in collect_expedited_sub_ids_from_l1_batch(
            &targets,
            &selected_indices,
            &all_nodes,
            &reports,
            &l0_observations,
        ) {
            let _ = st.try_queue_expedited_sub_traffic_refresh(&expedited_sub_id);
        }
    }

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
            let mut captcha_n = 0usize;
            let mut inc_n = 0usize;
            let mut risk_names: Vec<String> = Vec::new();
            let mut captcha_names: Vec<String> = Vec::new();
            let mut captcha_node_ids: Vec<String> = Vec::new();
            let mut single_service = Vec::new();
            let mut always_report = manual;
            for cand in &actually_probed_cands {
                match reports
                    .get(&cand.id)
                    .map(|r| project_report_verdict_for_services(r, &target.required_services))
                {
                    Some(AccountGuardVerdict::Clean { .. }) => clean_n += 1,
                    Some(verdict @ AccountGuardVerdict::RiskDetected { .. }) => {
                        let cand_display =
                            crate::watchdog::disambiguate_node_display_name_with_map(
                                &cand.id,
                                &all_nodes,
                                Some(&compiled_name_map_for_log),
                            );
                        if is_verdict_gemini_web_sorry_captcha_only(&verdict) {
                            captcha_n += 1;
                            captcha_names.push(cand_display);
                            captcha_node_ids.push(cand.id.clone());
                        } else if let AccountGuardVerdict::RiskDetected {
                            failed_services,
                            reasons,
                            ..
                        } = verdict
                        {
                            risk_n += 1;
                            risk_names.push(cand_display);
                            if failed_services.len() == 1
                                && reasons.len() == 1
                                && !targets.iter().any(|active| active.active_node.id == cand.id)
                            {
                                single_service
                                    .push((cand.id.clone(), failed_services[0].clone()));
                            } else {
                                always_report = true;
                            }
                        }
                    }
                    _ => inc_n += 1,
                }
            }
            let total = actually_probed_cands.len();
            let (eff_nodes_now, summary_excl) = commands::effective_nodes_for_group_selection(
                group,
                &all_nodes,
                &summary_subs,
                &summary_groups,
                summary_now_utc,
            );
            let group_cooldowns =
                st.active_recently_switched_out_for_group(&group.id, summary_now_inst);
            let (skipped_clean, skipped_captcha) = if summary_excl.all_excluded_fallback {
                (0, 0)
            } else {
                (
                    super::policy::count_fresh_clean_standby_skipped(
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
                    ),
                    super::policy::count_fresh_web_captcha_standby_skipped(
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
                    ),
                )
            };
            let scope_label = match (skipped_clean > 0, skipped_captcha > 0) {
                (true, true) => format!(
                    "本轮复检 {total} 个，另有 {skipped_clean} 个缓存近期已验绿备用、{skipped_captcha} 个网页人机验证备用未入本轮"
                ),
                (true, false) => {
                    format!("本轮复检 {total} 个，另有 {skipped_clean} 个缓存近期已验绿备用未入本轮")
                }
                (false, true) => format!(
                    "本轮复检 {total} 个，另有 {skipped_captcha} 个网页人机验证备用未入本轮"
                ),
                (false, false) => format!("{total} 个备用"),
            };
            if risk_n > 0 {
                if !backoffs.changed_standby_warning(
                    &group.id,
                    single_service,
                    always_report || inc_n > 0,
                ) {
                    continue;
                }
                let captcha_suffix = if captcha_n > 0 {
                    format!("、网页人机验证 {captcha_n}（{}）", captcha_names.join("、"))
                } else {
                    String::new()
                };
                st.log_app_event(
                    "warning",
                    "保号守卫",
                    &format!(
                        "分组「{}」后台候选池巡检完成（{scope_label}）：纯净热备 {clean_n}、检出送中/受限 {risk_n}（{}）{captcha_suffix}、待复核 {inc_n}",
                        group.name,
                        risk_names.join("、")
                    ),
                );
            } else if captcha_n > 0 {
                // Clear stale hard-risk standby dedup slot so a later recurrence of a genuine
                // hard standby risk is never swallowed after a zero-risk web-CAPTCHA round.
                let _ = backoffs.changed_standby_warning(&group.id, Vec::new(), true);
                // Keep soft web-CAPTCHA dedup completely isolated from hard standby risk warnings
                // and stay quiet on incremental targeted cycles unless manually triggered.
                if matches!(mode, GuardCycleMode::FullPeriodic | GuardCycleMode::Manual)
                    && backoffs.should_log_standby_captcha(
                        &group.id,
                        &captcha_node_ids,
                        manual,
                        summary_now_inst,
                    )
                {
                    st.log_app_event(
                        "info",
                        "保号守卫",
                        &format!(
                            "分组「{}」后台候选池巡检完成（{scope_label}）：纯净热备 {clean_n}、网页人机验证 {captcha_n}（{}，非送中）、待复核 {inc_n}",
                            group.name,
                            captcha_names.join("、")
                        ),
                    );
                }
            } else if matches!(mode, GuardCycleMode::FullPeriodic | GuardCycleMode::Manual) {
                let _ = backoffs.changed_standby_warning(&group.id, Vec::new(), true);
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

    // Snapshot active `(scope_id, node_id)` pairs that were in inconclusive retry backoff BEFORE
    // updating per-scope backoffs from each target's projected verdict (#1), so a timeout on
    // service B in one group never forces an A-only group sharing the same node into retry backoff
    // or silences its recovery log.
    let recovered_from_inconclusive: HashSet<(String, String)> = selected_indices
        .iter()
        .filter_map(|&idx| {
            let target = &targets[idx];
            let scope_id = target
                .group
                .as_ref()
                .map(|g| g.id.as_str())
                .unwrap_or("__single__");
            (backoffs.inconclusive_count_for_scope(scope_id, &target.active_node.id) > 0)
                .then(|| (scope_id.to_string(), target.active_node.id.clone()))
        })
        .collect();

    // Advance tiered retry backoff (120s -> 300s -> 600s) strictly per `(scope_id, node_id)`
    // using each target's own projected verdict over `target.required_services`.
    let post_probe_now = Instant::now();
    let mut recorded_inconclusive_durs: HashMap<(String, String), Duration> = HashMap::new();
    for &idx in &selected_indices {
        let target = &targets[idx];
        let scope_id = target
            .group
            .as_ref()
            .map(|g| g.id.as_str())
            .unwrap_or("__single__");
        let projected = reports
            .get(&target.active_node.id)
            .map(|r| project_report_verdict_for_services(r, &target.required_services));
        match projected {
            Some(AccountGuardVerdict::Clean { .. })
            | Some(AccountGuardVerdict::RiskDetected { .. }) => {
                backoffs.clear_inconclusive_backoff_for_scope(scope_id, &target.active_node.id);
            }
            Some(AccountGuardVerdict::Inconclusive { .. }) | None => {
                let dur = backoffs.record_inconclusive_backoff_for_scope(
                    scope_id,
                    &target.active_node.id,
                    post_probe_now,
                );
                recorded_inconclusive_durs
                    .insert((scope_id.to_string(), target.active_node.id.clone()), dur);
            }
        }
    }

    let mut prev_status = st.snapshot_account_guard_status();
    let mut target_statuses: Vec<AccountGuardTargetStatusDto> = Vec::with_capacity(targets.len());
    let mut final_active_node_ids: Vec<String> = Vec::with_capacity(targets.len());
    let mut final_active_scopes: Vec<(String, String)> = Vec::with_capacity(targets.len());
    let prev_had_primary_or_empty = prev_status.targets.is_empty()
        || select_primary_target_status(&prev_status.targets).is_some();
    let mut last_action_summary: Option<String> = prev_status.last_action_summary.clone();
    let mut primary_last_switched_from: Option<String> = if prev_had_primary_or_empty {
        prev_status.last_switched_from.clone()
    } else {
        None
    };
    let mut primary_last_switched_to: Option<String> = if prev_had_primary_or_empty {
        prev_status.last_switched_to.clone()
    } else {
        None
    };
    let mut primary_closed_connections: usize = 0;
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
            // Missing active report ONLY schedules re-probe and NEVER wakes global preaccel (#4).
            let dur = recorded_inconclusive_durs
                .get(&(scope_id.to_string(), target.active_node.id.clone()))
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
                st.log_app_event(
                    "info",
                    "保号守卫",
                    &format!(
                        "{target_label}现役节点「{active_display_name}」未返回检测结果，且同批 {other_total} 个备用节点在必需服务上同样通道级超时未确认（疑似上游/目标站点共性抖动），暂不累计 L1 黑洞计数（缺主节点实测报告，仅安排补测）"
                    ),
                );
            } else {
                backoffs.record_l1_stall_round_for_scope(scope_id, &target.active_node.id);
                maybe_emit_l1_stall_alert_for_group(
                    st,
                    &cfg,
                    target,
                    &target_label,
                    &active_display_name,
                    &all_nodes,
                    &reports,
                    &l0_observations,
                    backoffs,
                    cycle_start_version,
                    cycle_start_net_epoch,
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

        // Project the shared single-probe report strictly onto THIS target's `required_services`
        // (#1): cross-group global IP/blocked-country risks stay effective, while failures or
        // timeouts belonging solely to another group's services NEVER cause this group to fail
        // over or trigger `StrictCircuitBreak -> REJECT`.
        let projected_verdict =
            project_report_verdict_for_services(report, &target.required_services);

        match &projected_verdict {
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
                    &projected_verdict,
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
                } else if recovered_from_inconclusive
                    .contains(&(scope_id.to_string(), target.active_node.id.clone()))
                {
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
                    .get(&(scope_id.to_string(), target.active_node.id.clone()))
                    .copied()
                    .unwrap_or_else(|| {
                        Duration::from_secs(ACCOUNT_GUARD_INCONCLUSIVE_BACKOFFS_SECS[0])
                    });
                let mut t_dto = build_target_status_from_verdict(
                    target,
                    &projected_verdict,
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
                            &reports,
                            cycle_start_version,
                            cycle_start_net_epoch,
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
                                &reports,
                                cycle_start_version,
                                cycle_start_net_epoch,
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
                            &l0_observations,
                            backoffs,
                            cycle_start_version,
                            cycle_start_net_epoch,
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
                // Soft advisory guard: when ONLY Gemini web shell hit a shared-IP `/sorry`
                // CAPTCHA while CloudCode (`401`), Google cleanliness (`google_clean=true`),
                // IP purity, and all other AI services are confirmed clean, NEVER forcibly tear
                // down active connections or kick the user's selected node as a geo/account risk.
                if is_verdict_gemini_web_sorry_captcha_only(&projected_verdict) {
                    if st.is_routing_version(cycle_start_version) {
                        st.clear_silent_drop_first_strike(scope_id, &target.active_node.id);
                    }
                    if let Some(ref g) = target.group {
                        backoffs.clear_group_all_dirty(&g.id);
                    }
                    let advisory_fp = format!(
                        "{}|gemini_web_sorry_captcha",
                        target.active_node.id
                    );
                    let advisory_now = Instant::now();
                    if !backoffs.is_same_unsettled_risk_log_cooling(
                        scope_id,
                        &advisory_fp,
                        manual,
                        advisory_now,
                    ) {
                        backoffs.record_unsettled_risk_log(
                            scope_id,
                            advisory_fp,
                            advisory_now,
                        );
                        st.log_app_event(
                            "info",
                            "保号守卫",
                            &format!(
                                "{target_label}当前节点「{active_display_name}」仅 Gemini 网页端触发 /sorry 人机验证（Antigravity/地区纯净度及其他 AI 均正常，非送中），保持现役不断流"
                            ),
                        );
                    }
                    final_active_node_ids.push(target.active_node.id.clone());
                    final_active_scopes
                        .push((scope_id.to_string(), target.active_node.id.clone()));
                    let mut t_dto = build_target_status_from_verdict(
                        target,
                        &projected_verdict,
                        Some("protected"),
                        None,
                        None,
                        0,
                    );
                    t_dto.node_name = Some(active_display_name.clone());
                    t_dto.failed_services.clear();
                    t_dto.reasons = vec![GEMINI_WEB_SORRY_CAPTCHA_REASON_ZH.to_string()];
                    target_statuses.push(t_dto);
                    let loc = projected_verdict.exit_country().unwrap_or("--");
                    let risk = projected_verdict.ip_risk_level().unwrap_or("clean");
                    if manual {
                        let summary = format!(
                            "{target_label}当前节点「{active_display_name}」验净通过（出口 {loc}，IP 评级 {risk}；仅 Gemini 网页端偶发人机验证，Antigravity 正常）"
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
                                reasons: vec![GEMINI_WEB_SORRY_CAPTCHA_REASON_ZH.to_string()],
                                closed_connections: 0,
                                summary,
                            },
                        );
                    } else if recovered_from_inconclusive
                        .contains(&(scope_id.to_string(), target.active_node.id.clone()))
                    {
                        let summary = format!(
                            "{target_label}节点「{active_display_name}」退避复核已复绿通过（出口 {loc}，IP 评级 {risk}；仅 Gemini 网页端偶发人机验证，Antigravity 正常）"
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
                                reasons: vec![GEMINI_WEB_SORRY_CAPTCHA_REASON_ZH.to_string()],
                                closed_connections: 0,
                                summary,
                            },
                        );
                    }
                    continue;
                }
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
                        &projected_verdict,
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
                        &projected_verdict,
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
                        &projected_verdict,
                        Some("risk_alert"),
                        None,
                        None,
                        0,
                    );
                    t_dto.node_name = Some(active_display_name.clone());
                    target_statuses.push(t_dto);
                    continue;
                }

                // Manual-pinned groups allow read-only risk detection and `risk_alert` display,
                // but MUST NEVER automatically switch away from the user-pinned active node
                // (nor auto-circuit-break to `REJECT`).
                if group.mode == MultiGroupMode::Manual {
                    final_active_node_ids.push(target.active_node.id.clone());
                    final_active_scopes.push((scope_id.to_string(), target.active_node.id.clone()));
                    let summary = format!(
                        "{target_label}（手动固定模式）现役节点「{active_display_name}」检出账号风险（{reasons_joined}），按手动固定模式保持现役不自动切离，请手动切换干净节点"
                    );
                    last_action_summary = Some(summary.clone());
                    cycle_risk_summary = Some(summary.clone());
                    st.log_app_event("warning", "保号守卫", &summary);
                    let mut t_dto = build_target_status_from_verdict(
                        target,
                        &projected_verdict,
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
                                if is_primary_target_kind(target.target_kind) {
                                    primary_closed_connections =
                                        primary_closed_connections.saturating_add(closed);
                                    primary_last_switched_from = Some(active_display_name.clone());
                                    primary_last_switched_to = Some("REJECT".to_string());
                                }
                                let close_suffix = format_circuit_break_close_suffix(closed);
                                let summary = format!(
                                    "{target_label}（负载均衡组）检出账号风险（{reasons_joined}），已按严格熔断策略重载切至 REJECT {close_suffix}"
                                );
                                last_action_summary = Some(summary.clone());
                                cycle_risk_summary = Some(summary.clone());
                                st.log_app_event("warning", "保号守卫", &summary);
                                let mut t_dto = build_target_status_from_verdict(
                                    target,
                                    &projected_verdict,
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
                                    &projected_verdict,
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
                            &projected_verdict,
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
                // ranked #5+. Strictly reject storage read failures and `all_excluded_fallback`
                // so exhausted/expired subscriptions are never used as failover/circuit-break
                // evidence (#12).
                let failover_db_snap = st.storage.lock().ok().and_then(|db| {
                    let ids: Vec<String> = all_nodes.iter().map(|n| n.id.clone()).collect();
                    let snaps = db
                        .get_probe_snapshots_batch(&ids, group.primary_probe_id.as_deref())
                        .ok()?;
                    let subs = db.list_subscriptions().ok()?;
                    let groups_snap = db.list_multi_groups().ok()?;
                    let (eff, excl) = commands::effective_nodes_for_group_selection(
                        group,
                        &all_nodes,
                        &subs,
                        &groups_snap,
                        Utc::now(),
                    );
                    Some((snaps, eff, excl.all_excluded_fallback))
                });
                let (
                    latest_snaps,
                    failover_nodes,
                    storage_read_failed_for_failover,
                    all_backups_sub_excluded,
                ) = match failover_db_snap {
                    Some((snaps, _eff, true)) => (snaps, Vec::new(), false, true),
                    Some((snaps, eff, false)) => (snaps, eff, false, false),
                    None => (all_snaps.clone(), Vec::new(), true, false),
                };
                let health_pool = st.snapshot_node_health_pool();
                let switch_cooldowns =
                    st.active_recently_switched_out_for_group(&group.id, Instant::now());
                // Request `ACCOUNT_GUARD_MAX_FAILOVER_SCAN_TOTAL + 1` to detect whether the
                // unflagged pool was truncated by the scan cap (never trigger `StrictCircuitBreak`
                // if untested unflagged backups remain beyond the scan cap, in cooldown, under a
                // transient storage error, or excluded solely due to subscription exhaustion).
                let mut candidate_ids = if storage_read_failed_for_failover || all_backups_sub_excluded {
                    Vec::new()
                } else {
                    commands::pick_strictly_clean_group_candidates_with_runtime(
                        group,
                        &failover_nodes,
                        &latest_snaps,
                        Some(&target.active_node.id),
                        &switch_cooldowns,
                        Some(&health_pool),
                        Instant::now(),
                        ACCOUNT_GUARD_MAX_FAILOVER_SCAN_TOTAL.saturating_add(1),
                    )
                };
                let unflagged_pool_truncated =
                    candidate_ids.len() > ACCOUNT_GUARD_MAX_FAILOVER_SCAN_TOTAL;
                candidate_ids.truncate(ACCOUNT_GUARD_MAX_FAILOVER_SCAN_TOTAL);

                // First see if any candidate was ALREADY verified Clean in this round's prewarm
                // or holds a fresh clean snapshot. Fully clean candidates ALWAYS beat web-only
                // `/sorry` CAPTCHA candidates, while web-only CAPTCHA candidates are retained as
                // safe last-resort failover backups so a group with clean CloudCode/Google nodes
                // never falsely trips `StrictCircuitBreak -> REJECT`.
                let mut verified_clean_candidate: Option<(ProxyNode, Option<AccountGuardVerdict>)> =
                    None;
                let mut fallback_web_captcha_candidate: Option<(
                    ProxyNode,
                    Option<AccountGuardVerdict>,
                )> = None;
                let mut candidates_to_probe: Vec<(ProxyNode, Vec<AccountGuardService>, usize)> =
                    Vec::new();
                let mut probed_or_seen_ids: HashSet<String> = HashSet::new();
                probed_or_seen_ids.insert(target.active_node.id.clone());
                for cool_id in &switch_cooldowns {
                    probed_or_seen_ids.insert(cool_id.clone());
                }
                let mut backup_inconclusive_or_aborted = unflagged_pool_truncated
                    || !switch_cooldowns.is_empty()
                    || storage_read_failed_for_failover
                    || all_backups_sub_excluded;
                for cid in &candidate_ids {
                    probed_or_seen_ids.insert(cid.clone());
                    let Some(cnode) = failover_nodes.iter().find(|n| &n.id == cid && n.enabled)
                    else {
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
                        let (action, projected_backup) =
                            classify_in_round_backup_report_for_services(
                                pre_rep,
                                &target.required_services,
                            );
                        match action {
                            InRoundBackupReportAction::AcceptClean => {
                                verified_clean_candidate =
                                    Some((cnode.clone(), Some(projected_backup)));
                                break;
                            }
                            InRoundBackupReportAction::AcceptSoftWebCaptcha => {
                                if fallback_web_captcha_candidate.is_none() {
                                    fallback_web_captcha_candidate =
                                        Some((cnode.clone(), Some(projected_backup)));
                                }
                                continue;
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
                            if target
                                .required_services
                                .contains(&AccountGuardService::Gemini)
                                && csnap.is_some_and(ProbeSnapshot::is_gemini_web_sorry_captcha_only)
                            {
                                if fallback_web_captcha_candidate.is_none() {
                                    fallback_web_captcha_candidate = Some((cnode.clone(), None));
                                }
                                continue;
                            }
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
                if verified_clean_candidate.is_none()
                    && !storage_read_failed_for_failover
                    && !all_backups_sub_excluded
                {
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
                            let (action, projected_backup) =
                                classify_in_round_backup_report_for_services(
                                    pre_rep,
                                    &target.required_services,
                                );
                            match action {
                                InRoundBackupReportAction::AcceptClean => {
                                    verified_clean_candidate =
                                        Some((rescue_node.clone(), Some(projected_backup)));
                                    break;
                                }
                                InRoundBackupReportAction::AcceptSoftWebCaptcha => {
                                    if fallback_web_captcha_candidate.is_none() {
                                        fallback_web_captcha_candidate =
                                            Some((rescue_node.clone(), Some(projected_backup)));
                                    }
                                    continue;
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
                                    let projected_backup = backup_reports.get(&cnode.id).map(|r| {
                                        project_report_verdict_for_services(
                                            r,
                                            &target.required_services,
                                        )
                                    });
                                    match projected_backup {
                                        Some(v @ AccountGuardVerdict::Clean { .. }) => {
                                            verified_clean_candidate =
                                                Some((cnode.clone(), Some(v)));
                                            break;
                                        }
                                        Some(v @ AccountGuardVerdict::RiskDetected { .. }) => {
                                            if is_verdict_gemini_web_sorry_captcha_only(&v)
                                                && fallback_web_captcha_candidate.is_none()
                                            {
                                                fallback_web_captcha_candidate =
                                                    Some((cnode.clone(), Some(v)));
                                            }
                                        }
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

                if let Some((clean_node, clean_verdict)) =
                    verified_clean_candidate.or(fallback_web_captcha_candidate)
                {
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
                            if is_primary_target_kind(target.target_kind) {
                                primary_closed_connections =
                                    primary_closed_connections.saturating_add(sw.closed_connections);
                                primary_last_switched_from = Some(active_display_name.clone());
                                primary_last_switched_to = Some(clean_display_name.clone());
                            }

                            let (close_summary_tail, close_event_tail) =
                                format_auto_switch_close_wording(
                                    guard_cfg.force_close_old_on_risk,
                                    sw.closed_connections,
                                );
                            let summary = format!(
                                "已自动保号切离：{target_label}「{active_display_name}」→「{clean_display_name}」（原节点风险：{reasons_joined}，{close_summary_tail}）"
                            );
                            last_action_summary = Some(summary.clone());
                            cycle_emitted_switch_summary = true;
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
                                    "reason": format!("保号守卫检出节点风险（{reasons_joined}），{close_event_tail}"),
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
                            t_dto.failed_services.clear();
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
                        Err(err) if err.starts_with("MANUAL_GROUP_NO_AUTO_SWITCH") => {
                            final_active_node_ids.push(target.active_node.id.clone());
                            final_active_scopes
                                .push((scope_id.to_string(), target.active_node.id.clone()));
                            let summary = format!(
                                "{target_label}（手动固定模式）现役节点「{active_display_name}」检出账号风险（{reasons_joined}），按手动固定模式保持现役不自动切离，请手动切换干净节点"
                            );
                            last_action_summary = Some(summary.clone());
                            cycle_risk_summary = Some(summary.clone());
                            st.log_app_event("warning", "保号守卫", &summary);
                            let mut t_dto = build_target_status_from_verdict(
                                target,
                                &projected_verdict,
                                Some("risk_alert"),
                                None,
                                None,
                                0,
                            );
                            t_dto.node_name = Some(active_display_name.clone());
                            target_statuses.push(t_dto);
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
                                &projected_verdict,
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
                            if is_primary_target_kind(target.target_kind) {
                                primary_closed_connections =
                                    primary_closed_connections.saturating_add(closed);
                                primary_last_switched_from = Some(active_display_name.clone());
                                primary_last_switched_to = Some("REJECT".to_string());
                            }
                            let close_suffix = format_circuit_break_close_suffix(closed);
                            let summary = format!(
                                "{target_label}当前节点与全部候选备用均未通过保号验净，已按严格熔断策略切至 REJECT {close_suffix}保护账号"
                            );
                            last_action_summary = Some(summary.clone());
                            cycle_risk_summary = Some(summary.clone());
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
                                &projected_verdict,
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
                                &projected_verdict,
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
                    let summary = if storage_read_failed_for_failover {
                        format!(
                            "{target_label}当前节点「{active_display_name}」检出账号风险（{reasons_joined}），但读取本地订阅与快照失败，暂不自动切换，请稍后重试或手动切换"
                        )
                    } else if all_backups_sub_excluded {
                        format!(
                            "{target_label}当前节点「{active_display_name}」检出账号风险（{reasons_joined}），但组内备选节点所属订阅均已耗尽或到期，暂不自动切换，请及时更新订阅或手动切换"
                        )
                    } else if backup_inconclusive_or_aborted {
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
                        &projected_verdict,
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

    for co in &circuit_open_targets {
        target_statuses.push(build_circuit_open_target_status_dto(co));
    }
    for ua in &unavailable_targets {
        target_statuses.push(build_unavailable_active_target_status_dto(
            ua,
            &all_nodes,
            Some(&compiled_name_map_for_log),
        ));
    }

    st.account_guard_running.store(false, Ordering::SeqCst);

    let expected_target_count =
        targets.len() + circuit_open_targets.len() + unavailable_targets.len();
    let had_unsettled_risk_alert =
        pre_cycle_had_risk_alert || backoffs.has_unsettled_risk_alert();
    let (updated_summary, next_unsettled_risk_alert, next_pending_recheck) =
        resolve_post_cycle_summary(
            had_unsettled_risk_alert,
            backoffs.has_pending_recheck_summary(),
            expected_target_count,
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
    let earliest_active_retry =
        backoffs.earliest_active_inconclusive_until_for_scopes(&final_active_scope_set);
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

    let final_status = assemble_cycle_guard_status(
        guard_cfg.enabled,
        manual,
        target_statuses,
        Some(Utc::now().to_rfc3339()),
        next_check_at,
        last_action_summary,
        primary_last_switched_from,
        primary_last_switched_to,
        primary_closed_connections,
        prev_status.recent_events,
    );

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

    #[test]
    fn top_level_guard_status_strictly_focuses_primary_route_and_preserves_independent_alerts() {
        let mut primary_ok = make_target_dto(
            "primary_group",
            Some("grp-main"),
            Some("主路由组"),
            "node-main-jp",
            "东京主力节点",
            "protected",
        );
        primary_ok.exit_country = Some("JP".to_string());
        primary_ok.ip_risk_level = Some("clean".to_string());
        primary_ok.checked_services = vec!["google_clean".to_string(), "gemini".to_string()];

        let mut indep_risk = make_target_dto(
            "independent_group",
            Some("grp-indep-ai"),
            Some("独立 AI 组"),
            "node-indep-dirty",
            "独立异常节点",
            "risk_alert",
        );
        indep_risk.exit_country = Some("HK".to_string());
        indep_risk.ip_risk_level = Some("proxy_risk".to_string());
        indep_risk.checked_services = vec!["claude".to_string()];
        indep_risk.failed_services = vec!["claude".to_string()];
        indep_risk.reasons = vec!["Claude 区域受限".to_string()];

        // 1. Primary healthy + independent group alerting (both target orderings):
        //    top-level MUST report the primary route, while targets preserves the independent alert 100%.
        for ordered in [
            vec![primary_ok.clone(), indep_risk.clone()],
            vec![indep_risk.clone(), primary_ok.clone()],
        ] {
            let status = assemble_cycle_guard_status(
                true,
                false,
                ordered,
                Some("2026-12-24T12:00:00Z".to_string()),
                Some("2026-12-24T12:10:00Z".to_string()),
                Some("独立分组存在告警".to_string()),
                Some("旧主力".to_string()),
                Some("东京主力节点".to_string()),
                0,
                Vec::new(),
            );
            assert_eq!(status.state, "protected");
            assert_eq!(status.active_node_id.as_deref(), Some("node-main-jp"));
            assert_eq!(status.active_node_name.as_deref(), Some("东京主力节点"));
            assert_eq!(status.exit_country.as_deref(), Some("JP"));
            assert_eq!(status.ip_risk_level.as_deref(), Some("clean"));
            assert!(status.failed_services.is_empty());
            assert!(status.reasons.is_empty());
            assert_eq!(status.last_switched_from.as_deref(), Some("旧主力"));
            assert_eq!(status.last_switched_to.as_deref(), Some("东京主力节点"));
            assert_eq!(status.closed_connections, 0);
            assert_eq!(status.l1_stale_hours, commands::ACCOUNT_GUARD_L1_STALE_HOURS);

            let kept_indep = status
                .targets
                .iter()
                .find(|t| t.group_id.as_deref() == Some("grp-indep-ai"))
                .expect("independent group target must be preserved");
            assert_eq!(kept_indep.state, "risk_alert");
            assert_eq!(kept_indep.node_id.as_deref(), Some("node-indep-dirty"));
            assert_eq!(kept_indep.failed_services, vec!["claude".to_string()]);
            assert_eq!(kept_indep.reasons, vec!["Claude 区域受限".to_string()]);

            // Verify AccountGuardStatusDto serialization compatibility.
            let serialized = serde_json::to_value(&status).expect("serialize status dto");
            assert_eq!(serialized["state"], "protected");
            assert_eq!(serialized["active_node_id"], "node-main-jp");
            assert_eq!(
                serialized["l1_stale_hours"],
                serde_json::json!(commands::ACCOUNT_GUARD_L1_STALE_HOURS)
            );
            let roundtrip: AccountGuardStatusDto =
                serde_json::from_value(serialized).expect("deserialize status dto");
            assert_eq!(roundtrip.targets.len(), 2);
            assert_eq!(roundtrip.active_node_id.as_deref(), Some("node-main-jp"));
        }

        // 2. No primary route (only independent group alerting):
        //    top-level MUST fall back to primary-absent `"idle"` with empty primary fields,
        //    while keeping the independent alert intact inside `targets`.
        let no_primary = assemble_cycle_guard_status(
            true,
            false,
            vec![indep_risk.clone()],
            Some("2026-12-24T12:00:00Z".to_string()),
            None,
            None,
            Some("不应保留的旧切换".to_string()),
            Some("旧目标".to_string()),
            5,
            Vec::new(),
        );
        assert_eq!(no_primary.state, "idle");
        assert!(no_primary.active_node_id.is_none());
        assert!(no_primary.active_node_name.is_none());
        assert!(no_primary.exit_country.is_none());
        assert!(no_primary.ip_risk_level.is_none());
        assert!(no_primary.checked_services.is_empty());
        assert!(no_primary.failed_services.is_empty());
        assert!(no_primary.reasons.is_empty());
        assert!(no_primary.last_switched_from.is_none());
        assert!(no_primary.last_switched_to.is_none());
        assert_eq!(no_primary.closed_connections, 0);
        assert_eq!(no_primary.targets.len(), 1);
        assert_eq!(no_primary.targets[0].state, "risk_alert");

        // 3. `checking` state MUST strictly select primary targets and NEVER impersonate primary
        //    with an independent group when no primary target exists.
        let mk_spec = |kind: &'static str, nid: &str| GuardTargetSpec {
            target_kind: kind,
            group: None,
            active_node: ProxyNode {
                id: nid.to_string(),
                name: nid.to_string(),
                enabled: true,
                ..Default::default()
            },
            active_node_id_in_db: Some(nid.to_string()),
            required_services: vec![AccountGuardService::GoogleClean],
            prewarm_candidates: Vec::new(),
        };
        let indep_spec = mk_spec("independent_group", "node-indep-only");
        let primary_spec = mk_spec("primary_group", "node-primary-1");

        assert_eq!(
            select_primary_checking_target(&[indep_spec.clone(), primary_spec.clone()])
                .map(|t| t.active_node.id.as_str()),
            Some("node-primary-1")
        );
        assert!(
            select_primary_checking_target(std::slice::from_ref(&indep_spec)).is_none(),
            "independent-only checking must NOT pick an auxiliary target as primary"
        );

        let mut stale_prev = AccountGuardStatusDto::initial_for_config(&AccountGuardConfig::default());
        stale_prev.enabled = true;
        stale_prev.state = "risk_alert".to_string();
        stale_prev.active_node_id = Some("stale-old-node".to_string());
        stale_prev.active_node_name = Some("旧主节点".to_string());
        stale_prev.reasons = vec!["旧告警".to_string()];

        let checking_no_primary = build_checking_guard_status(&stale_prev, true, None);
        assert_eq!(checking_no_primary.state, "checking");
        assert!(checking_no_primary.running);
        assert!(checking_no_primary.active_node_id.is_none());
        assert!(checking_no_primary.active_node_name.is_none());
        assert!(checking_no_primary.reasons.is_empty());

        let checking_with_primary = build_checking_guard_status(
            &stale_prev,
            true,
            Some(("node-primary-1".to_string(), "主节点1".to_string())),
        );
        assert_eq!(checking_with_primary.state, "checking");
        assert_eq!(
            checking_with_primary.active_node_id.as_deref(),
            Some("node-primary-1")
        );
        assert_eq!(
            checking_with_primary.active_node_name.as_deref(),
            Some("主节点1")
        );
    }
}
