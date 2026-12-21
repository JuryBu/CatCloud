use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use catcloud_core::models::{
    MultiGroup, MultiGroupMode, NodeInstabilityEventKind, ProxyMode, RouteTargetMode,
};
use catcloud_core::strategy::health_pool::WatchdogDecisionEvent;
use tauri::{Emitter, Manager};

use crate::commands::{self, AppState};
use super::route_guard;

use super::policy::{
    DualProbeHealth, PreSwitchGateAction, WATCHDOG_BAD_BACKUP_ESCAPE_MIN_SECS,
    WATCHDOG_BAD_BACKUP_ESCAPE_WINDOW, WATCHDOG_BAD_BACKUP_MAX_ESCAPES_PER_WINDOW,
    WatchdogFailoverTrigger, WatchdogTickDecision, WatchdogTraceContext,
    build_watchdog_backoff_entries, build_watchdog_candidate_traces_with_context,
    build_watchdog_cooldown_entries_with_topology, choose_verified_candidate_from_probes,
    collect_enabled_group_member_ids_from_summaries, count_recent_bad_backup_escapes,
    disambiguate_node_display_name, dual_health_to_runtime,
    evaluate_pre_switch_gate_for_trigger_with_strict,
    evaluate_storm_assisted_tick_with_context, evaluate_watchdog_active_health_tick,
    filter_l1_stall_failover_candidates, format_dual_probe_summary, format_trigger_reason,
    format_watchdog_decision_log_line, has_verified_fast_clean_standby,
    is_severe_first_silent_drop, is_watchdog_high_throughput,
    prioritize_with_topology_and_pool_and_scores_and_departures,
    resolve_effective_watchdog_cooldown_elapsed_with_signal,
    resolve_effective_watchdog_switch_close_policy,
    resolve_first_silent_drop_accelerated_trigger, resolve_l1_stall_override_trigger,
    resolve_node_compiled_proxy, resolve_node_silent_drop_path_info,
    resolve_silent_drop_override_trigger, should_skip_tick_after_wake,
    should_suppress_watchdog_for_high_throughput, trigger_allows_strict_circuit_break_reject,
};
use super::silent_drop::{
    MonitoredGroupTarget, SILENT_DROP_HIT_MAX_AGE, SILENT_DROP_PLANNED_CLOSE_GRACE,
    SILENT_DROP_POLL_INTERVAL, SilentDropDetector, SilentDropHit, SilentDropVerdict,
};
use super::preaccel_guard::{
    PreAccelGuardState, PreAccelGuardTickOutcome, maybe_run_preaccel_guard_tick_with_wave,
    sync_enabled_relay_endpoints_from_db,
};
use super::relay_wave_book::{
    RelayWaveBook, RelayWaveKey, RelayWaveStats, WaveApplyOutcome,
};
use super::probes::{
    maybe_refresh_stale_unhealthy_active_nodes_during_high_throughput,
    probe_compiled_proxy_dual_health_with_retry, probe_node_batch_bounded,
};
use super::{
    WATCHDOG_ACTIVE_PROBE_TIMEOUT_MS, WATCHDOG_CANDIDATE_PROBE_TIMEOUT_MS, WATCHDOG_INTERVAL_SECS,
    WATCHDOG_MAX_FAILOVER_CANDIDATES, WATCHDOG_RECENT_FAILOVER_DEPARTURE_TTL,
    WATCHDOG_RECOVERY_LIMIT, WATCHDOG_STORM_STRIKE_WINDOW,
    WATCHDOG_STORM_WAKE_DEBOUNCE_MS, WATCHDOG_SWEEP_BATCH_SIZE, WATCHDOG_SWEEP_TIMEOUT_MS,
};

/// Decide whether same-tick drained proxy-group storm alerts must be cleared after the domestic
/// pre-acceleration guard runs (or while a concurrent control-plane relay failover grace window is
/// active), preventing broken domestic relays from falsely blaming innocent overseas exit nodes.
pub(super) fn should_clear_pending_storms_after_relay_guard(
    outcome: PreAccelGuardTickOutcome,
    in_relay_failover_grace: bool,
) -> bool {
    matches!(
        outcome,
        PreAccelGuardTickOutcome::MitigatedFaultyRelay
            | PreAccelGuardTickOutcome::FaultyRelayObserved
    ) || in_relay_failover_grace
}

/// Re-insert unconsumed L1 TLS-stall blackhole alerts back into `st.l1_stall_alerts` without
/// immediately firing `watchdog_wake_notify.notify_one()`, avoiding busy-wait wake loops while
/// guaranteeing alerts survive transient `probe_running` or relay-failover skips and are consumed
/// on the next 25s tick (or next urgent wake). Newer alerts already queued for the same group are
/// preserved via `entry(...).or_insert(...)`.
pub(super) fn requeue_pending_l1_stalls(st: &AppState, remaining: HashMap<String, String>) {
    if remaining.is_empty() || st.shutting_down.load(Ordering::SeqCst) {
        return;
    }
    let mut guard = st
        .l1_stall_alerts
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    for (gid, nid) in remaining {
        let gid_trimmed = gid.trim();
        let nid_trimmed = nid.trim();
        if !gid_trimmed.is_empty() && !nid_trimmed.is_empty() {
            guard
                .entry(gid_trimmed.to_string())
                .or_insert_with(|| nid_trimmed.to_string());
        }
    }
}

/// Decide whether Step 1 (active health probe + failover evaluation) must execute for `group`:
/// - Normally skipped during the 180s `failed_group_backoff_until` window.
/// - An explicit active-node L1 TLS-stall blackhole alert (`has_l1_stall_for_group`) ALWAYS
///   bypasses `in_group_backoff` so a drained `pending_l1_stalls` alert is never silently
///   swallowed and locked out for 15 minutes.
pub(super) fn should_run_watchdog_active_step(
    in_group_backoff: bool,
    has_l1_stall_for_group: bool,
) -> bool {
    !in_group_backoff || has_l1_stall_for_group
}

const DEFERRED_CROSS_CLOUD_MAX_WINDOW: Duration = Duration::from_secs(15);
const DEFERRED_CROSS_CLOUD_SLEEP_CAP: Duration = Duration::from_secs(4);

#[derive(Debug, Clone)]
struct DeferredCrossCloudBudget {
    version: crate::commands::TopologyVersion,
    until: Instant,
    target: Option<super::chain_runtime::CrossCloudTarget>,
    /// `(stale_revision, shared_revision)` captured when this 15s deferred retry budget first
    /// opened; NEVER overwritten by subsequent `RetryPending` refreshes and NEVER cleared while
    /// this budget remains alive across unrelated mid-window wakes (e.g. L1 stall / silent-drop).
    base_revs: Option<(u64, u64)>,
}

enum DeferredBudgetPoll {
    Expired(DeferredCrossCloudBudget),
    Due(DeferredCrossCloudBudget),
    CoolingOrEmpty,
}

#[derive(Debug, Default)]
struct DeferredCrossCloudSlot {
    active: Option<DeferredCrossCloudBudget>,
    next_retry_at: Option<Instant>,
}

impl DeferredCrossCloudSlot {
    fn is_active(&self) -> bool {
        self.active.is_some()
    }

    fn next_retry_at(&self) -> Option<Instant> {
        self.next_retry_at
    }

    fn clear_due_timer(&mut self, now: Instant) {
        if self.next_retry_at.is_some_and(|dl| now >= dl) {
            self.next_retry_at = None;
        }
    }

    fn reset(&mut self) -> Option<crate::commands::TopologyVersion> {
        self.next_retry_at = None;
        self.active.take().map(|b| b.version)
    }

    fn poll_for_tick(
        &mut self,
        start_version: crate::commands::TopologyVersion,
        now: Instant,
        retry_due: bool,
    ) -> DeferredBudgetPoll {
        let still_valid = self
            .active
            .as_ref()
            .is_some_and(|b| b.version == start_version && now < b.until);
        if !still_valid {
            self.next_retry_at = None;
            if let Some(expired) = self.active.take() {
                return DeferredBudgetPoll::Expired(expired);
            }
            return DeferredBudgetPoll::CoolingOrEmpty;
        }
        if retry_due
            && let Some(due) = self.active.take()
        {
            return DeferredBudgetPoll::Due(due);
        }
        DeferredBudgetPoll::CoolingOrEmpty
    }

    fn record_retry_pending(
        &mut self,
        resumed: Option<DeferredCrossCloudBudget>,
        start_version: crate::commands::TopologyVersion,
        now: Instant,
        requested: Option<super::chain_runtime::CrossCloudTarget>,
    ) {
        if let Some(mut budget) = resumed {
            match requested {
                Some(req) => {
                    if budget.base_revs.is_none() {
                        budget.base_revs = Some((req.stale_revision, req.shared_revision));
                    }
                    budget.target = Some(req);
                }
                None => {
                    // Resumed Due tick explicitly retired (or had no) target (e.g. expired stale
                    // retired while accompanying `relay_dial_alerts` still needs retry): NEVER
                    // resurrect the zombie target or stale base_revs!
                    budget.target = None;
                    budget.base_revs = None;
                }
            }
            self.active = Some(budget);
        } else if let Some(ref mut existing) = self.active {
            // Preserve the already-armed cooling budget's original `until` and `base_revs` intact!
            if let Some(req) = requested {
                if existing.base_revs.is_none() {
                    existing.base_revs = Some((req.stale_revision, req.shared_revision));
                }
                existing.target = Some(req);
            }
        } else {
            let base_revs = requested
                .as_ref()
                .map(|req| (req.stale_revision, req.shared_revision));
            self.active = Some(DeferredCrossCloudBudget {
                version: start_version,
                until: now + DEFERRED_CROSS_CLOUD_MAX_WINDOW,
                target: requested,
                base_revs,
            });
        }
        self.next_retry_at = Some(now + DEFERRED_CROSS_CLOUD_SLEEP_CAP);
    }

    fn on_non_retry_tick(&mut self) {
        // ONLY clear retry schedule when no deferred budget remains armed; unrelated mid-window
        // wakes (e.g. L1 stall / silent-drop sample returning Noop while cooling) MUST leave
        // `self.active` (including `until`, `target`, and `base_revs`) completely untouched!
        if self.active.is_none() {
            self.next_retry_at = None;
        }
    }
}

pub(crate) fn spawn_group_strategy_watchdog(app: &tauri::AppHandle) {
    let app_h = app.clone();
    tauri::async_runtime::spawn(async move {
        let Ok(http_client) = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(6))
            .build()
        else {
            tracing::warn!("failed to initialize multi-group strategy watchdog HTTP client");
            return;
        };

        const ALL_CANDIDATES_FAILED_BACKOFF: Duration = Duration::from_secs(180);

        let mut consecutive_fail_counts: HashMap<String, u32> = HashMap::new();
        let mut consecutive_degraded_counts: HashMap<String, u32> = HashMap::new();
        let mut last_auto_switch_at: HashMap<String, Instant> = HashMap::new();
        let mut failed_group_backoff_until: HashMap<String, Instant> = HashMap::new();
        let mut last_checked_node: HashMap<String, String> = HashMap::new();
        let mut last_actual_switch_into_node: HashMap<String, (String, Instant)> = HashMap::new();
        let mut storm_strikes: HashMap<(String, String), VecDeque<Instant>> = HashMap::new();
        let mut emergency_escapes: HashMap<String, VecDeque<Instant>> = HashMap::new();
        let mut last_ht_recovery_refresh_at: HashMap<String, Instant> = HashMap::new();
        let mut preaccel_guard_state = PreAccelGuardState::default();
        let mut silent_drop_detector = SilentDropDetector::new();
        let mut relay_wave_book = RelayWaveBook::new();
        let mut pending_silent_drops: HashMap<String, SilentDropHit> = HashMap::new();
        let mut pending_silent_drop_first_strikes: HashMap<String, SilentDropHit> = HashMap::new();
        let mut cloud_review_parked_silent_drops: HashMap<String, (String, SilentDropHit)> =
            HashMap::new();
        let start_now = Instant::now();
        let mut next_routine_tick_at = start_now + Duration::from_secs(WATCHDOG_INTERVAL_SECS);
        let mut next_silent_drop_sample_at = start_now + SILENT_DROP_POLL_INTERVAL;
        let mut deferred_slot = DeferredCrossCloudSlot::default();
        let mut deferred_relay_alerts = HashMap::new();
        if let Some(st) = app_h.try_state::<AppState>() {
            sync_enabled_relay_endpoints_from_db(&st);
        }

        loop {
            let deferred_wake = deferred_slot.is_active();
            let now_loop = Instant::now();
            let until_routine = next_routine_tick_at.saturating_duration_since(now_loop);
            let until_silent_drop = next_silent_drop_sample_at.saturating_duration_since(now_loop);
            // When a deferred cross-cloud retry is armed, do NOT let an already-due (0ms) routine
            // deadline collapse the 4s deferred backoff into a 250ms retry storm; once deferred
            // converges, `until_routine == 0` runs the owed routine sweep promptly.
            let mut earliest_due = if deferred_wake {
                let until_def = deferred_slot
                    .next_retry_at()
                    .map(|dl| dl.saturating_duration_since(now_loop))
                    .unwrap_or(DEFERRED_CROSS_CLOUD_SLEEP_CAP);
                until_def.min(until_silent_drop)
            } else {
                let base = until_routine.min(until_silent_drop);
                if cloud_review_parked_silent_drops.is_empty() {
                    base
                } else {
                    // Cap sleep to 4s when a confirmed silent-drop hit is parked awaiting a
                    // cross-cloud review (guards against the 3s `last_forced` debounce skipping
                    // immediate `notify_one()`).
                    base.min(DEFERRED_CROSS_CLOUD_SLEEP_CAP)
                }
            };
            let mut probe_paused_now = false;
            if let Some(st_peek) = app_h.try_state::<AppState>() {
                probe_paused_now = st_peek.probe_running.load(Ordering::SeqCst);
                if !probe_paused_now
                    && !is_watchdog_high_throughput(&st_peek)
                {
                    let peek_version = st_peek.routing_snapshot().0;
                    if let Some(wave_due) =
                        relay_wave_book.next_wake_deadline(now_loop, peek_version)
                    {
                        earliest_due =
                            earliest_due.min(wave_due.saturating_duration_since(now_loop));
                    }
                    if let Some(not_before) = st_peek.peek_preaccel_suspect_e2e_not_before() {
                        let suspect_eligible = preaccel_guard_state
                            .last_suspect_e2e_check_at
                            .map(|prev| {
                                prev + super::preaccel_guard::PREACCEL_GUARD_SUSPECT_E2E_MIN_INTERVAL
                            })
                            .unwrap_or(now_loop)
                            .max(not_before);
                        earliest_due =
                            earliest_due.min(suspect_eligible.saturating_duration_since(now_loop));
                    }
                }
            }
            // During active speed probes, back off >= 2s instead of 250ms busy-spinning on an
            // overdue routine deadline; otherwise use a tiny 250ms floor only when work overruns.
            let sleep_duration = if probe_paused_now {
                earliest_due.max(Duration::from_secs(2))
            } else if earliest_due.is_zero() {
                Duration::from_millis(250)
            } else {
                earliest_due
            };
            let wake_notify = app_h
                .try_state::<AppState>()
                .map(|st| Arc::clone(&st.watchdog_wake_notify));
            let woken_by_signal = if let Some(ref notify) = wake_notify {
                tokio::select! {
                    _ = tokio::time::sleep(sleep_duration) => false,
                    _ = notify.notified() => true,
                }
            } else {
                tokio::time::sleep(sleep_duration).await;
                false
            };

            if woken_by_signal {
                // Brief debounce so a short error burst finishes coalescing before probing.
                tokio::time::sleep(Duration::from_millis(WATCHDOG_STORM_WAKE_DEBOUNCE_MS)).await;
            }

            let now_after_wake = Instant::now();
            // Evaluate three independent absolute deadlines; do NOT advance `next_routine_tick_at`
            // until a routine pass is not suppressed by a pending deferred retry or `probe_running`
            // so a 25s routine sweep deferred at t=25s runs immediately upon convergence at t=29s.
            let routine_due = now_after_wake >= next_routine_tick_at;
            let silent_drop_due = now_after_wake >= next_silent_drop_sample_at;
            if silent_drop_due {
                next_silent_drop_sample_at = now_after_wake + SILENT_DROP_POLL_INTERVAL;
            }
            deferred_slot.clear_due_timer(now_after_wake);

            let Some(st) = app_h.try_state::<AppState>() else {
                break;
            };
            if st.shutting_down.load(Ordering::SeqCst) {
                break;
            }

            // Skip health checks while isolated speed probes are saturating local bandwidth
            // (preserve in-window silent-drop strikes while resetting transient connection
            // baselines, and prune only expired/stale pending silent-drop hits).
            if st.probe_running.load(Ordering::SeqCst) {
                silent_drop_detector.reset_baselines_preserving_strikes();
                relay_wave_book.prune_stale(Instant::now(), st.routing_snapshot().0);
                pending_silent_drops.retain(|_, hit| {
                    st.is_routing_version(hit.routing_version)
                        && hit.sampled_at.elapsed() <= SILENT_DROP_HIT_MAX_AGE
                });
                pending_silent_drop_first_strikes.retain(|_, hit| {
                    st.is_routing_version(hit.routing_version)
                        && hit.sampled_at.elapsed() <= SILENT_DROP_HIT_MAX_AGE
                });
                cloud_review_parked_silent_drops.retain(|_, (_, hit)| {
                    st.is_routing_version(hit.routing_version)
                        && hit.sampled_at.elapsed() <= SILENT_DROP_HIT_MAX_AGE
                });
                continue;
            }

            let cfg = st.snapshot_config();
            if cfg.proxy_mode == ProxyMode::Direct {
                if routine_due {
                    next_routine_tick_at =
                        now_after_wake + Duration::from_secs(WATCHDOG_INTERVAL_SECS);
                }
                let _ = st.drain_session_storm_alerts();
                let _ = st.drain_l1_stall_alerts();
                let _ = st.drain_relay_dial_alerts();
                st.clear_preaccel_suspect_e2e();
                let _ = st.take_preaccel_health_recheck();
                st.clear_active_relay_throughput_audit();
                if let Some(prev_version) = deferred_slot.reset() {
                    st.chain_runtime.finish_cloud_review(prev_version);
                }
                deferred_relay_alerts.clear();
                consecutive_fail_counts.clear();
                consecutive_degraded_counts.clear();
                preaccel_guard_state.reset();
                silent_drop_detector.reset_all();
                relay_wave_book.reset_all();
                pending_silent_drops.clear();
                pending_silent_drop_first_strikes.clear();
                cloud_review_parked_silent_drops.clear();
                st.clear_all_silent_drop_first_strikes();
                st.chain_runtime.clear_relay_health();
                continue;
            }

            if !st.adapter.has_live_controller().await {
                if routine_due {
                    next_routine_tick_at =
                        now_after_wake + Duration::from_secs(WATCHDOG_INTERVAL_SECS);
                }
                let _ = st.drain_session_storm_alerts();
                let _ = st.drain_l1_stall_alerts();
                let _ = st.drain_relay_dial_alerts();
                st.clear_preaccel_suspect_e2e();
                let _ = st.take_preaccel_health_recheck();
                st.clear_active_relay_throughput_audit();
                if let Some(prev_version) = deferred_slot.reset() {
                    st.chain_runtime.finish_cloud_review(prev_version);
                }
                deferred_relay_alerts.clear();
                consecutive_fail_counts.clear();
                consecutive_degraded_counts.clear();
                preaccel_guard_state.reset();
                silent_drop_detector.reset_all();
                relay_wave_book.reset_all();
                pending_silent_drops.clear();
                pending_silent_drop_first_strikes.clear();
                cloud_review_parked_silent_drops.clear();
                st.clear_all_silent_drop_first_strikes();
                st.chain_runtime.clear_relay_health();
                continue;
            }
            let rt = st.adapter.runtime_status().await;
            if !rt.running {
                if routine_due {
                    next_routine_tick_at =
                        now_after_wake + Duration::from_secs(WATCHDOG_INTERVAL_SECS);
                }
                let _ = st.drain_session_storm_alerts();
                let _ = st.drain_l1_stall_alerts();
                let _ = st.drain_relay_dial_alerts();
                st.clear_preaccel_suspect_e2e();
                let _ = st.take_preaccel_health_recheck();
                st.clear_active_relay_throughput_audit();
                if let Some(prev_version) = deferred_slot.reset() {
                    st.chain_runtime.finish_cloud_review(prev_version);
                }
                deferred_relay_alerts.clear();
                consecutive_fail_counts.clear();
                consecutive_degraded_counts.clear();
                preaccel_guard_state.reset();
                silent_drop_detector.reset_all();
                relay_wave_book.reset_all();
                pending_silent_drops.clear();
                pending_silent_drop_first_strikes.clear();
                cloud_review_parked_silent_drops.clear();
                st.clear_all_silent_drop_first_strikes();
                st.chain_runtime.clear_relay_health();
                continue;
            }

            // Lightweight 12s `/connections` snapshot observer for 0-RTT / mid-stream silent drops.
            // Runs strictly on its independent `silent_drop_due` deadline so 25s/12s non-divisible
            let deferred_retry_due = deferred_wake
                && deferred_slot
                    .next_retry_at()
                    .is_none_or(|dl| now_after_wake >= dl);
            // ticks can never trigger back-to-back 1s double sampling.
            let midpoint_silent_drop_tick =
                silent_drop_due && !woken_by_signal && !deferred_retry_due && !routine_due;
            if cfg.route_mode == RouteTargetMode::Group && silent_drop_due {
                run_silent_drop_sample_pass(
                    &st,
                    &cfg,
                    &mut silent_drop_detector,
                    &mut relay_wave_book,
                    &mut pending_silent_drops,
                    &mut pending_silent_drop_first_strikes,
                    &mut cloud_review_parked_silent_drops,
                )
                .await;
            } else if cfg.route_mode != RouteTargetMode::Group {
                silent_drop_detector.reset_all();
                relay_wave_book.reset_all();
                pending_silent_drops.clear();
                pending_silent_drop_first_strikes.clear();
                cloud_review_parked_silent_drops.clear();
                st.clear_all_silent_drop_first_strikes();
            }
            let now_after_sample = Instant::now();
            let cur_version_after_sample = st.routing_snapshot().0;
            relay_wave_book.prune_stale(now_after_sample, cur_version_after_sample);
            // Drop any stale or routing-version-mismatched silent-drop hits before evaluating wake.
            pending_silent_drops.retain(|_, hit| {
                st.is_routing_version(hit.routing_version)
                    && hit.sampled_at.elapsed() <= SILENT_DROP_HIT_MAX_AGE
            });
            pending_silent_drop_first_strikes.retain(|_, hit| {
                st.is_routing_version(hit.routing_version)
                    && hit.sampled_at.elapsed() <= SILENT_DROP_HIT_MAX_AGE
            });
            cloud_review_parked_silent_drops.retain(|_, (_, hit)| {
                st.is_routing_version(hit.routing_version)
                    && hit.sampled_at.elapsed() <= SILENT_DROP_HIT_MAX_AGE
            });
            let high_throughput_after_sample = is_watchdog_high_throughput(&st);
            let wave_ticket_ready_now = !high_throughput_after_sample
                && relay_wave_book.has_due_ticket(now_after_sample, cur_version_after_sample);
            let suspect_e2e_ready_now = st
                .peek_preaccel_suspect_e2e_timing()
                .is_some_and(|(requested_at, nb)| {
                    now_after_sample >= nb
                        && (!high_throughput_after_sample
                            || super::preaccel_guard::suspect_e2e_may_bypass_high_throughput(
                                requested_at,
                                now_after_sample,
                            ))
                })
                && preaccel_guard_state.last_suspect_e2e_check_at.is_none_or(|prev| {
                    now_after_sample.saturating_duration_since(prev)
                        >= super::preaccel_guard::PREACCEL_GUARD_SUSPECT_E2E_MIN_INTERVAL
                });
            if midpoint_silent_drop_tick
                && pending_silent_drops.is_empty()
                && pending_silent_drop_first_strikes.is_empty()
                && cloud_review_parked_silent_drops.is_empty()
                && !suspect_e2e_ready_now
                && !wave_ticket_ready_now
            {
                continue;
            }

            let mut pending_storms = st.drain_session_storm_alerts();
            let mut pending_l1_stalls = st.drain_l1_stall_alerts();
            let start_version = st.routing_snapshot().0;
            let mut pending_relay_dial_alerts = st.drain_relay_dial_alerts();
            // Expire/drop mismatched deferred cross-cloud retries immediately, but do NOT pull a
            // still-cooling deferred retry early when woken prematurely by an unrelated signal or
            // 12s silent-drop sample before `next_retry_at`.
            let mut retry_budget = match deferred_slot.poll_for_tick(
                start_version,
                Instant::now(),
                deferred_retry_due,
            ) {
                DeferredBudgetPoll::Expired(expired) => {
                    if let Some(expired_target) = expired.target {
                        let (base_stale_rev, base_shared_rev) = expired
                            .base_revs
                            .unwrap_or((expired_target.stale_revision, expired_target.shared_revision));
                        let res_prev = st.chain_runtime.finish_cloud_review_for_target(
                            expired.version,
                            &expired_target.cloud_id,
                            &expired_target.node_id,
                            base_stale_rev,
                            base_shared_rev,
                            false,
                            false,
                        );
                        let res_cur = st.chain_runtime.finish_cloud_review_for_target(
                            start_version,
                            &expired_target.cloud_id,
                            &expired_target.node_id,
                            base_stale_rev,
                            base_shared_rev,
                            false,
                            false,
                        );
                        let requeued = matches!(
                            res_prev,
                            super::chain_runtime::FinishCloudReviewResult::UpgradedRequeued
                                | super::chain_runtime::FinishCloudReviewResult::Settled {
                                    shared_requeued: true,
                                    ..
                                }
                        ) || matches!(
                            res_cur,
                            super::chain_runtime::FinishCloudReviewResult::UpgradedRequeued
                                | super::chain_runtime::FinishCloudReviewResult::Settled {
                                    shared_requeued: true,
                                    ..
                                }
                        );
                        cloud_review_parked_silent_drops.retain(|_, (cid, hit)| {
                            let is_expired_same_target = cid == &expired_target.cloud_id
                                && hit.node_id == expired_target.node_id;
                            (!is_expired_same_target || requeued)
                                && st.chain_runtime.cloud_review_pending_for_target(
                                    start_version,
                                    cid,
                                    &hit.node_id,
                                )
                        });
                        if requeued {
                            st.watchdog_wake_notify.notify_one();
                        }
                    }
                    if st.chain_runtime.has_queued_cross_cloud_request(start_version) {
                        st.watchdog_wake_notify.notify_one();
                    }
                    deferred_relay_alerts.clear();
                    None
                }
                DeferredBudgetPoll::Due(due) => Some(due),
                DeferredBudgetPoll::CoolingOrEmpty => None,
            };
            if retry_budget.is_some() {
                for (name, alert) in deferred_relay_alerts.drain() {
                    pending_relay_dial_alerts.entry(name).or_insert(alert);
                }
            }
            let high_throughput = is_watchdog_high_throughput(&st);
            let mut has_pending_storms = !pending_storms.is_empty();
            let has_pending_l1_stalls = !pending_l1_stalls.is_empty();
            let mut has_pending_silent_drops =
                !pending_silent_drops.is_empty() || !pending_silent_drop_first_strikes.is_empty();
            let has_relay_dial_alerts = !pending_relay_dial_alerts.is_empty();
            // Keep overseas urgent alerts strictly decoupled from domestic relay-dial alerts so
            // a one-off relay dial timeout never bypasses Guard #1 for overseas probing.
            let mut has_urgent_alerts =
                has_pending_storms || has_pending_l1_stalls || has_pending_silent_drops;
            // Never consume a new cross-cloud request while an earlier review is still deferred
            // for retry on the same TopologyVersion (prevents sibling requests from overwriting).
            // When resuming a deferred retry, refresh from the live `reviewing` slot so any
            // mid-flight `stale_suspected_at` / `stale_revision` upgrade is honored; if the
            // reviewing slot expired or vanished, NEVER fall back to an older weaker copy!
            let requested = if let Some(ref mut budget) = retry_budget {
                if let Some(prev_target) = budget.target.take() {
                    if let Some(live_target) = st
                        .chain_runtime
                        .refresh_reviewing_target(start_version, &prev_target)
                    {
                        budget.target = Some(live_target.clone());
                        Some(live_target)
                    } else {
                        // Retire expired stale review while preserving any still-alive unverified
                        // shared-cloud concern (`preserve_unverified_shared = true`) stripped of
                        // the expired stale fields so sibling exits stay protected! Clear
                        // `budget.base_revs` alongside `budget.target` so an accompanying
                        // `relay_dial_alerts` RetryPending can NEVER resurrect a zombie target!
                        let (base_stale_rev, base_shared_rev) = budget
                            .base_revs
                            .take()
                            .unwrap_or((prev_target.stale_revision, prev_target.shared_revision));
                        let res = st.chain_runtime.finish_cloud_review_for_target(
                            start_version,
                            &prev_target.cloud_id,
                            &prev_target.node_id,
                            base_stale_rev,
                            base_shared_rev,
                            false,
                            prev_target.stale_suspected_at.is_some(),
                        );
                        cloud_review_parked_silent_drops.retain(|_, (cid, hit)| {
                            st.chain_runtime.cloud_review_pending_for_target(
                                start_version,
                                cid,
                                &hit.node_id,
                            )
                        });
                        if matches!(
                            res,
                            super::chain_runtime::FinishCloudReviewResult::UpgradedRequeued
                                | super::chain_runtime::FinishCloudReviewResult::Settled {
                                    shared_requeued: true,
                                    ..
                                }
                        ) || st.chain_runtime.has_queued_cross_cloud_request(start_version)
                        {
                            st.watchdog_wake_notify.notify_one();
                        }
                        None
                    }
                } else {
                    None
                }
            } else if !deferred_slot.is_active() {
                st.chain_runtime.take_cross_cloud_request(start_version)
            } else {
                None
            };
            let force_cross_cloud = requested.is_some()
                || (retry_budget.is_some() && !pending_relay_dial_alerts.is_empty());
            let has_sub_reconcile = st
                .watchdog_sub_reconcile_pending
                .swap(false, Ordering::AcqRel);
            let suspect_e2e_entry = st.take_preaccel_suspect_e2e_entry();
            let has_suspect_e2e_request = suspect_e2e_entry.is_some();
            let due_wave_ticket = if !high_throughput && cfg.route_mode == RouteTargetMode::Group {
                relay_wave_book.take_due_ticket(Instant::now(), start_version)
            } else {
                None
            };
            let has_due_wave_ticket = due_wave_ticket.is_some();
            let health_recheck_epoch = st.take_preaccel_health_recheck();
            let has_health_recheck_request = health_recheck_epoch.is_some();
            let has_any_wake_reason = has_urgent_alerts
                || has_relay_dial_alerts
                || force_cross_cloud
                || has_sub_reconcile
                || has_suspect_e2e_request
                || has_due_wave_ticket
                || has_health_recheck_request;

            let secret = st.adapter.controller_secret().await;
            let ctrl_host = match rt.controller_host.trim() {
                "" | "0.0.0.0" | "::" => "127.0.0.1".to_string(),
                h if h.contains(':') && !h.starts_with('[') => format!("[{h}]"),
                h => h.to_string(),
            };

            // Domestic pre-acceleration runtime health guard: runs at most once every 45s (or
            // promptly during confirmed session storms / silent-drop storms / live relay dial
            // failures) when `preaccel.enabled && auto_failover`, failing over broken/E2E-blackhole
            // /degraded relays before overseas node checks run.
            let mut relay_guard_outcome = PreAccelGuardTickOutcome::Noop;
            if !(woken_by_signal && !has_any_wake_reason && !routine_due) {
                let relay_guard_report = maybe_run_preaccel_guard_tick_with_wave(
                    &app_h,
                    &st,
                    &cfg,
                    &http_client,
                    &ctrl_host,
                    rt.controller_port,
                    &secret,
                    has_pending_storms || has_pending_silent_drops,
                    force_cross_cloud,
                    requested.as_ref(),
                    &pending_relay_dial_alerts,
                    suspect_e2e_entry,
                    due_wave_ticket.as_ref(),
                    health_recheck_epoch,
                    high_throughput,
                    &mut preaccel_guard_state,
                )
                .await;
                relay_guard_outcome = relay_guard_report.outcome;
                let wave_review_receipt = relay_guard_report.wave_review;
                let forced_review_verified_healthy =
                    relay_guard_report.forced_cloud_review_verified_healthy;
                let raw_relay_mitigated_or_grace = should_clear_pending_storms_after_relay_guard(
                    relay_guard_outcome,
                    st.is_in_relay_failover_storm_grace(),
                );
                let relay_mitigated_or_grace = raw_relay_mitigated_or_grace
                    && (relay_guard_outcome != PreAccelGuardTickOutcome::FaultyRelayObserved
                        || st.is_routing_version(start_version));
                let mut settled_request: Option<(super::chain_runtime::CrossCloudTarget, bool)> =
                    None;
                if preaccel_guard_state.cross_cloud_retry_pending() && st.is_routing_version(start_version) {
                    deferred_slot.record_retry_pending(
                        retry_budget,
                        start_version,
                        Instant::now(),
                        requested,
                    );
                    for (name, alert) in pending_relay_dial_alerts {
                        deferred_relay_alerts.entry(name).or_insert(alert);
                    }
                } else {
                    if let Some(req) = requested {
                        let mark_healthy_cleared =
                            forced_review_verified_healthy && !relay_mitigated_or_grace;
                        let finish_res = st.chain_runtime.finish_cloud_review_for_target(
                            start_version,
                            &req.cloud_id,
                            &req.node_id,
                            req.stale_revision,
                            req.shared_revision,
                            mark_healthy_cleared,
                            false,
                        );
                        match finish_res {
                            super::chain_runtime::FinishCloudReviewResult::Settled {
                                replay_parked,
                                shared_requeued,
                                ..
                            } => {
                                if shared_requeued {
                                    // A newer shared concern coalesced mid-flight and was
                                    // re-queued stripped of stale: keep parked hits for this
                                    // target intact until the pure-shared follow-up settles.
                                    st.watchdog_wake_notify.notify_one();
                                } else {
                                    // Replay parked hits when runtime certified either an
                                    // in-window stale clearance OR a verified healthy pure-shared
                                    // review (without forging `cleared_stale_reviews`).
                                    settled_request = Some((req, replay_parked));
                                }
                            }
                            super::chain_runtime::FinishCloudReviewResult::UpgradedRequeued => {
                                // Mid-flight stale upgrade arrived after this weaker check began:
                                // keep parked hits bound to `(req.cloud_id, req.node_id)` intact
                                // and immediately wake the next tick to run the upgraded review.
                                st.watchdog_wake_notify.notify_one();
                            }
                        }
                        if st.chain_runtime.has_queued_cross_cloud_request(start_version) {
                            st.watchdog_wake_notify.notify_one();
                        }
                    }
                    deferred_slot.on_non_retry_tick();
                    if !deferred_slot.is_active()
                        && st.chain_runtime.has_queued_cross_cloud_request(start_version)
                    {
                        st.watchdog_wake_notify.notify_one();
                    }
                }
                if relay_mitigated_or_grace {
                    relay_wave_book.clear_all_preaccel();
                    silent_drop_detector.clear_preaccel_strikes();
                    cloud_review_parked_silent_drops.retain(|_, (_, hit)| {
                        !(hit.uses_domestic_preaccel
                            && super::policy::route_fingerprint_is_global_preaccel(
                                &hit.route_fingerprint,
                            ))
                    });
                } else if let Some((req, mark_stale_cleared)) = settled_request {
                    if mark_stale_cleared {
                        // Target-bound replay: ONLY replay parked hits awaiting THIS exact
                        // `(cloud_id, node_id)` whose routing version and original 90s TTL remain
                        // valid (never extending TTL and never draining sibling clouds/exits).
                        let matching_gids: Vec<String> = cloud_review_parked_silent_drops
                            .iter()
                            .filter(|(_, (cid, hit))| {
                                cid == &req.cloud_id && hit.node_id == req.node_id
                            })
                            .map(|(gid, _)| gid.clone())
                            .collect();
                        for gid in matching_gids {
                            if let Some((_, hit)) = cloud_review_parked_silent_drops.remove(&gid)
                                && st.is_routing_version(hit.routing_version)
                                && hit.sampled_at.elapsed() <= SILENT_DROP_HIT_MAX_AGE
                            {
                                pending_silent_drops.entry(gid).or_insert(hit);
                            }
                        }
                        has_pending_silent_drops = !pending_silent_drops.is_empty();
                        has_urgent_alerts =
                            has_pending_storms || has_pending_l1_stalls || has_pending_silent_drops;
                    } else {
                        // Unverified/unsettled non-retrying finish (e.g. `Untested`, `Incomplete`,
                        // `SmoothRestored`): drop parked hits waiting on this target, and only
                        // retire other global-preaccel hits whose routing version actually changed
                        // (never wiping valid unrelated hits on a non-mitigating smooth event).
                        cloud_review_parked_silent_drops.retain(|_, (cid, hit)| {
                            !(cid == &req.cloud_id && hit.node_id == req.node_id)
                                && !(relay_guard_outcome == PreAccelGuardTickOutcome::SmoothRestored
                                    && !st.is_routing_version(hit.routing_version)
                                    && hit.uses_domestic_preaccel
                                    && super::policy::route_fingerprint_is_global_preaccel(
                                        &hit.route_fingerprint,
                                    ))
                        });
                    }
                    // Prune any orphaned parked hits that no longer own an active/queued review.
                    cloud_review_parked_silent_drops.retain(|_, (cid, hit)| {
                        st.is_routing_version(hit.routing_version)
                            && hit.sampled_at.elapsed() <= SILENT_DROP_HIT_MAX_AGE
                            && st.chain_runtime.cloud_review_pending_for_target(
                                start_version,
                                cid,
                                &hit.node_id,
                            )
                    });
                } else if relay_guard_outcome == PreAccelGuardTickOutcome::SmoothRestored {
                    // Only retire parked hits whose routing version is genuinely invalidated by
                    // the smooth route change; preserve unrelated valid-version parked hits.
                    cloud_review_parked_silent_drops.retain(|_, (_, hit)| {
                        !( !st.is_routing_version(hit.routing_version)
                            && hit.uses_domestic_preaccel
                            && super::policy::route_fingerprint_is_global_preaccel(
                                &hit.route_fingerprint,
                            ))
                    });
                }
                if relay_mitigated_or_grace
                    && (!pending_storms.is_empty()
                        || !pending_silent_drops.is_empty()
                        || !pending_silent_drop_first_strikes.is_empty())
                {
                    let (_, topology) = st.routing_snapshot();
                    let primary = cfg.active_group_id.as_ref().and_then(|id| topology.group_names.get(id));
                    pending_storms.retain(|name, alert| {
                        let resolved = match name.as_str() {
                            "GLOBAL" | "PROXY" => primary.map(String::as_str).unwrap_or(name),
                            _ => name.as_str(),
                        };
                        !st.chain_runtime.was_reset(resolved, alert.triggered_at)
                    });
                    // Clear ONLY silent-drop hits for groups that actually traverse global domestic
                    // pre-acceleration; never wipe direct or independent affinity-relay groups.
                    let mut cleared_silent_keys: Vec<(String, String)> = Vec::new();
                    pending_silent_drops.retain(|gid, hit| {
                        if hit.uses_domestic_preaccel
                            && super::policy::route_fingerprint_is_global_preaccel(
                                &hit.route_fingerprint,
                            )
                        {
                            cleared_silent_keys.push((gid.clone(), hit.node_id.clone()));
                            false
                        } else {
                            true
                        }
                    });
                    pending_silent_drop_first_strikes.retain(|gid, hit| {
                        if hit.uses_domestic_preaccel
                            && super::policy::route_fingerprint_is_global_preaccel(
                                &hit.route_fingerprint,
                            )
                        {
                            cleared_silent_keys.push((gid.clone(), hit.node_id.clone()));
                            false
                        } else {
                            true
                        }
                    });
                    for (gid, nid) in cleared_silent_keys {
                        silent_drop_detector.clear_strikes_for(&gid, &nid);
                        st.clear_silent_drop_first_strike(&gid, &nid);
                    }
                    has_pending_storms = !pending_storms.is_empty();
                    has_pending_silent_drops = !pending_silent_drops.is_empty()
                        || !pending_silent_drop_first_strikes.is_empty();
                    has_urgent_alerts =
                        has_pending_storms || has_pending_l1_stalls || has_pending_silent_drops;
                }
                if let Some(mut receipt) = wave_review_receipt {
                    let target_group_for_verify: Option<String> = match &receipt.observation {
                        super::relay_wave_book::WaveReviewObservation::ControlHealthy {
                            reference_group_id,
                            ..
                        }
                        | super::relay_wave_book::WaveReviewObservation::AllComparedFailed {
                            reference_group_id,
                            ..
                        } => Some(reference_group_id.clone()),
                        _ => None,
                    };
                    let (live_group_active, live_names) = if let Some(ref target_gid) =
                        target_group_for_verify
                        && !relay_mitigated_or_grace
                    {
                        match resolve_live_wave_group_active_map(&st, &cfg).await {
                            Some((map_ver, active_map, names, uncertain_groups))
                                if st.is_routing_version(map_ver) =>
                            {
                                if uncertain_groups.contains(target_gid) {
                                    // Controller carrier identity was temporarily unreadable for
                                    // this exact group; retry within original TTL instead of
                                    // retiring a valid wave as missing.
                                    receipt.observation =
                                        super::relay_wave_book::WaveReviewObservation::Busy {
                                            probe_started: true,
                                        };
                                    (HashMap::new(), HashMap::new())
                                } else {
                                    (active_map, names)
                                }
                            }
                            _ => {
                                receipt.observation =
                                    super::relay_wave_book::WaveReviewObservation::Busy {
                                        probe_started: true,
                                    };
                                (HashMap::new(), HashMap::new())
                            }
                        }
                    } else {
                        (HashMap::new(), HashMap::new())
                    };
                    let cur_ver = st.routing_snapshot().0;
                    match relay_wave_book.apply_receipt(
                        receipt,
                        Instant::now(),
                        cur_ver,
                        &live_group_active,
                        relay_mitigated_or_grace,
                        st.has_recent_direct_outage(),
                    ) {
                        WaveApplyOutcome::NoAction => {}
                        WaveApplyOutcome::RelayFaultCleared { active_relay_name } => {
                            // Keep all four books (wave book, detector, parked hits, AND pending
                            // mailbox) symmetrically consistent for THIS faulty carrier without
                            // wiping unrelated independent affinity carriers.
                            silent_drop_detector.clear_strikes_for_relay(&active_relay_name);
                            cloud_review_parked_silent_drops.retain(|_, (_, hit)| {
                                !super::policy::route_fingerprint_uses_concrete_relay(
                                    &hit.route_fingerprint,
                                    &active_relay_name,
                                    None,
                                )
                            });
                            pending_silent_drops.retain(|_, hit| {
                                !super::policy::route_fingerprint_uses_concrete_relay(
                                    &hit.route_fingerprint,
                                    &active_relay_name,
                                    None,
                                )
                            });
                            pending_silent_drop_first_strikes.retain(|gid, hit| {
                                let uses_faulty = super::policy::route_fingerprint_uses_concrete_relay(
                                    &hit.route_fingerprint,
                                    &active_relay_name,
                                    None,
                                );
                                if uses_faulty {
                                    st.clear_silent_drop_first_strike(gid, &hit.node_id);
                                }
                                !uses_faulty
                            });
                            has_pending_silent_drops = !pending_silent_drops.is_empty()
                                || !pending_silent_drop_first_strikes.is_empty();
                            has_urgent_alerts = has_pending_storms
                                || has_pending_l1_stalls
                                || has_pending_silent_drops;
                        }
                        WaveApplyOutcome::Observed {
                            group_id,
                            node_id,
                            strikes_in_window,
                            stats,
                            evidence_label,
                        } => {
                            let (gname, nname) = live_names
                                .get(&group_id)
                                .map(|(g, n)| (g.as_str(), n.as_str()))
                                .unwrap_or((group_id.as_str(), node_id.as_str()));
                            st.log_app_event(
                                "warning",
                                "自动切优",
                                &format!(
                                    "经「{evidence_label}」复核排除单边中转故障，分组「{gname}」现役节点「{nname}」刚才的长连接骤降（{} 条跌去 {} 条）记为 15 分钟内第 {strikes_in_window} 次观察，暂保持现役",
                                    stats.prev_established, stats.dropped_count
                                ),
                            );
                        }
                        WaveApplyOutcome::Confirmed {
                            hit,
                            evidence_label,
                        } => {
                            let (gname, nname) = live_names
                                .get(&hit.group_id)
                                .map(|(g, n)| (g.as_str(), n.as_str()))
                                .unwrap_or((hit.group_id.as_str(), hit.node_id.as_str()));
                            st.log_app_event(
                                "warning",
                                "自动切优",
                                &format!(
                                    "经「{evidence_label}」复核排除单边中转故障，分组「{gname}」现役节点「{nname}」15 分钟内第 {} 次出现非计划活跃长连接静默骤降（{} 条跌去 {} 条），立即触发无责切优复核",
                                    hit.strikes_in_window, hit.prev_established, hit.dropped_count
                                ),
                            );
                            cloud_review_parked_silent_drops.remove(&hit.group_id);
                            pending_silent_drops.insert(hit.group_id.clone(), hit);
                            has_pending_silent_drops = !pending_silent_drops.is_empty();
                            has_urgent_alerts = has_pending_storms
                                || has_pending_l1_stalls
                                || has_pending_silent_drops;
                        }
                    }
                }
                if st.shutting_down.load(Ordering::SeqCst)
                    || st.probe_running.load(Ordering::SeqCst)
                {
                    requeue_pending_l1_stalls(&st, std::mem::take(&mut pending_l1_stalls));
                    continue;
                }
            }

            // Skip overseas probing on this tick if:
            // - a deferred cross-cloud retry is armed (or just converged early on a non-routine wake)
            //   with no new urgent overseas alerts; OR
            // - we were woken solely by a non-routine signal / midpoint sample whose alerts already
            //   cleared, or the domestic relay just switched/degraded.
            let deferred_early_converged =
                deferred_wake && !routine_due && !woken_by_signal && !has_urgent_alerts;
            if !has_sub_reconcile
                && ((deferred_slot.is_active() && !has_urgent_alerts)
                    || deferred_early_converged
                    || should_skip_tick_after_wake(
                        (!routine_due)
                            && (woken_by_signal
                                || midpoint_silent_drop_tick
                                || has_due_wave_ticket
                                || has_suspect_e2e_request),
                        has_pending_storms || has_pending_silent_drops,
                        has_pending_l1_stalls,
                        relay_guard_outcome == PreAccelGuardTickOutcome::MitigatedFaultyRelay
                            && !has_urgent_alerts,
                    ))
            {
                // Yield one full routine interval after `MitigatedFaultyRelay` so the domestic
                // failover stabilizes before the next overseas sweep (never 250ms busy-reentry);
                // only keep an owed `routine_due` pending while `deferred_cross_cloud` is armed.
                if routine_due && !deferred_slot.is_active() {
                    next_routine_tick_at =
                        Instant::now() + Duration::from_secs(WATCHDOG_INTERVAL_SECS);
                }
                requeue_pending_l1_stalls(&st, std::mem::take(&mut pending_l1_stalls));
                continue;
            }

            // Now that a due routine sweep is actually proceeding (not suppressed by a deferred
            // retry), advance the 25s routine deadline cleanly.
            if routine_due {
                next_routine_tick_at =
                    Instant::now() + Duration::from_secs(WATCHDOG_INTERVAL_SECS);
            }

            // Guard #1: suppress routine probing & reset failure counters whenever sustained
            // high-throughput traffic (>= 256 KiB/s within the 10s sliding window) is active and
            // no urgent alert (session storm or L1 stall blackhole) is pending. Still allow a
            // throttled read-only recovery probe for active nodes stuck in Failed/Degraded so
            // post-outage red badges self-clear.
            if !has_sub_reconcile
                && should_suppress_watchdog_for_high_throughput(high_throughput, has_urgent_alerts)
            {
                consecutive_fail_counts.clear();
                consecutive_degraded_counts.clear();
                maybe_refresh_stale_unhealthy_active_nodes_during_high_throughput(
                    &app_h,
                    &st,
                    &cfg,
                    &http_client,
                    &ctrl_host,
                    rt.controller_port,
                    &secret,
                    &mut last_ht_recovery_refresh_at,
                    &mut failed_group_backoff_until,
                )
                .await;
                tracing::debug!(
                    "group strategy watchdog skipped routine round: active high-throughput transfer detected"
                );
                continue;
            }

            // Restrict any non-routine, non-reconcile round (including deferred + silent-drop
            // combined wakeups) or high-throughput urgent round strictly to affected groups so
            // unrelated groups are NEVER swept off-cadence.
            let urgent_only_round =
                (!routine_due && !has_sub_reconcile) || (high_throughput && has_urgent_alerts);
            let (round_version, topology) = st.routing_snapshot();

            // Single-node mode: run one read-only dual 204 health check (no failover) so the
            // home page and floating capsule always receive fresh real-time latency.
            if cfg.route_mode == RouteTargetMode::Single {
                consecutive_fail_counts.clear();
                consecutive_degraded_counts.clear();
                if urgent_only_round && !has_urgent_alerts {
                    if high_throughput {
                        maybe_refresh_stale_unhealthy_active_nodes_during_high_throughput(
                            &app_h,
                            &st,
                            &cfg,
                            &http_client,
                            &ctrl_host,
                            rt.controller_port,
                            &secret,
                            &mut last_ht_recovery_refresh_at,
                            &mut failed_group_backoff_until,
                        )
                        .await;
                    }
                    continue;
                }
                let single_target: Option<(String, String)> = st.storage.lock().ok().and_then(|db| {
                    let nodes = db.list_node_summaries().ok()?;
                    let active = cfg
                        .active_single_node_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .and_then(|id| nodes.iter().find(|n| n.id == id && n.enabled))
                        .or_else(|| nodes.iter().find(|n| n.enabled))?;
                    let compiled = st.resolve_compiled_proxy_name(&active.id, &active.name);
                    Some((active.id.clone(), compiled))
                });
                if let Some((node_id, compiled_proxy)) = single_target {
                    if !route_guard::usable(&topology, &node_id) {
                        continue;
                    }
                    let health = probe_compiled_proxy_dual_health_with_retry(
                        &http_client,
                        &ctrl_host,
                        rt.controller_port,
                        &secret,
                        &compiled_proxy,
                        WATCHDOG_ACTIVE_PROBE_TIMEOUT_MS,
                        &st.shutting_down,
                    )
                    .await;
                    if !st.shutting_down.load(Ordering::SeqCst)
                        && !st.probe_running.load(Ordering::SeqCst)
                        && (has_urgent_alerts || !is_watchdog_high_throughput(&st))
                    {
                        let gate = route_guard::evaluate_active(
                            &app_h, &st, &node_id, round_version, health, has_urgent_alerts,
                            pending_storms.contains_key("PROXY") || pending_storms.contains_key("GLOBAL"), false, false,
                        ).await.gate;
                        if gate.may_charge() && st.is_routing_version(round_version) {
                            let (rt_h, rt_ms) = dual_health_to_runtime(health);
                            st.record_node_health_probe(&node_id, rt_h, rt_ms);
                        }
                        commands::emit_runtime_snapshot(&app_h, &st);
                    }
                }
                continue;
            }

            // Snapshot groups & lightweight node summaries under a brief sync lock; NEVER hold across `.await`.
            let snapshot_res = st.storage.lock().ok().map(|db| {
                (
                    db.list_multi_groups().unwrap_or_default(),
                    db.list_node_summaries().unwrap_or_default(),
                )
            });
            let Some((groups, nodes)) = snapshot_res else {
                requeue_pending_l1_stalls(&st, std::mem::take(&mut pending_l1_stalls));
                continue;
            };
            if groups.is_empty() || nodes.is_empty() {
                continue;
            }

            let primary_gid = cfg
                .active_group_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .and_then(|aid| groups.iter().find(|g| g.id == aid && !topology.chain_only_group_ids.contains(aid)).map(|g| g.id.clone()))
                .or_else(|| groups.iter().find(|group| !topology.chain_only_group_ids.contains(&group.id)).map(|g| g.id.clone()));

            let mut failover_groups: Vec<MultiGroup> = Vec::new();
            let mut readonly_groups: Vec<MultiGroup> = Vec::new();
            for g in &groups {
                let is_primary = primary_gid.as_deref() == Some(g.id.as_str());
                let front = route_guard::pure_front(&topology, g);
                if !(is_primary || g.independent_routing || front) {
                    continue;
                }
                let supports_failover = matches!(
                    g.mode,
                    MultiGroupMode::StickyBest | MultiGroupMode::ConditionalPool
                ) && if front {
                    topology.group_members.get(&g.id).is_some_and(|members| members.len() >= 2)
                } else {
                    commands::count_enabled_group_members_from_summaries(g, &nodes) >= 2
                };
                if supports_failover {
                    if !failover_groups.iter().any(|existing| existing.id == g.id) {
                        failover_groups.push(g.clone());
                    }
                } else if !readonly_groups.iter().any(|existing| existing.id == g.id) {
                    readonly_groups.push(g.clone());
                }
            }

            failover_groups.sort_by_key(|group| !route_guard::pure_front(&topology, group));
            consecutive_fail_counts
                .retain(|gid, _| failover_groups.iter().any(|g| &g.id == gid));
            consecutive_degraded_counts
                .retain(|gid, _| failover_groups.iter().any(|g| &g.id == gid));
            last_auto_switch_at.retain(|gid, _| failover_groups.iter().any(|g| &g.id == gid));
            failed_group_backoff_until.retain(|gid, until| {
                Instant::now() < *until && failover_groups.iter().any(|g| &g.id == gid)
            });
            last_checked_node.retain(|gid, _| failover_groups.iter().any(|g| &g.id == gid));
            last_actual_switch_into_node
                .retain(|gid, _| failover_groups.iter().any(|g| &g.id == gid));
            let retain_now = Instant::now();
            let valid_failover_gids: HashSet<String> =
                failover_groups.iter().map(|g| g.id.clone()).collect();
            st.retain_recently_switched_out(retain_now, &valid_failover_gids);
            st.retain_recent_failover_departures(retain_now, &valid_failover_gids);
            storm_strikes.retain(|(gid, _), strikes| {
                while let Some(&front) = strikes.front() {
                    if retain_now.saturating_duration_since(front) > WATCHDOG_STORM_STRIKE_WINDOW {
                        strikes.pop_front();
                    } else {
                        break;
                    }
                }
                !strikes.is_empty() && failover_groups.iter().any(|g| &g.id == gid)
            });
            emergency_escapes.retain(|gid, escapes| {
                while let Some(&front) = escapes.front() {
                    if retain_now.saturating_duration_since(front)
                        > WATCHDOG_BAD_BACKUP_ESCAPE_WINDOW
                    {
                        escapes.pop_front();
                    } else {
                        break;
                    }
                }
                !escapes.is_empty() && failover_groups.iter().any(|g| &g.id == gid)
            });

            if failover_groups.is_empty() && readonly_groups.is_empty() {
                continue;
            }

            let mut should_emit_runtime = false;
            let active_business_nodes: HashSet<_> = groups.iter()
                .filter(|candidate| !topology.chain_only_group_ids.contains(&candidate.id)
                    && (primary_gid.as_ref() == Some(&candidate.id) || candidate.independent_routing))
                .filter_map(|candidate| commands::resolve_valid_group_active_node_summary(candidate, &nodes))
                .map(|active| active.id.clone())
                .collect();

            // Read-only latency refresh for single-member groups and non-failover active groups
            // (skipped on targeted urgent wakeups to keep urgent probing zero-overhead).
            if !urgent_only_round || has_urgent_alerts {
                for group in &readonly_groups {
                let name = topology.group_names.get(&group.id).unwrap_or(&group.name);
                let storm = pending_storms.contains_key(name)
                    || (primary_gid.as_ref() == Some(&group.id)
                        && (pending_storms.contains_key("PROXY") || pending_storms.contains_key("GLOBAL")));
                let urgent = storm || pending_l1_stalls.contains_key(&group.id);
                if urgent_only_round && !urgent {
                    continue;
                }
                if st.shutting_down.load(Ordering::SeqCst)
                    || st.probe_running.load(Ordering::SeqCst)
                    || (!urgent && is_watchdog_high_throughput(&st))
                {
                    break;
                }
                let Some(active_node) =
                    commands::resolve_valid_group_active_node_summary(group, &nodes)
                else {
                    continue;
                };
                if !route_guard::usable(&topology, &active_node.id) {
                    continue;
                }
                let compiled_proxy =
                    st.resolve_compiled_proxy_name(&active_node.id, &active_node.name);
                let health = probe_compiled_proxy_dual_health_with_retry(
                    &http_client,
                    &ctrl_host,
                    rt.controller_port,
                    &secret,
                    &compiled_proxy,
                    WATCHDOG_ACTIVE_PROBE_TIMEOUT_MS,
                    &st.shutting_down,
                )
                .await;
                if !st.shutting_down.load(Ordering::SeqCst)
                    && !st.probe_running.load(Ordering::SeqCst)
                    && (urgent || !is_watchdog_high_throughput(&st))
                {
                    if route_guard::pure_front(&topology, group) {
                        if matches!(health, DualProbeHealth::FullHealthy(_)) {
                            route_guard::record_passive(&st, round_version, &active_node.id, health);
                        }
                        continue;
                    }
                    let gate = route_guard::evaluate_active(
                        &app_h, &st, &active_node.id, round_version, health, urgent, storm, false, true,
                    ).await.gate;
                    if gate.may_charge() && st.is_routing_version(round_version) {
                        let (rt_h, rt_ms) = dual_health_to_runtime(health);
                        st.record_node_health_probe(&active_node.id, rt_h, rt_ms);
                    }
                    commands::emit_runtime_snapshot(&app_h, &st);
                }
            }
            }

            let mut handled_any_urgent_group = false;
            let mut aborted_for_probe = false;
            let mut deferred_silent_drops: HashMap<String, super::silent_drop::SilentDropHit> =
                HashMap::new();

            for group in failover_groups {
                if st.shutting_down.load(Ordering::SeqCst)
                    || st.probe_running.load(Ordering::SeqCst)
                {
                    if st.probe_running.load(Ordering::SeqCst) {
                        aborted_for_probe = true;
                    }
                    requeue_pending_l1_stalls(&st, std::mem::take(&mut pending_l1_stalls));
                    break;
                }
                let g_proxy_name = if let Some(name) = topology.group_names.get(&group.id) {
                    name.as_str()
                } else if group.name.trim().is_empty() {
                    group.id.as_str()
                } else {
                    group.name.trim()
                };
                let is_primary_group = primary_gid.as_deref() == Some(group.id.as_str());
                let storm_alert = pending_storms.remove(g_proxy_name).or_else(|| {
                    if is_primary_group {
                        pending_storms
                            .remove("PROXY")
                            .or_else(|| pending_storms.remove("GLOBAL"))
                    } else {
                        None
                    }
                });
                let l1_stall_active_id = pending_l1_stalls.remove(&group.id);
                let silent_drop_hit = pending_silent_drops
                    .remove(&group.id)
                    .filter(|h| {
                        h.confirmed_for_failover
                            && h.routing_version == round_version
                            && h.sampled_at.elapsed() <= SILENT_DROP_HIT_MAX_AGE
                    });
                let first_silent_drop_hit = if silent_drop_hit.is_none() {
                    pending_silent_drop_first_strikes
                        .remove(&group.id)
                        .filter(|h| {
                            !h.confirmed_for_failover
                                && h.routing_version == round_version
                                && h.sampled_at.elapsed() <= SILENT_DROP_HIT_MAX_AGE
                        })
                } else {
                    pending_silent_drop_first_strikes.remove(&group.id);
                    None
                };
                let has_l1_stall_for_group = l1_stall_active_id.is_some();
                let has_silent_drop_for_group =
                    silent_drop_hit.is_some() || first_silent_drop_hit.is_some();
                let has_urgent_for_group =
                    storm_alert.is_some() || has_l1_stall_for_group || has_silent_drop_for_group;
                if has_urgent_for_group {
                    handled_any_urgent_group = true;
                }
                if urgent_only_round && !has_urgent_for_group && !has_sub_reconcile {
                    continue;
                }
                if !has_urgent_for_group && !has_sub_reconcile && is_watchdog_high_throughput(&st) {
                    if pending_storms.is_empty()
                        && pending_l1_stalls.is_empty()
                        && pending_silent_drops.is_empty()
                        && pending_silent_drop_first_strikes.is_empty()
                    {
                        consecutive_fail_counts.clear();
                        consecutive_degraded_counts.clear();
                        break;
                    }
                    consecutive_fail_counts.remove(&group.id);
                    consecutive_degraded_counts.remove(&group.id);
                    continue;
                }
                let Some(active_node) =
                    commands::resolve_valid_group_active_node_summary(&group, &nodes)
                else {
                    continue;
                };
                if last_checked_node.get(&group.id).map(String::as_str)
                    != Some(active_node.id.as_str())
                {
                    consecutive_fail_counts.remove(&group.id);
                    consecutive_degraded_counts.remove(&group.id);
                    failed_group_backoff_until.remove(&group.id);
                    st.set_group_backoff_until(&group.id, None);
                    if last_actual_switch_into_node
                        .get(&group.id)
                        .is_some_and(|(nid, _)| nid != &active_node.id)
                    {
                        last_actual_switch_into_node.remove(&group.id);
                    }
                    last_checked_node.insert(group.id.clone(), active_node.id.clone());
                }

                if !st.is_routing_version(round_version) {
                    continue;
                }

                // Step 0 (v0.3.6): Proactive graceful avoidance when the active node belongs to
                // a definitively exhausted/expired subscription (or has a broken/missing chain
                // upstream) while healthy alternatives exist in the same group — runs BEFORE
                // `route_guard::usable` so broken/Unresolved chains are immediately rotated out,
                // and also covers `pure_front` relay pools when their active front exhausts.
                let proactive_reason = st.storage.lock().ok().and_then(|db| {
                    let latest_nodes = db.list_nodes().ok()?;
                    let latest_subs = db.list_subscriptions().ok()?;
                    let now_utc = chrono::Utc::now();
                    let reason = commands::active_node_unavailable_reason_zh(
                        &active_node.id,
                        &latest_nodes,
                        &latest_subs,
                        &groups,
                        now_utc,
                    )?;
                    let (_, excl) = commands::effective_nodes_for_group_selection(
                        &group,
                        &latest_nodes,
                        &latest_subs,
                        &groups,
                        now_utc,
                    );
                    (!excl.all_excluded_fallback).then_some(reason)
                });
                if let Some(reason_zh) = proactive_reason {
                    if let Ok(Some(switched)) =
                        commands::reconcile_group_best_node_for_subscription_guard_internal(
                            &app_h,
                            &st,
                            &group.id,
                            &reason_zh,
                            true,
                        )
                        .await
                    {
                        let switched_at = Instant::now();
                        last_auto_switch_at.insert(group.id.clone(), switched_at);
                        last_actual_switch_into_node.insert(
                            group.id.clone(),
                            (switched.active_node_id.clone(), switched_at),
                        );
                        last_checked_node.insert(group.id.clone(), switched.active_node_id);
                        consecutive_fail_counts.remove(&group.id);
                        consecutive_degraded_counts.remove(&group.id);
                        should_emit_runtime = true;
                        continue;
                    }
                }

                // When this tick only penetrated Guard #1 / `urgent_only_round` for a Step 0
                // subscription/chain reconcile check, do not run routine 204 probing on this group.
                if (urgent_only_round && !has_urgent_for_group)
                    || (!has_urgent_for_group && is_watchdog_high_throughput(&st))
                {
                    continue;
                }

                if !route_guard::usable(&topology, &active_node.id) || !st.is_routing_version(round_version) {
                    continue;
                }

                let mut effective_active_id = active_node.id.clone();
                let mut probed_this_round: HashSet<String> = HashSet::new();
                let in_group_backoff = failed_group_backoff_until
                    .get(&group.id)
                    .is_some_and(|until| Instant::now() < *until);

                // Step 1: Active node dual 204 health check with retry-before-penalize (1500ms)
                // and runtime-health-aware failover when confirmed outage / sustained degradation.
                // Explicit active-node L1 TLS-stall alerts penetrate `in_group_backoff` so a
                // drained alert is never silently swallowed for the 15m throttle window.
                if should_run_watchdog_active_step(in_group_backoff, has_l1_stall_for_group)
                    || storm_alert.is_some()
                    || has_silent_drop_for_group
                {
                    let compiled_proxy =
                        st.resolve_compiled_proxy_name(&active_node.id, &active_node.name);
                    let health = probe_compiled_proxy_dual_health_with_retry(
                        &http_client,
                        &ctrl_host,
                        rt.controller_port,
                        &secret,
                        &compiled_proxy,
                        WATCHDOG_ACTIVE_PROBE_TIMEOUT_MS,
                        &st.shutting_down,
                    )
                    .await;
                    probed_this_round.insert(active_node.id.clone());

                    if st.shutting_down.load(Ordering::SeqCst)
                        || st.probe_running.load(Ordering::SeqCst)
                    {
                        if st.probe_running.load(Ordering::SeqCst) {
                            aborted_for_probe = true;
                        }
                        if let Some(ref nid) = l1_stall_active_id {
                            pending_l1_stalls.insert(group.id.clone(), nid.clone());
                        }
                        if let Some(hit) = silent_drop_hit
                            .filter(|h| {
                                st.is_routing_version(h.routing_version)
                                    && h.sampled_at.elapsed() <= SILENT_DROP_HIT_MAX_AGE
                            })
                        {
                            pending_silent_drops.insert(group.id.clone(), hit);
                        }
                        requeue_pending_l1_stalls(&st, std::mem::take(&mut pending_l1_stalls));
                        break;
                    }
                    // Guard #1 (re-check): abort routine penalty & failover if high-throughput
                    // transfer started during the probe (never suppress confirmed storm / L1-stall
                    // alerts or skip remaining urgent groups still waiting in pending queues).
                    if !has_urgent_for_group && is_watchdog_high_throughput(&st) {
                        tracing::debug!(
                            group = %group.name,
                            "group strategy watchdog aborted penalty/failover: high-throughput transfer active"
                        );
                        if pending_storms.is_empty()
                            && pending_l1_stalls.is_empty()
                            && pending_silent_drops.is_empty()
                        {
                            consecutive_fail_counts.clear();
                            consecutive_degraded_counts.clear();
                            break;
                        }
                        consecutive_fail_counts.remove(&group.id);
                        consecutive_degraded_counts.remove(&group.id);
                        continue;
                    }

                    if let Some(dependents) = topology.chain_group_dependents.get(&group.id)
                        .filter(|ids| route_guard::pure_front(&topology, &group)
                            || ids.iter().any(|id| active_business_nodes.contains(id)))
                    {
                        if matches!(health, DualProbeHealth::FullHealthy(_)) {
                            route_guard::record_passive(&st, round_version, &active_node.id, health);
                        }
                        if has_urgent_for_group || !matches!(health, DualProbeHealth::FullHealthy(_)) {
                            if let Some(landing) = dependents.iter().find(|id| active_business_nodes.contains(*id)) {
                                route_guard::evaluate_front_alert(
                                    &app_h, &st, landing, round_version, storm_alert.is_some(),
                                ).await;
                            }
                        }
                        consecutive_fail_counts.remove(&group.id);
                        consecutive_degraded_counts.remove(&group.id);
                        should_emit_runtime = true;
                        continue;
                    }
                    let l1_stall_matches_active =
                        l1_stall_active_id.as_deref() == Some(active_node.id.as_str());
                    // Lazily compute live silent-drop path fingerprint ONLY when a silent-drop hit
                    // actually exists for this group (avoids redundant SQLite locks & controller
                    // RPCs on every routine tick).
                    let current_silent_drop_fp =
                        if silent_drop_hit.is_some() || first_silent_drop_hit.is_some() {
                        let fallback_names: HashMap<&str, &str> = nodes
                            .iter()
                            .map(|n| (n.id.as_str(), n.name.as_str()))
                            .collect();
                        let enabled_relays_opt = st
                            .storage
                            .lock()
                            .ok()
                            .and_then(|db| db.list_preaccel_relays(true).ok());
                        if let Some(enabled_relays) = enabled_relays_opt {
                            let live_state =
                                resolve_live_preaccel_ctrl_state_for_fingerprint(&st, &cfg.preaccel)
                                    .await;
                            let info = super::policy::resolve_node_silent_drop_path_info_by_id(
                                &active_node.id,
                                &fallback_names,
                                &topology,
                                &groups,
                                &cfg.preaccel,
                                &enabled_relays,
                                round_version.core_session_id,
                                &live_state,
                            );
                            (!info.preaccel_identity_uncertain).then_some(info.route_fingerprint)
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    let mut silent_drop_matches_active =
                        match (silent_drop_hit.as_ref(), current_silent_drop_fp.as_deref()) {
                            (Some(h), Some(fp)) => {
                                h.node_id == active_node.id
                                    && h.sampled_at.elapsed() <= SILENT_DROP_HIT_MAX_AGE
                                    && h.route_fingerprint == fp
                            }
                            _ => false,
                        };
                    let mut first_silent_drop_matches_active =
                        match (first_silent_drop_hit.as_ref(), current_silent_drop_fp.as_deref()) {
                            (Some(h), Some(fp)) => {
                                h.node_id == active_node.id
                                    && h.sampled_at.elapsed() <= SILENT_DROP_HIT_MAX_AGE
                                    && h.route_fingerprint == fp
                            }
                            _ => false,
                        };
                    let confirmed_silent_drop = silent_drop_matches_active;
                    let chain_front_deadlock_escaped = silent_drop_hit
                        .as_ref()
                        .is_some_and(|h| confirmed_silent_drop && h.escalated_from_chain_front);
                    let route_guard::ActiveRouteEvaluation {
                        gate,
                        upstream_verified_single_path,
                        observed_upstream_selections,
                        upstream_has_cloud,
                        clear_storm_strikes_on_hold,
                        preserve_strikes_on_pending_front_switch,
                        park_silent_drop_on_pending_cloud_review,
                        defer_silent_drop_on_unowned_cloud_review,
                        pending_cloud_id,
                    } = route_guard::evaluate_active_with_silent_drop(
                        &app_h,
                        &st,
                        &active_node.id,
                        round_version,
                        health,
                        has_urgent_for_group,
                        storm_alert.is_some() || confirmed_silent_drop,
                        l1_stall_matches_active,
                        true,
                        confirmed_silent_drop,
                        chain_front_deadlock_escaped,
                    )
                    .await;
                    if !gate.may_recover() || !st.is_routing_version(round_version) {
                        if st.probe_running.load(Ordering::SeqCst) {
                            aborted_for_probe = true;
                            if let Some(ref nid) = l1_stall_active_id {
                                pending_l1_stalls.insert(group.id.clone(), nid.clone());
                            }
                            if let Some(hit) = silent_drop_hit
                                .filter(|h| {
                                    st.is_routing_version(h.routing_version)
                                        && h.sampled_at.elapsed() <= SILENT_DROP_HIT_MAX_AGE
                                })
                            {
                                pending_silent_drops.insert(group.id.clone(), hit);
                            }
                            requeue_pending_l1_stalls(&st, std::mem::take(&mut pending_l1_stalls));
                        } else if park_silent_drop_on_pending_cloud_review
                            && st.is_routing_version(round_version)
                            && let Some(cid) = pending_cloud_id
                        {
                            // Park the original confirmed silent-drop hit bound to the exact
                            // `cloud_id` (without rewriting TTL) until the pending stale-cloud
                            // review finishes, avoiding busy-reentry and cross-cloud mis-replay.
                            if let Some(hit) = silent_drop_hit.filter(|h| {
                                st.is_routing_version(h.routing_version)
                                    && h.sampled_at.elapsed() <= SILENT_DROP_HIT_MAX_AGE
                            }) {
                                cloud_review_parked_silent_drops
                                    .insert(group.id.clone(), (cid, hit));
                            }
                        } else if defer_silent_drop_on_unowned_cloud_review
                            && st.is_routing_version(round_version)
                            && let Some(hit) = silent_drop_hit.filter(|h| {
                                st.is_routing_version(h.routing_version)
                                    && h.sampled_at.elapsed() <= SILENT_DROP_HIT_MAX_AGE
                            })
                        {
                            // Strictly gated to confirmed silent-drop hits held solely because a
                            // sibling review is pending on the same cloud without owning a
                            // dedicated target review: defer within original 90s TTL (never
                            // re-queuing drifted hits or unrelated non-cloud Holds).
                            deferred_silent_drops.entry(group.id.clone()).or_insert(hit);
                        }
                        consecutive_fail_counts.remove(&group.id);
                        consecutive_degraded_counts.remove(&group.id);
                        let routing_changed_beyond_pending = !st.is_routing_version(round_version)
                            && !(preserve_strikes_on_pending_front_switch
                                && route_guard::same_switch(round_version, st.routing_snapshot().0));
                        if clear_storm_strikes_on_hold || routing_changed_beyond_pending {
                            storm_strikes.remove(&(group.id.clone(), active_node.id.clone()));
                            silent_drop_detector.clear_strikes_for(&group.id, &active_node.id);
                            st.clear_silent_drop_first_strike(&group.id, &active_node.id);
                            relay_wave_book.clear_for_group_node(&group.id, &active_node.id);
                            cloud_review_parked_silent_drops.remove(&group.id);
                        }
                        should_emit_runtime = true;
                        continue;
                    }
                    let charge_exit = gate.may_charge();
                    if charge_exit {
                        let (rt_health, rt_ms) = dual_health_to_runtime(health);
                        st.record_node_health_probe(&active_node.id, rt_health, rt_ms);
                    }
                    should_emit_runtime = true;

                    let now_tick = Instant::now();
                    let cooldown = Duration::from_secs(group.cooldown_sec.max(45));
                    let local_elapsed = last_auto_switch_at.get(&group.id).map(Instant::elapsed);
                    let shared_elapsed = st.group_last_auto_switch_elapsed(&group.id);
                    let local_cooldown_elapsed = local_elapsed.is_none_or(|e| e >= cooldown);
                    let shared_cooldown_elapsed = shared_elapsed.is_none_or(|e| e >= cooldown);
                    let cooldown_elapsed = local_cooldown_elapsed && shared_cooldown_elapsed;
                    let local_switched_in_elapsed = last_actual_switch_into_node
                        .get(&group.id)
                        .filter(|(nid, _)| nid == &active_node.id)
                        .map(|(_, ts)| now_tick.saturating_duration_since(*ts));
                    let shared_switched_in_elapsed = st.group_last_auto_switch_into_elapsed(
                        &group.id,
                        &active_node.id,
                        now_tick,
                    );
                    let switched_into_active_elapsed =
                        match (local_switched_in_elapsed, shared_switched_in_elapsed) {
                            (Some(a), Some(b)) => Some(a.min(b)),
                            (Some(a), None) => Some(a),
                            (None, Some(b)) => Some(b),
                            (None, None) => None,
                        };
                    let required_failures = commands::group_watchdog_failure_threshold(&group);

                    let mut cur_fails = consecutive_fail_counts.get(&group.id).copied().unwrap_or(0);
                    let mut cur_degraded = consecutive_degraded_counts
                        .get(&group.id)
                        .copied()
                        .unwrap_or(0);
                    let strike_key = (group.id.clone(), active_node.id.clone());
                    let prior_valid_strikes = storm_strikes.get(&strike_key).map_or(0, |strikes| {
                        strikes
                            .iter()
                            .filter(|&&ts| {
                                now_tick.saturating_duration_since(ts)
                                    <= WATCHDOG_STORM_STRIKE_WINDOW
                            })
                            .count()
                    });
                    let severe_session_create = storm_alert
                        .as_ref()
                        .is_some_and(|alert| alert.severe_session_create);
                    let escape_budget_available = count_recent_bad_backup_escapes(
                        emergency_escapes.get(&group.id),
                        now_tick,
                    ) < WATCHDOG_BAD_BACKUP_MAX_ESCAPES_PER_WINDOW;
                    let exit_fault_attributable = charge_exit || upstream_verified_single_path;
                    let recently_switched_in_dud_window = !in_group_backoff
                        && escape_budget_available
                        && exit_fault_attributable
                        && switched_into_active_elapsed.is_some_and(|elapsed| {
                            elapsed >= Duration::from_secs(WATCHDOG_BAD_BACKUP_ESCAPE_MIN_SECS)
                                && elapsed <= WATCHDOG_BAD_BACKUP_ESCAPE_WINDOW
                        });
                    // Re-verify live domestic pre-acceleration path IMMEDIATELY after awaiting
                    // `route_guard` and BEFORE computing cooldown escape / rapid-dud / tick
                    // decisions, so a drifted carrier or expired silent-drop hit can NEVER grant
                    // cooldown exemption to a non-matching base trigger either.
                    if silent_drop_matches_active || first_silent_drop_matches_active {
                        let latest_preaccel_cfg = st.snapshot_config().preaccel.clone();
                        if silent_drop_matches_active {
                            silent_drop_matches_active = match silent_drop_hit.as_ref() {
                                Some(hit) => {
                                    reverify_silent_drop_path_matches(
                                        &st,
                                        &latest_preaccel_cfg,
                                        hit,
                                        &active_node.id,
                                        &nodes,
                                        &topology,
                                        &groups,
                                        round_version,
                                    )
                                    .await
                                }
                                None => false,
                            };
                        }
                        if first_silent_drop_matches_active {
                            first_silent_drop_matches_active = match first_silent_drop_hit.as_ref()
                            {
                                Some(hit) => {
                                    reverify_silent_drop_path_matches(
                                        &st,
                                        &latest_preaccel_cfg,
                                        hit,
                                        &active_node.id,
                                        &nodes,
                                        &topology,
                                        &groups,
                                        round_version,
                                    )
                                    .await
                                }
                                None => false,
                            };
                        }
                        if !st.is_routing_version(round_version) {
                            continue;
                        }
                    }
                    let (effective_cooldown_elapsed, used_emergency_escape) =
                        resolve_effective_watchdog_cooldown_elapsed_with_signal(
                            cooldown_elapsed,
                            in_group_backoff,
                            switched_into_active_elapsed,
                            health,
                            storm_alert.is_some() || silent_drop_matches_active,
                            severe_session_create && exit_fault_attributable,
                            prior_valid_strikes,
                            emergency_escapes.get(&group.id),
                            now_tick,
                        );
                    let used_immediate_dud_escape = recently_switched_in_dud_window
                        && severe_session_create
                        && matches!(health, DualProbeHealth::FullHealthy(_))
                        && prior_valid_strikes == 0;
                    let relay_reviewed_silent_drop = silent_drop_hit
                        .as_ref()
                        .is_some_and(|h| silent_drop_matches_active && h.relay_reviewed);
                    let treat_as_rapid_dud = (used_emergency_escape || used_immediate_dud_escape)
                        && (storm_alert.is_some() || !relay_reviewed_silent_drop);
                    let tick_decision =
                        if gate == route_guard::Gate::ConfirmedLanding && effective_cooldown_elapsed
                        {
                            cur_fails = cur_fails.saturating_add(1);
                            cur_degraded = 0;
                            WatchdogTickDecision::Trigger(WatchdogFailoverTrigger::TotalOutage {
                                fail_count: cur_fails,
                            })
                        } else if gate.may_recover() && storm_alert.is_some() {
                            let strikes_entry = storm_strikes.entry(strike_key).or_default();
                            evaluate_storm_assisted_tick_with_context(
                                health,
                                storm_alert.as_ref(),
                                &mut cur_fails,
                                &mut cur_degraded,
                                required_failures,
                                effective_cooldown_elapsed,
                                recently_switched_in_dud_window,
                                strikes_entry,
                                now_tick,
                            )
                        } else {
                            evaluate_watchdog_active_health_tick(
                                health,
                                &mut cur_fails,
                                &mut cur_degraded,
                                required_failures,
                                effective_cooldown_elapsed,
                            )
                        };
                    if cur_fails == 0 {
                        consecutive_fail_counts.remove(&group.id);
                    } else {
                        consecutive_fail_counts.insert(group.id.clone(), cur_fails);
                    }
                    if cur_degraded == 0 {
                        consecutive_degraded_counts.remove(&group.id);
                    } else {
                        consecutive_degraded_counts.insert(group.id.clone(), cur_degraded);
                    }

                    let base_trigger = match tick_decision {
                        WatchdogTickDecision::HoldHealthy => None,
                        WatchdogTickDecision::HoldTransient { count, threshold } => {
                            tracing::debug!(
                                group = %group.name,
                                node = %active_node.name,
                                count,
                                threshold,
                                "group strategy watchdog observed transient anomaly (holding)"
                            );
                            None
                        }
                        WatchdogTickDecision::HoldStormFirstStrike {
                            burst_count,
                            window_secs,
                            strikes,
                        } => {
                            let win_desc =
                                super::policy::format_storm_window_desc(window_secs, burst_count);
                            let fast_standby_ready = if cooldown_elapsed {
                                let check_now = Instant::now();
                                let switch_out_cd = st
                                    .active_recently_switched_out_for_group(&group.id, check_now);
                                let pool_snap = st.snapshot_node_health_pool();
                                st.storage
                                    .lock()
                                    .ok()
                                    .and_then(|db| {
                                        let latest_group =
                                            db.get_multi_group(&group.id).ok().flatten()?;
                                        let latest_nodes = db.list_nodes().ok()?;
                                        let latest_subs = db.list_subscriptions().unwrap_or_default();
                                        let now_utc = chrono::Utc::now();
                                        let (effective_nodes, _) =
                                            commands::effective_nodes_for_group_selection(
                                                &latest_group,
                                                &latest_nodes,
                                                &latest_subs,
                                                &groups,
                                                now_utc,
                                            );
                                        let node_ids: Vec<String> =
                                            latest_nodes.iter().map(|n| n.id.clone()).collect();
                                        let snaps = db
                                            .get_probe_snapshots_batch(
                                                &node_ids,
                                                latest_group.primary_probe_id.as_deref(),
                                            )
                                            .unwrap_or_default();
                                        Some(has_verified_fast_clean_standby(
                                            &latest_group,
                                            &active_node.id,
                                            &effective_nodes,
                                            &snaps,
                                            &cfg.account_guard.protected_services,
                                            cfg.account_guard.stale_snapshot_min,
                                            &switch_out_cd,
                                            &pool_snap,
                                            check_now,
                                            now_utc,
                                        ))
                                    })
                                    .unwrap_or(false)
                            } else {
                                false
                            };
                            if fast_standby_ready {
                                st.log_app_event(
                                    "warning",
                                    "自动切优",
                                    &format!(
                                        "分组「{}」当前节点「{}」出现连接断流风暴（{win_desc}），热备池已握有新鲜验绿高速备用，跳过 15 分钟观察窗立即切离并按组策略清理旧连",
                                        group.name, compiled_proxy
                                    ),
                                );
                                Some(WatchdogFailoverTrigger::RepeatedSessionStorm {
                                    burst_count,
                                    window_secs,
                                    strikes_in_window: strikes,
                                })
                            } else {
                                st.log_app_event(
                                    "warning",
                                    "自动切优",
                                    &format!(
                                        "分组「{}」当前节点「{}」出现连接断流风暴（{win_desc}），实时复测已自愈（15 分钟内第 {strikes} 次观察，暂保持当前节点）",
                                        group.name, compiled_proxy
                                    ),
                                );
                                None
                            }
                        }
                        WatchdogTickDecision::HoldCooldown => {
                            tracing::debug!(
                                group = %group.name,
                                node = %active_node.name,
                                "group strategy watchdog holding failover during cooldown"
                            );
                            None
                        }
                        WatchdogTickDecision::Trigger(trigger) => Some(trigger),
                    };
                    let mut first_silent_drop_recovery_only = false;
                    let mut first_silent_drop_fast_standby_skip = false;
                    let failover_trigger = if gate.may_recover() {
                        let with_l1 = resolve_l1_stall_override_trigger(
                            base_trigger,
                            l1_stall_active_id.as_deref(),
                            &active_node.id,
                        );
                        let mut resolved = resolve_silent_drop_override_trigger(
                            with_l1,
                            silent_drop_hit.as_ref().filter(|_| silent_drop_matches_active),
                            &active_node.id,
                            current_silent_drop_fp.as_deref().unwrap_or(""),
                            effective_cooldown_elapsed,
                        );
                        if resolved.is_none()
                            && first_silent_drop_matches_active
                            && let Some(first_hit) = first_silent_drop_hit.as_ref()
                        {
                            // Anchor probation age to `first_hit.sampled_at` (never post-probe `now_tick`),
                            // and require raw `cooldown_elapsed` so a 1st-strike review never borrows
                            // unrelated cooldown exemptions.
                            let sample_lag = now_tick.saturating_duration_since(first_hit.sampled_at);
                            let switched_in_at_sample = switched_into_active_elapsed
                                .and_then(|e| e.checked_sub(sample_lag));
                            let need_fast_standby_check = matches!(health, DualProbeHealth::FullHealthy(_))
                                && cooldown_elapsed
                                && escape_budget_available
                                && is_severe_first_silent_drop(
                                    first_hit,
                                    switched_in_at_sample,
                                );
                            let fast_standby_ready_for_sd = if need_fast_standby_check {
                                let check_now = Instant::now();
                                let switch_out_cd = st
                                    .active_recently_switched_out_for_group(&group.id, check_now);
                                let pool_snap = st.snapshot_node_health_pool();
                                st.storage
                                    .lock()
                                    .ok()
                                    .and_then(|db| {
                                        let latest_group =
                                            db.get_multi_group(&group.id).ok().flatten()?;
                                        let latest_nodes = db.list_nodes().ok()?;
                                        let latest_subs =
                                            db.list_subscriptions().unwrap_or_default();
                                        let now_utc = chrono::Utc::now();
                                        let (effective_nodes, _) =
                                            commands::effective_nodes_for_group_selection(
                                                &latest_group,
                                                &latest_nodes,
                                                &latest_subs,
                                                &groups,
                                                now_utc,
                                            );
                                        let node_ids: Vec<String> =
                                            latest_nodes.iter().map(|n| n.id.clone()).collect();
                                        let snaps = db
                                            .get_probe_snapshots_batch(
                                                &node_ids,
                                                latest_group.primary_probe_id.as_deref(),
                                            )
                                            .unwrap_or_default();
                                        Some(has_verified_fast_clean_standby(
                                            &latest_group,
                                            &active_node.id,
                                            &effective_nodes,
                                            &snaps,
                                            &cfg.account_guard.protected_services,
                                            cfg.account_guard.stale_snapshot_min,
                                            &switch_out_cd,
                                            &pool_snap,
                                            check_now,
                                            now_utc,
                                        ))
                                    })
                                    .unwrap_or(false)
                            } else {
                                false
                            };
                            if let Some((accel_trigger, is_fast_skip)) =
                                resolve_first_silent_drop_accelerated_trigger(
                                    None,
                                    Some(first_hit),
                                    &active_node.id,
                                    current_silent_drop_fp.as_deref().unwrap_or(""),
                                    health,
                                    cooldown_elapsed,
                                    switched_in_at_sample,
                                    fast_standby_ready_for_sd,
                                    escape_budget_available,
                                )
                            {
                                first_silent_drop_recovery_only = true;
                                first_silent_drop_fast_standby_skip = is_fast_skip;
                                let accel_msg = if is_fast_skip {
                                    format!(
                                        "分组「{}」现役节点「{}」高危首次静默骤降（{} 条跌去 {} 条），热备池已握有新鲜验绿高速备用，跳过 15 分钟观察窗立即安全切离",
                                        group.name,
                                        compiled_proxy,
                                        first_hit.prev_established,
                                        first_hit.dropped_count
                                    )
                                } else {
                                    format!(
                                        "分组「{}」现役节点「{}」首次静默骤降（{} 条跌去 {} 条）且实时双源复测已失稳（{}），跳过 15 分钟观察窗立即安全切离",
                                        group.name,
                                        compiled_proxy,
                                        first_hit.prev_established,
                                        first_hit.dropped_count,
                                        format_dual_probe_summary(health)
                                    )
                                };
                                st.log_app_event("warning", "自动切优", &accel_msg);
                                resolved = Some(accel_trigger);
                            }
                        }
                        if with_l1.is_none()
                            && resolved.is_none()
                            && silent_drop_matches_active
                            && !effective_cooldown_elapsed
                        {
                            if let Some(hit) = silent_drop_hit.as_ref().filter(|h| {
                                st.is_routing_version(h.routing_version)
                                    && h.sampled_at.elapsed() <= SILENT_DROP_HIT_MAX_AGE
                            }) {
                                deferred_silent_drops.insert(group.id.clone(), hit.clone());
                                tracing::info!(
                                    group = %group.name,
                                    node = %active_node.name,
                                    "silent-drop failover deferred within hit TTL while group switch cooldown is active"
                                );
                            } else {
                                tracing::info!(
                                    group = %group.name,
                                    node = %active_node.name,
                                    "silent-drop hit expired during group switch cooldown; requiring fresh evidence"
                                );
                            }
                        }
                        resolved
                    } else {
                        base_trigger
                    };

                    if let Some(trigger) = failover_trigger {
                        let trigger_reason_text = format_trigger_reason(trigger);
                        // Relay-reviewed silent-drop promotions default strictly to `RecoveryOnly`:
                        // they may migrate traffic to a verified clean dual-204 backup, but never
                        // write 24h SQLite taint, 900s node strong cooldown, or strict REJECT.
                        let relay_reviewed_only_trigger = (matches!(
                            trigger,
                            WatchdogFailoverTrigger::SilentDropStorm { .. }
                        ) && silent_drop_hit
                            .as_ref()
                            .is_some_and(|h| h.relay_reviewed))
                            || first_silent_drop_recovery_only;
                        let effective_charge_exit = charge_exit && !relay_reviewed_only_trigger;
                        // Confirmed RepeatedSessionStorm / SilentDropStorm (already gated against
                        // local DIRECT outage and verified with >= 1 reachable probe origin so it
                        // is not a local full-network disconnect): immediately persist 24h SQLite
                        // instability evidence and engage the 900s monotonic strong cooldown BEFORE
                        // attempting backup probing or switching so failed/slow failover never
                        // loses the record.
                        let mut already_persisted_storm_evidence = false;
                        let mut already_applied_storm_cooldown = false;
                        if effective_charge_exit && matches!(
                            trigger,
                            WatchdogFailoverTrigger::RepeatedSessionStorm { .. }
                                | WatchdogFailoverTrigger::SilentDropStorm { .. }
                        ) && !matches!(health, DualProbeHealth::TotalFailure)
                        {
                            let db_written = match st.storage.lock() {
                                Ok(db) => match db.record_node_instability_event(
                                    &active_node.id,
                                    NodeInstabilityEventKind::SessionStorm,
                                    &trigger_reason_text,
                                ) {
                                    Ok(_) => true,
                                    Err(err) => {
                                        tracing::warn!(
                                            node_id = %active_node.id,
                                            error = %err,
                                            "failed to pre-persist session storm instability event; will retry post-probe"
                                        );
                                        false
                                    }
                                },
                                Err(_) => false,
                            };
                            if let Ok(mut pool) = st.node_health_pool.write() {
                                if treat_as_rapid_dud {
                                    pool.record_rapid_dud_storm_failure(
                                        &active_node.id,
                                        Instant::now(),
                                    );
                                } else {
                                    pool.record_session_storm_failure(
                                        &active_node.id,
                                        Instant::now(),
                                    );
                                }
                                already_applied_storm_cooldown = true;
                            }
                            already_persisted_storm_evidence = db_written;
                            should_emit_runtime = true;
                        }

                        // Guard #2: combine `NodeHealthPool` exponential backoff with shared
                        // per-group recently-switched-out anti-ping-pong cooldowns.
                        let rank_now = Instant::now();
                        let switch_out_cooldowns =
                            st.active_recently_switched_out_for_group(&group.id, rank_now);
                        let recent_failover_departures =
                            st.active_recent_failover_departures_for_group(&group.id, rank_now);
                        let health_pool_snap = st.snapshot_node_health_pool();

                        // Re-read latest group, nodes, and probe snapshots under a brief sync lock
                        // before ranking up to `WATCHDOG_MAX_FAILOVER_CANDIDATES` backup candidates
                        // fused with the runtime health pool, pre-acceleration preference, and
                        // cross-provider diversification.
                        enum CandidatePlanOutcome<T> {
                            Ready(T),
                            ActiveChanged,
                            Unavailable,
                        }
                        let candidate_plan = (|| -> CandidatePlanOutcome<_> {
                            let Ok(db) = st.storage.lock() else {
                                return CandidatePlanOutcome::Unavailable;
                            };
                            let latest_group = match db.get_multi_group(&group.id) {
                                Ok(Some(g)) => g,
                                Ok(None) => return CandidatePlanOutcome::ActiveChanged,
                                Err(_) => return CandidatePlanOutcome::Unavailable,
                            };
                            let Ok(latest_nodes) = db.list_nodes() else {
                                return CandidatePlanOutcome::Unavailable;
                            };
                            let latest_subs = db.list_subscriptions().unwrap_or_default();
                            let Some(latest_active) = commands::resolve_valid_group_active_node(
                                &latest_group,
                                &latest_nodes,
                            ) else {
                                return CandidatePlanOutcome::ActiveChanged;
                            };
                            if latest_active.id != active_node.id {
                                return CandidatePlanOutcome::ActiveChanged;
                            }
                            let (effective_nodes, _) =
                                commands::effective_nodes_for_group_selection(
                                    &latest_group,
                                    &latest_nodes,
                                    &latest_subs,
                                    &groups,
                                    chrono::Utc::now(),
                                );
                            let node_ids: Vec<String> =
                                latest_nodes.iter().map(|n| n.id.clone()).collect();
                            let snaps = db
                                .get_probe_snapshots_batch(
                                    &node_ids,
                                    latest_group.primary_probe_id.as_deref(),
                                )
                                .unwrap_or_default();
                            let enabled_relays = if cfg.preaccel.enabled {
                                db.list_preaccel_relays(true).unwrap_or_default()
                            } else {
                                Vec::new()
                            };
                            let preaccel_active = cfg.preaccel.enabled && !enabled_relays.is_empty();
                            let mut full_ranked_bucketed =
                                commands::pick_group_candidates_with_buckets_and_runtime(
                                    &latest_group,
                                    &effective_nodes,
                                    &snaps,
                                    Some(&active_node.id),
                                    &switch_out_cooldowns,
                                    Some(&health_pool_snap),
                                    rank_now,
                                    effective_nodes.len().max(WATCHDOG_MAX_FAILOVER_CANDIDATES),
                                );
                            if matches!(trigger, WatchdogFailoverTrigger::L1StallBlackhole) {
                                full_ranked_bucketed = filter_l1_stall_failover_candidates(
                                    full_ranked_bucketed,
                                    &latest_active,
                                    &latest_nodes,
                                    &switch_out_cooldowns,
                                    &health_pool_snap,
                                    rank_now,
                                );
                            }
                            let effective_node_ids: HashSet<String> =
                                effective_nodes.iter().map(|n| n.id.clone()).collect();
                            let ranked_buckets: HashMap<String, u8> =
                                full_ranked_bucketed.iter().cloned().collect();
                            full_ranked_bucketed.retain(|(id, _)| route_guard::usable(&topology, id));
                            let candidate_scores: HashMap<String, f64> =
                                catcloud_core::strategy::evaluator::evaluate_group_candidates_with_runtime(
                                    &latest_group,
                                    &effective_nodes,
                                    &snaps,
                                    Some(&health_pool_snap),
                                    rank_now,
                                )
                                .ok()
                                .map(|rep| {
                                    rep.gate_passed
                                        .into_iter()
                                        .chain(rep.gate_rejected)
                                        .filter(|c| c.score.is_finite())
                                        .map(|c| (c.node_id, c.score))
                                        .collect()
                                })
                                .unwrap_or_default();
                            let candidate_ids = prioritize_with_topology_and_pool_and_scores_and_departures(
                                full_ranked_bucketed,
                                &latest_active,
                                &latest_nodes,
                                &snaps,
                                &enabled_relays,
                                trigger,
                                preaccel_active,
                                WATCHDOG_MAX_FAILOVER_CANDIDATES,
                                &topology,
                                &groups,
                                Some(&health_pool_snap),
                                rank_now,
                                (!candidate_scores.is_empty()).then_some(&candidate_scores),
                                (!recent_failover_departures.is_empty())
                                    .then_some(&recent_failover_departures),
                            );
                            let shortlisted_candidate_ids: HashSet<String> =
                                candidate_ids.iter().cloned().collect();
                            if candidate_ids.is_empty() {
                                return CandidatePlanOutcome::Ready((
                                    latest_group,
                                    latest_nodes,
                                    snaps,
                                    enabled_relays,
                                    preaccel_active,
                                    effective_node_ids,
                                    ranked_buckets,
                                    shortlisted_candidate_ids,
                                    Vec::new(),
                                ));
                            }
                            let candidates: Vec<(String, String, String)> = candidate_ids
                                .into_iter()
                                .map(|cid| {
                                    let display_name = disambiguate_node_display_name(
                                        &cid,
                                        &latest_nodes,
                                        Some(&topology),
                                    );
                                    let raw_name = latest_nodes
                                        .iter()
                                        .find(|n| n.id == cid)
                                        .map(|n| n.name.as_str())
                                        .unwrap_or(cid.as_str());
                                    let compiled = st.resolve_compiled_proxy_name(&cid, raw_name);
                                    (cid, display_name, compiled)
                                })
                                .collect();
                            CandidatePlanOutcome::Ready((
                                latest_group,
                                latest_nodes,
                                snaps,
                                enabled_relays,
                                preaccel_active,
                                effective_node_ids,
                                ranked_buckets,
                                shortlisted_candidate_ids,
                                candidates,
                            ))
                        })();

                        let (
                            latest_group,
                            latest_nodes,
                            latest_snaps,
                            latest_enabled_relays,
                            latest_preaccel_active,
                            effective_node_ids,
                            ranked_buckets,
                            shortlisted_candidate_ids,
                            candidates,
                        ) = match candidate_plan {
                            CandidatePlanOutcome::Ready(plan) => plan,
                            CandidatePlanOutcome::ActiveChanged => {
                                storm_strikes.remove(&(group.id.clone(), active_node.id.clone()));
                                silent_drop_detector.clear_strikes_for(&group.id, &active_node.id);
                                relay_wave_book.clear_for_group_node(&group.id, &active_node.id);
                                cloud_review_parked_silent_drops.remove(&group.id);
                                continue;
                            }
                            CandidatePlanOutcome::Unavailable => {
                                // Transient DB read error: NEVER silently discard a confirmed
                                // silent-drop hit or wipe its recurrence permit! Retain the latest
                                // in-window strike AND defer the hit within its original TTL so it
                                // survives end-of-tick `pending_silent_drops.clear()`.
                                reconcile_silent_drop_strikes_on_hold(
                                    &mut silent_drop_detector,
                                    &mut relay_wave_book,
                                    trigger,
                                    silent_drop_hit.as_ref(),
                                    &group.id,
                                    &active_node.id,
                                    false,
                                    Instant::now(),
                                );
                                if let Some(hit) = silent_drop_hit.filter(|h| {
                                    st.is_routing_version(h.routing_version)
                                        && h.sampled_at.elapsed() <= SILENT_DROP_HIT_MAX_AGE
                                }) {
                                    deferred_silent_drops.entry(group.id.clone()).or_insert(hit);
                                }
                                continue;
                            }
                        };
                        {
                            let active_display_name = disambiguate_node_display_name(
                                &active_node.id,
                                &latest_nodes,
                                Some(&topology),
                            );
                            if candidates.is_empty() {
                                let gid = latest_group.id.clone();
                                let gname = latest_group.name.clone();
                                if matches!(trigger, WatchdogFailoverTrigger::L1StallBlackhole) {
                                    st.log_app_event(
                                        "warning",
                                        "自动切优",
                                        &format!(
                                            "分组「{gname}」现役节点「{active_display_name}」连续保号慢握手超时，但当前未找到双绿且实时验净的热备，保持现役不盲切"
                                        ),
                                    );
                                    continue;
                                }
                                if !effective_charge_exit {
                                    reconcile_silent_drop_strikes_on_hold(
                                        &mut silent_drop_detector,
                                        &mut relay_wave_book,
                                        trigger,
                                        silent_drop_hit.as_ref(),
                                        &gid,
                                        &active_node.id,
                                        false,
                                        Instant::now(),
                                    );
                                    st.log_app_event(
                                        "info",
                                        "自动切优",
                                        &format!(
                                            "分组「{gname}」现役节点「{active_display_name}」触发「{trigger_reason_text}」，当前暂无可用备选节点，保持现役等待恢复"
                                        ),
                                    );
                                    continue;
                                }
                                let mut executed_reject_or_changed = false;
                                let any_restricted = latest_nodes.iter().any(|n| {
                                    n.enabled
                                        && n.id != active_node.id
                                        && commands::is_valid_group_member(
                                            &latest_group,
                                            &n.id,
                                            &latest_nodes,
                                        )
                                        && commands::is_explicitly_google_or_gemini_restricted(
                                            &latest_group,
                                            latest_snaps.get(&n.id),
                                        )
                                });
                                if any_restricted {
                                    let now_inst = Instant::now();
                                    let now_utc = chrono::Utc::now();
                                    last_auto_switch_at.insert(gid.clone(), now_inst);
                                    last_actual_switch_into_node.remove(&gid);
                                    st.clear_group_auto_switch_into(&gid);
                                    if !matches!(
                                        trigger,
                                        WatchdogFailoverTrigger::SilentDropStorm { .. }
                                    ) {
                                        storm_strikes
                                            .remove(&(gid.clone(), active_node.id.clone()));
                                    }
                                    st.record_group_auto_switch(&gid);
                                    if latest_group.fallback_policy
                                        == catcloud_core::models::FallbackPolicy::StrictCircuitBreak
                                        && !topology.chain_group_dependents.contains_key(&gid)
                                        && trigger_allows_strict_circuit_break_reject(trigger, true)
                                    {
                                        consecutive_fail_counts.remove(&gid);
                                        consecutive_degraded_counts.remove(&gid);
                                        let expected_active = latest_group.active_node_id.as_deref();
                                        match commands::circuit_break_group_to_reject_internal(
                                            &app_h,
                                            &st,
                                            &gid,
                                            Some(expected_active),
                                        )
                                        .await
                                        {
                                            Ok(_) => {
                                                executed_reject_or_changed = true;
                                                let current_probe_summary =
                                                    format_dual_probe_summary(health);
                                                let decision_event = WatchdogDecisionEvent {
                                                    timestamp: now_utc.to_rfc3339(),
                                                    group_id: gid.clone(),
                                                    group_name: gname.clone(),
                                                    trigger_reason: format!(
                                                        "{trigger_reason_text}（其余备用节点均未通过 AI/Google 纯净度要求，严格熔断切至 REJECT）"
                                                    ),
                                                    action: "circuit_break_reject".to_string(),
                                                    from_node_id: Some(active_node.id.clone()),
                                                    from_node_name: Some(active_display_name.clone()),
                                                    to_node_id: Some("REJECT".to_string()),
                                                    to_node_name: Some("REJECT".to_string()),
                                                    current_probe_summary,
                                                    candidates: Vec::new(),
                                                    next_recheck_at: None,
                                                    keep_existing_connections: false,
                                                };
                                                let updated_pool = st.snapshot_node_health_pool();
                                                let active_backoffs =
                                                    build_watchdog_backoff_entries(
                                                        &failed_group_backoff_until,
                                                        &groups,
                                                        &consecutive_fail_counts,
                                                        now_inst,
                                                        now_utc,
                                                    );
                                                let cooldown_entries =
                                                    build_watchdog_cooldown_entries_with_topology(
                                                        &updated_pool,
                                                        &latest_nodes,
                                                        Some(&topology),
                                                        now_inst,
                                                    );
                                                let _ = st.record_watchdog_decision_event(
                                                    decision_event,
                                                    Some(active_backoffs),
                                                    Some(cooldown_entries),
                                                );
                                                should_emit_runtime = true;
                                                st.log_app_event(
                                                    "warning",
                                                    "自动切优",
                                                    &format!(
                                                        "分组「{gname}」其余备用节点均未通过 AI/Google 纯净度要求，已按严格熔断策略持久化熔断状态并切换为 REJECT 保护账号纯净度（绝不回退直连）"
                                                    ),
                                                );
                                            }
                                            Err(err) if err.starts_with("ACTIVE_NODE_CHANGED") => {
                                                executed_reject_or_changed = true;
                                                st.log_app_event(
                                                    "info",
                                                    "自动切优",
                                                    &format!(
                                                        "分组「{gname}」在严格熔断前已被手动切换节点，放弃覆盖"
                                                    ),
                                                );
                                            }
                                            Err(err) => {
                                                st.log_app_event("error", "自动切优", &err);
                                            }
                                        }
                                    } else {
                                        st.log_app_event(
                                            "warning",
                                            "自动切优",
                                            &format!(
                                                "分组「{gname}」其余备用节点均未通过 AI/Google 纯净度要求，拒绝捞回受限节点并保持现网等待恢复"
                                            ),
                                        );
                                    }
                                }
                                if executed_reject_or_changed {
                                    storm_strikes.remove(&(gid.clone(), active_node.id.clone()));
                                    cloud_review_parked_silent_drops.remove(&gid);
                                }
                                reconcile_silent_drop_strikes_on_hold(
                                    &mut silent_drop_detector,
                                    &mut relay_wave_book,
                                    trigger,
                                    silent_drop_hit.as_ref(),
                                    &gid,
                                    &active_node.id,
                                    executed_reject_or_changed,
                                    Instant::now(),
                                );
                                continue;
                            }
                            let gid = latest_group.id.clone();
                            let gname = latest_group.name.clone();
                            let current_probe_summary = format_dual_probe_summary(health);

                            // Guard #3: sequentially dual-probe top candidates outside sync locks
                            // with retry-before-penalize (`timeout=3500ms`), and run bounded
                            // pre-switch cleanliness verification so dirty/hijacked backups are
                            // skipped BEFORE switching. For `L1StallBlackhole` AND pure
                            // relay-reviewed silent-drop `RecoveryOnly`, strictly require dual-204
                            // `FullHealthy` AND live `PreSwitchVerifyOutcome::Clean` (never
                            // fail-open on `Inconclusive`).
                            let is_l1_stall_trigger =
                                matches!(trigger, WatchdogFailoverTrigger::L1StallBlackhole);
                            let require_strict_clean =
                                is_l1_stall_trigger || relay_reviewed_only_trigger;
                            let mut bypass_ht_guard = storm_alert.is_some()
                                || silent_drop_matches_active
                                || matches!(
                                    trigger,
                                    WatchdogFailoverTrigger::TotalOutage { .. }
                                        | WatchdogFailoverTrigger::SilentDropStorm { .. }
                                        | WatchdogFailoverTrigger::L1StallBlackhole
                                );
                            let probed_total = candidates.len();
                            let mut probed_results: Vec<((String, String), DualProbeHealth)> =
                                Vec::with_capacity(probed_total);
                            let mut any_backup_dual_probe_passed = false;
                            let active_binding = topology.bindings.get(&active_node.id);
                            let mut active_binding_verified_healthy = false;
                            let mut deferred_backup_probes: Vec<(String, DualProbeHealth)> =
                                Vec::new();
                            let pre_verify_total_budget = if is_l1_stall_trigger {
                                Duration::from_secs(26)
                            } else if relay_reviewed_only_trigger {
                                Duration::from_secs(16)
                            } else {
                                Duration::from_secs(8)
                            };
                            let max_live_verify_probes: usize = if require_strict_clean { 3 } else { 2 };
                            let mut pre_verify_elapsed = Duration::ZERO;
                            let mut pre_verify_live_probes: usize = 0;
                            let mut rejected_dirty_backup_ids: HashSet<String> = HashSet::new();
                            let mut candidate_loop_aborted_for_probe = false;
                            let mut attempted_any_candidate_probe = false;
                            for (cand_id, cand_name, cand_compiled) in candidates {
                                if st.shutting_down.load(Ordering::SeqCst)
                                    || st.probe_running.load(Ordering::SeqCst)
                                    || (!bypass_ht_guard && is_watchdog_high_throughput(&st))
                                {
                                    if st.probe_running.load(Ordering::SeqCst) {
                                        candidate_loop_aborted_for_probe = true;
                                    }
                                    break;
                                }
                                let cand_health = probe_compiled_proxy_dual_health_with_retry(
                                    &http_client,
                                    &ctrl_host,
                                    rt.controller_port,
                                    &secret,
                                    &cand_compiled,
                                    WATCHDOG_CANDIDATE_PROBE_TIMEOUT_MS,
                                    &st.shutting_down,
                                )
                                .await;
                                probed_this_round.insert(cand_id.clone());
                                if st.shutting_down.load(Ordering::SeqCst)
                                    || st.probe_running.load(Ordering::SeqCst)
                                    || (!bypass_ht_guard && is_watchdog_high_throughput(&st))
                                {
                                    if st.probe_running.load(Ordering::SeqCst) {
                                        candidate_loop_aborted_for_probe = true;
                                    }
                                    break;
                                }
                                if !st.is_routing_version(round_version) {
                                    break;
                                }
                                attempted_any_candidate_probe = true;
                                route_guard::record_passive(&st, round_version, &cand_id, cand_health);
                                should_emit_runtime = true;

                                let cand_matches_verified_active_upstream = topology
                                    .bindings
                                    .get(&cand_id)
                                    .is_some_and(|binding| {
                                        route_guard::same_upstream_binding_eligible(
                                            binding,
                                            active_binding,
                                            upstream_verified_single_path,
                                        )
                                    });
                                if matches!(cand_health, DualProbeHealth::FullHealthy(_)) {
                                    any_backup_dual_probe_passed = true;
                                    // For non-L1 triggers, dual-204 FullHealthy on the exact same
                                    // single verified upstream proves the shared upstream is live.
                                    // For `L1StallBlackhole`, require strict live L1 Clean (`Accept`)
                                    // below so a shared-cloud L1 TLS block cannot pollute control.
                                    if !is_l1_stall_trigger && cand_matches_verified_active_upstream
                                    {
                                        active_binding_verified_healthy = true;
                                    }
                                } else if cand_matches_verified_active_upstream {
                                    deferred_backup_probes.push((cand_id.clone(), cand_health));
                                }

                                let passes_trigger_health = match cand_health {
                                    DualProbeHealth::FullHealthy(_) => true,
                                    DualProbeHealth::Degraded { .. } => {
                                        effective_charge_exit
                                            && matches!(
                                                trigger,
                                                WatchdogFailoverTrigger::TotalOutage { .. }
                                            )
                                    }
                                    DualProbeHealth::TotalFailure => false,
                                };

                                if passes_trigger_health {
                                    let Some(cand_node) =
                                        latest_nodes.iter().find(|n| n.id == cand_id)
                                    else {
                                        if require_strict_clean {
                                            continue;
                                        }
                                        probed_results.push(((cand_id, cand_name), cand_health));
                                        continue;
                                    };
                                    // Beyond the live-probe cap, pass Duration::ZERO so known-dirty
                                    // checks still block bad backups without spawning another core
                                    // (and under strict-clean triggers, stops blind switches).
                                    let remaining_budget = if pre_verify_live_probes < max_live_verify_probes {
                                        let rem = pre_verify_total_budget
                                            .saturating_sub(pre_verify_elapsed);
                                        if is_l1_stall_trigger {
                                            rem.min(Duration::from_secs(10))
                                        } else if relay_reviewed_only_trigger {
                                            rem.min(Duration::from_secs(8))
                                        } else {
                                            rem
                                        }
                                    } else {
                                        Duration::ZERO
                                    };
                                    let verify_started = Instant::now();
                                    let verify_outcome = if require_strict_clean {
                                        crate::account_guard::verify_candidate_clean_before_switch_strict_live(
                                            &app_h,
                                            &st,
                                            &latest_group,
                                            cand_node,
                                            latest_snaps.get(&cand_id),
                                            remaining_budget,
                                        )
                                        .await
                                    } else {
                                        crate::account_guard::verify_candidate_clean_before_switch(
                                            &app_h,
                                            &st,
                                            &latest_group,
                                            cand_node,
                                            latest_snaps.get(&cand_id),
                                            remaining_budget,
                                        )
                                        .await
                                    };
                                    let took = verify_started.elapsed();
                                    if remaining_budget > Duration::ZERO
                                        && took >= Duration::from_millis(50)
                                    {
                                        pre_verify_elapsed =
                                            pre_verify_elapsed.saturating_add(took);
                                        pre_verify_live_probes += 1;
                                    }
                                    match evaluate_pre_switch_gate_for_trigger_with_strict(
                                        trigger,
                                        require_strict_clean,
                                        &verify_outcome,
                                    ) {
                                        PreSwitchGateAction::RejectRisk => {
                                            let reasons_str = match verify_outcome {
                                                crate::account_guard::PreSwitchVerifyOutcome::RiskDetected {
                                                    reasons,
                                                } => reasons.join("；"),
                                                _ => String::new(),
                                            };
                                            rejected_dirty_backup_ids.insert(cand_id.clone());
                                            st.log_app_event(
                                                "warning",
                                                "保号守卫",
                                                &format!(
                                                    "自动切优切入前验净拦截脏备用「{cand_name}」（{reasons_str}），继续检测下一候选"
                                                ),
                                            );
                                            continue;
                                        }
                                        PreSwitchGateAction::RejectInconclusiveStrict => {
                                            let reason_str = match verify_outcome {
                                                crate::account_guard::PreSwitchVerifyOutcome::Inconclusive {
                                                    reason,
                                                } => reason,
                                                _ => "实时验净未确认".to_string(),
                                            };
                                            let gate_label = if is_l1_stall_trigger {
                                                "L1 黑洞切离"
                                            } else {
                                                "中转复核无责切离"
                                            };
                                            st.log_app_event(
                                                "info",
                                                "自动切优",
                                                &format!(
                                                    "{gate_label}拒绝未实时验净通过的候选「{cand_name}」（{reason_str}），绝不盲切，继续检测下一候选"
                                                ),
                                            );
                                            continue;
                                        }
                                        PreSwitchGateAction::AllowInconclusiveEmergency => {
                                            if let crate::account_guard::PreSwitchVerifyOutcome::Inconclusive {
                                                reason,
                                            } = verify_outcome
                                            {
                                                tracing::info!(
                                                    "pre-switch verify inconclusive for clean-history backup '{}': {}",
                                                    cand_name,
                                                    reason
                                                );
                                            }
                                        }
                                        PreSwitchGateAction::Accept => {
                                            if is_l1_stall_trigger
                                                && matches!(
                                                    cand_health,
                                                    DualProbeHealth::FullHealthy(_)
                                                )
                                                && cand_matches_verified_active_upstream
                                            {
                                                active_binding_verified_healthy = true;
                                            }
                                        }
                                    }
                                }

                                let is_full = matches!(cand_health, DualProbeHealth::FullHealthy(_));
                                if require_strict_clean && !is_full {
                                    continue;
                                }
                                probed_results.push(((cand_id, cand_name), cand_health));
                                if is_full {
                                    break;
                                }
                            }

                            // Persist instability evidence ONLY once at least one backup candidate
                            // passed dual-origin probing (proving the host's physical internet is
                            // healthy rather than a local ISP outage). When a live session storm
                            // accompanied `TotalFailure`, upgrade the evidence to `SessionStorm`
                            // and immediately engage the 900s strong cooldown.
                            if candidate_loop_aborted_for_probe || st.probe_running.load(Ordering::SeqCst) {
                                aborted_for_probe = true;
                                if let Some(ref nid) = l1_stall_active_id {
                                    pending_l1_stalls.insert(group.id.clone(), nid.clone());
                                }
                                if let Some(hit) = silent_drop_hit
                                    .as_ref()
                                    .filter(|h| {
                                        st.is_routing_version(h.routing_version)
                                            && h.sampled_at.elapsed() <= SILENT_DROP_HIT_MAX_AGE
                                    })
                                {
                                    pending_silent_drops.insert(group.id.clone(), hit.clone());
                                }
                                requeue_pending_l1_stalls(&st, std::mem::take(&mut pending_l1_stalls));
                                break;
                            }
                            if !st.is_routing_version(round_version) {
                                continue;
                            }
                            // Late-commit re-verification after candidate probing & cleanliness
                            // awaits: if the live domestic carrier drifted or the hit expired,
                            // revoke the silent-drop escalation bonus AND recompute
                            // `bypass_ht_guard` (and abort if failover was authorized solely by
                            // `SilentDropStorm`), while keeping independent base outage triggers intact.
                            if silent_drop_matches_active {
                                let latest_preaccel_cfg = st.snapshot_config().preaccel.clone();
                                silent_drop_matches_active = match silent_drop_hit.as_ref() {
                                    Some(hit) => {
                                        reverify_silent_drop_path_matches(
                                            &st,
                                            &latest_preaccel_cfg,
                                            hit,
                                            &active_node.id,
                                            &nodes,
                                            &topology,
                                            &groups,
                                            round_version,
                                        )
                                        .await
                                    }
                                    None => false,
                                };
                                bypass_ht_guard = storm_alert.is_some()
                                    || silent_drop_matches_active
                                    || matches!(
                                        trigger,
                                        WatchdogFailoverTrigger::TotalOutage { .. }
                                            | WatchdogFailoverTrigger::SilentDropStorm { .. }
                                            | WatchdogFailoverTrigger::L1StallBlackhole
                                    );
                                if !silent_drop_matches_active
                                    && matches!(
                                        trigger,
                                        WatchdogFailoverTrigger::SilentDropStorm { .. }
                                    )
                                {
                                    continue;
                                }
                                if !st.is_routing_version(round_version) {
                                    continue;
                                }
                            }
                            let penalty_gate = if first_silent_drop_recovery_only {
                                // Pure 1st-strike silent-drop recovery must NEVER persist 24h
                                // SQLite instability or 900s/2700s strong cooldowns (even via
                                // same-upstream positive-control charging); only a committed
                                // switch adds the 10-minute soft departure avoidance.
                                route_guard::Gate::Hold
                            } else if relay_reviewed_only_trigger {
                                route_guard::Gate::RecoverOnly
                            } else {
                                gate
                            };
                            let penalty_storm_evidence = !first_silent_drop_recovery_only
                                && (storm_alert.is_some()
                                    || (silent_drop_matches_active
                                        && !silent_drop_hit
                                            .as_ref()
                                            .is_some_and(|h| h.relay_reviewed)));
                            if !already_persisted_storm_evidence {
                                if already_applied_storm_cooldown {
                                    // Pre-probe memory cooldown was already applied, but initial
                                    // SQLite persistence failed: retry DB write ONLY without
                                    // double-applying the in-memory cooldown.
                                    if any_backup_dual_probe_passed
                                        && penalty_gate.may_charge()
                                        && let Ok(db) = st.storage.lock()
                                        && db
                                            .record_node_instability_event(
                                                &active_node.id,
                                                NodeInstabilityEventKind::SessionStorm,
                                                &trigger_reason_text,
                                            )
                                            .is_ok()
                                    {
                                        should_emit_runtime = true;
                                    }
                                } else if persist_attributed_outage_with_escape(
                                    penalty_gate,
                                    &st.storage,
                                    &st.node_health_pool,
                                    &active_node.id,
                                    trigger,
                                    any_backup_dual_probe_passed,
                                    penalty_storm_evidence,
                                    treat_as_rapid_dud,
                                    &trigger_reason_text,
                                    Instant::now(),
                                ) {
                                    should_emit_runtime = true;
                                }
                            }
                            let upstream_selections_stable = if active_binding_verified_healthy {
                                route_guard::verify_observed_upstream_selections(
                                    &st,
                                    active_binding,
                                    upstream_has_cloud,
                                    &observed_upstream_selections,
                                )
                                .await
                                    && st.is_routing_version(round_version)
                            } else {
                                false
                            };
                            // Re-verify silent-drop carrier + TTL AFTER the upstream-selection
                            // `.await` and BEFORE committing same-upstream positive-control
                            // penalties or proceeding to switch, recomputing `bypass_ht_guard`
                            // so a hit expiring during that await cannot escalate `RecoverOnly`
                            // penalties into `SessionStorm` or bypass high-throughput checks.
                            if silent_drop_matches_active || first_silent_drop_recovery_only {
                                let latest_preaccel_cfg = st.snapshot_config().preaccel.clone();
                                if silent_drop_matches_active {
                                    silent_drop_matches_active = match silent_drop_hit.as_ref() {
                                        Some(hit) => {
                                            reverify_silent_drop_path_matches(
                                                &st,
                                                &latest_preaccel_cfg,
                                                hit,
                                                &active_node.id,
                                                &nodes,
                                                &topology,
                                                &groups,
                                                round_version,
                                            )
                                            .await
                                        }
                                        None => false,
                                    };
                                }
                                if first_silent_drop_recovery_only {
                                    first_silent_drop_matches_active =
                                        match first_silent_drop_hit.as_ref() {
                                            Some(hit) => {
                                                reverify_silent_drop_path_matches(
                                                    &st,
                                                    &latest_preaccel_cfg,
                                                    hit,
                                                    &active_node.id,
                                                    &nodes,
                                                    &topology,
                                                    &groups,
                                                    round_version,
                                                )
                                                .await
                                            }
                                            None => false,
                                        };
                                }
                                bypass_ht_guard = storm_alert.is_some()
                                    || silent_drop_matches_active
                                    || first_silent_drop_matches_active
                                    || matches!(
                                        trigger,
                                        WatchdogFailoverTrigger::TotalOutage { .. }
                                            | WatchdogFailoverTrigger::SilentDropStorm { .. }
                                            | WatchdogFailoverTrigger::L1StallBlackhole
                                    );
                                let silent_trigger_still_valid = if first_silent_drop_recovery_only
                                {
                                    first_silent_drop_matches_active
                                } else {
                                    silent_drop_matches_active
                                };
                                if !silent_trigger_still_valid
                                    && matches!(
                                        trigger,
                                        WatchdogFailoverTrigger::SilentDropStorm { .. }
                                    )
                                {
                                    continue;
                                }
                            }
                            if !st.is_routing_version(round_version) {
                                continue;
                            }
                            let penalty_storm_evidence_after_await =
                                !first_silent_drop_recovery_only
                                    && (storm_alert.is_some()
                                        || (silent_drop_matches_active
                                            && !silent_drop_hit
                                                .as_ref()
                                                .is_some_and(|h| h.relay_reviewed)));
                            let (positive_control_recorded, active_same_upstream_verified) =
                                commit_same_upstream_positive_control_penalties_with_escape(
                                    penalty_gate,
                                    &st.node_health_pool,
                                    &topology,
                                    upstream_verified_single_path
                                        && active_binding_verified_healthy
                                        && upstream_selections_stable,
                                    &active_node.id,
                                    health,
                                    trigger,
                                    penalty_storm_evidence_after_await,
                                    treat_as_rapid_dud,
                                    &deferred_backup_probes,
                                    Instant::now(),
                                );
                            if positive_control_recorded {
                                should_emit_runtime = true;
                            }

                            let trace_ctx = WatchdogTraceContext {
                                trigger,
                                preaccel_active: latest_preaccel_active,
                                enabled_relays: &latest_enabled_relays,
                                topology: &topology,
                                groups: &groups,
                                effective_node_ids: &effective_node_ids,
                                ranked_buckets: &ranked_buckets,
                                shortlisted_candidate_ids: &shortlisted_candidate_ids,
                                recent_failover_departures: (!recent_failover_departures.is_empty())
                                    .then_some(&recent_failover_departures),
                            };

                            if let Some(((next_id, next_name), verified_delay_ms, is_full_healthy)) =
                                choose_verified_candidate_from_probes(trigger, &probed_results)
                                    .filter(|(_, _, is_full)| effective_charge_exit || *is_full)
                            {
                                // Re-check latest user config and high-throughput state right
                                // before failover so we never interrupt active transfers or mode
                                // changes; confirmed TotalOutage / storm failover bypasses the
                                // global high-throughput block so a dead active node is never trapped.
                                let latest_cfg = st.snapshot_config();
                                let ht_now = is_watchdog_high_throughput(&st);
                                let blocked_by_ht = !bypass_ht_guard && ht_now;
                                let aborted_by_env = latest_cfg.route_mode != RouteTargetMode::Group
                                    || latest_cfg.proxy_mode == ProxyMode::Direct
                                    || st.probe_running.load(Ordering::SeqCst)
                                    || blocked_by_ht;
                                if aborted_by_env {
                                    if st.probe_running.load(Ordering::SeqCst) {
                                        aborted_for_probe = true;
                                        if let Some(ref nid) = l1_stall_active_id {
                                            pending_l1_stalls.insert(group.id.clone(), nid.clone());
                                        }
                                        if let Some(hit) = silent_drop_hit
                                            .as_ref()
                                            .filter(|h| {
                                                st.is_routing_version(h.routing_version)
                                                    && h.sampled_at.elapsed()
                                                        <= SILENT_DROP_HIT_MAX_AGE
                                            })
                                        {
                                            pending_silent_drops
                                                .insert(group.id.clone(), hit.clone());
                                        }
                                    }
                                    if blocked_by_ht {
                                        if pending_storms.is_empty()
                                            && pending_l1_stalls.is_empty()
                                            && pending_silent_drops.is_empty()
                                        {
                                            consecutive_fail_counts.clear();
                                            consecutive_degraded_counts.clear();
                                        } else {
                                            consecutive_fail_counts.remove(&gid);
                                            consecutive_degraded_counts.remove(&gid);
                                        }
                                    }
                                } else {
                                    // Final silent-drop carrier check right before committing a
                                    // `SilentDropStorm`-authorized switch after upstream selection
                                    // verification awaits.
                                    if matches!(
                                        trigger,
                                        WatchdogFailoverTrigger::SilentDropStorm { .. }
                                    ) {
                                        let latest_preaccel_cfg = st.snapshot_config().preaccel.clone();
                                        let still_valid = match silent_drop_hit.as_ref() {
                                            Some(hit) => {
                                                reverify_silent_drop_path_matches(
                                                    &st,
                                                    &latest_preaccel_cfg,
                                                    hit,
                                                    &active_node.id,
                                                    &nodes,
                                                    &topology,
                                                    &groups,
                                                    round_version,
                                                )
                                                .await
                                            }
                                            None => false,
                                        };
                                        if !still_valid {
                                            continue;
                                        }
                                    }
                                    // Guard #4: briefly re-verify DB `active_node_id` right before
                                    // switching so we never overwrite a manual node selection.
                                    // Distinguish explicit manual change (`Some(false)`) from
                                    // transient DB lock/read failure (`None`) so DB contention
                                    // never wipes strikes or logs a false manual-switch message.
                                    let still_same_active: Option<bool> = st
                                        .storage
                                        .lock()
                                        .ok()
                                        .and_then(|db| db.get_multi_group(&gid).ok().flatten())
                                        .map(|db_group| {
                                            let unchanged_explicit =
                                                db_group.active_node_id.as_deref()
                                                    == Some(active_node.id.as_str());
                                            let unchanged_implicit = group.active_node_id.is_none()
                                                && db_group.active_node_id.is_none();
                                            unchanged_explicit || unchanged_implicit
                                        });
                                    if still_same_active == Some(false) {
                                        consecutive_fail_counts.remove(&gid);
                                        consecutive_degraded_counts.remove(&gid);
                                        failed_group_backoff_until.remove(&gid);
                                        storm_strikes
                                            .remove(&(gid.clone(), active_node.id.clone()));
                                        silent_drop_detector
                                            .clear_strikes_for(&gid, &active_node.id);
                                        relay_wave_book
                                            .clear_for_group_node(&gid, &active_node.id);
                                        cloud_review_parked_silent_drops.remove(&gid);
                                        st.set_group_backoff_until(&gid, None);
                                        st.log_app_event(
                                            "info",
                                            "自动切优",
                                            &format!(
                                                "分组「{gname}」在备用候选探活期间已被手动切换节点，后台守护已放弃本次自动覆盖（原探测节点：{active_display_name}）"
                                            ),
                                        );
                                    } else if still_same_active.is_none() {
                                        tracing::debug!(
                                            group = %gname,
                                            "skipping failover commit because DB active_node_id re-check was unavailable"
                                        );
                                        reconcile_silent_drop_strikes_on_hold(
                                            &mut silent_drop_detector,
                                            &mut relay_wave_book,
                                            trigger,
                                            silent_drop_hit.as_ref(),
                                            &gid,
                                            &active_node.id,
                                            false,
                                            Instant::now(),
                                        );
                                    } else {
                                        // Guard #5: smooth migration on partial degradation keeps
                                        // live streams intact, whereas TotalOutage and
                                        // RepeatedSessionStorm strictly honor the group's
                                        // SwitchMode (draining stale connections under
                                        // ForceCloseOld even during high-throughput retries).
                                        let (close_old_override, keep_existing_connections) =
                                            resolve_effective_watchdog_switch_close_policy(
                                                trigger,
                                                &latest_group.switch_mode,
                                                ht_now,
                                            );
                                        let expected_active = latest_group.active_node_id.as_deref();
                                        let switch_res =
                                            commands::switch_watchdog_route_checked(
                                                &app_h,
                                                &st,
                                                gid.clone(),
                                                next_id.clone(),
                                                close_old_override,
                                                Some(active_display_name.clone()),
                                                expected_active,
                                                round_version,
                                            )
                                            .await;

                                        st.chain_runtime.record_action(
                                            &st.paths.runtime_dir, round_version, &active_node.id,
                                            if switch_res.is_ok() { "business_switched" } else { "business_switch_unconfirmed" },
                                        );
                                        match switch_res {
                                            Ok(_) => {
                                                let now_inst = Instant::now();
                                                let now_utc = chrono::Utc::now();
                                                consecutive_fail_counts.remove(&gid);
                                                consecutive_degraded_counts.remove(&gid);
                                                failed_group_backoff_until.remove(&gid);
                                                storm_strikes
                                                    .remove(&(gid.clone(), active_node.id.clone()));
                                                silent_drop_detector
                                                    .clear_strikes_for(&gid, &active_node.id);
                                                st.clear_silent_drop_first_strike(
                                                    &gid,
                                                    &active_node.id,
                                                );
                                                relay_wave_book
                                                    .clear_for_group_node(&gid, &active_node.id);
                                                cloud_review_parked_silent_drops.remove(&gid);
                                                st.set_group_backoff_until(&gid, None);
                                                last_auto_switch_at.insert(gid.clone(), now_inst);
                                                last_actual_switch_into_node.insert(
                                                    gid.clone(),
                                                    (next_id.clone(), now_inst),
                                                );
                                                st.record_group_auto_switch(&gid);
                                                if (treat_as_rapid_dud
                                                    || first_silent_drop_fast_standby_skip)
                                                    && !matches!(
                                                        trigger,
                                                        WatchdogFailoverTrigger::L1StallBlackhole
                                                    )
                                                {
                                                    let escapes = emergency_escapes
                                                        .entry(gid.clone())
                                                        .or_default();
                                                    while let Some(&front) = escapes.front() {
                                                        if now_inst.saturating_duration_since(front)
                                                            > WATCHDOG_BAD_BACKUP_ESCAPE_WINDOW
                                                        {
                                                            escapes.pop_front();
                                                        } else {
                                                            break;
                                                        }
                                                    }
                                                    escapes.push_back(now_inst);
                                                }
                                                // Anti-ping-pong protection shared with account_guard:
                                                // shield the switched-out old node inside cooldown_sec,
                                                // and record the independent 15m L1 stall cooldown ONLY
                                                // once the L1-blackholed node has actually been replaced.
                                                let this_switch = route_guard::same_switch(round_version, st.routing_snapshot().0);
                                                if (charge_exit || active_same_upstream_verified)
                                                    && this_switch
                                                    && matches!(
                                                        trigger,
                                                        WatchdogFailoverTrigger::L1StallBlackhole
                                                    )
                                                {
                                                    st.record_node_l1_stall_cooldown(&active_node.id);
                                                }
                                                if this_switch {
                                                    st.record_recently_switched_out(&gid, &active_node.id, cooldown);
                                                    if matches!(
                                                        trigger,
                                                        WatchdogFailoverTrigger::TotalOutage { .. }
                                                            | WatchdogFailoverTrigger::RepeatedSessionStorm { .. }
                                                            | WatchdogFailoverTrigger::SilentDropStorm { .. }
                                                            | WatchdogFailoverTrigger::L1StallBlackhole
                                                    ) {
                                                        st.record_recent_failover_departure(
                                                            &gid,
                                                            &active_node.id,
                                                            WATCHDOG_RECENT_FAILOVER_DEPARTURE_TTL,
                                                        );
                                                    }
                                                }
                                                last_checked_node
                                                    .insert(gid.clone(), next_id.clone());
                                                effective_active_id = next_id.clone();
                                                should_emit_runtime = true;

                                                let health_tag = if is_full_healthy {
                                                    "双源全绿"
                                                } else {
                                                    "单源兜底"
                                                };
                                                let conn_action_note = if keep_existing_connections {
                                                    "不断开存量连接"
                                                } else {
                                                    "已断开旧节点存量连接"
                                                };
                                                let reason = match trigger {
                                                    WatchdogFailoverTrigger::TotalOutage {
                                                        fail_count,
                                                    } => format!(
                                                        "原节点连续 {fail_count} 次双源健康探活失败，已自动切换至{health_tag}备用节点（{verified_delay_ms} ms，{conn_action_note}）"
                                                    ),
                                                    WatchdogFailoverTrigger::SustainedDegraded {
                                                        degraded_rounds,
                                                        failed_source,
                                                    } => format!(
                                                        "原节点连续 {degraded_rounds} 轮对 {failed_source} 单源超时（部分丢包），已平滑切换至{health_tag}节点（{verified_delay_ms} ms，{conn_action_note}）"
                                                    ),
                                                    WatchdogFailoverTrigger::RepeatedSessionStorm {
                                                        burst_count,
                                                        window_secs,
                                                        strikes_in_window,
                                                    } => {
                                                        let win_desc = super::policy::format_storm_window_desc(window_secs, burst_count);
                                                        format!(
                                                            "原节点在 15 分钟内第 {strikes_in_window} 次触发断流风暴（{win_desc}），已自动切换至{health_tag}节点（{verified_delay_ms} ms，{conn_action_note}）"
                                                        )
                                                    }
                                                    WatchdogFailoverTrigger::SilentDropStorm {
                                                        dropped_count,
                                                        prev_established,
                                                        distinct_procs,
                                                        strikes_in_window,
                                                    } => {
                                                        let scope = if distinct_procs > 0 {
                                                            format!("波及 {distinct_procs} 类进程")
                                                        } else {
                                                            "波及多个目标域".to_string()
                                                        };
                                                        format!(
                                                            "原节点在 15 分钟内第 {strikes_in_window} 次触发活跃长连接静默骤降（{prev_established} 条跌去 {dropped_count} 条，{scope}），已自动切换至{health_tag}节点（{verified_delay_ms} ms，{conn_action_note}）"
                                                        )
                                                    }
                                                    WatchdogFailoverTrigger::L1StallBlackhole => format!(
                                                        "原节点连续多轮保号慢握手超时（L1黑洞），已平滑切换至双绿验净热备节点（{verified_delay_ms} ms，{conn_action_note}）"
                                                    ),
                                                };

                                                let updated_pool = st.snapshot_node_health_pool();
                                                let candidate_traces = build_watchdog_candidate_traces_with_context(
                                                    &latest_group,
                                                    &latest_nodes,
                                                    &latest_snaps,
                                                    &updated_pool,
                                                    now_inst,
                                                    &active_node.id,
                                                    &switch_out_cooldowns,
                                                    &probed_results,
                                                    Some(&rejected_dirty_backup_ids),
                                                    Some(&next_id),
                                                    Some(&trace_ctx),
                                                );
                                                let next_recheck_at = (now_utc
                                                    + chrono::Duration::seconds(
                                                        cooldown.as_secs().min(i64::MAX as u64)
                                                            as i64,
                                                    ))
                                                .to_rfc3339();
                                                let decision_event = WatchdogDecisionEvent {
                                                    timestamp: now_utc.to_rfc3339(),
                                                    group_id: gid.clone(),
                                                    group_name: gname.clone(),
                                                    trigger_reason: trigger_reason_text.clone(),
                                                    action: "switch_node".to_string(),
                                                    from_node_id: Some(active_node.id.clone()),
                                                    from_node_name: Some(active_display_name.clone()),
                                                    to_node_id: Some(next_id.clone()),
                                                    to_node_name: Some(next_name.clone()),
                                                    current_probe_summary: current_probe_summary
                                                        .clone(),
                                                    candidates: candidate_traces,
                                                    next_recheck_at: Some(next_recheck_at),
                                                    keep_existing_connections,
                                                };
                                                let structured_log =
                                                    format_watchdog_decision_log_line(
                                                        &decision_event,
                                                    );
                                                st.log_app_event(
                                                    "warning",
                                                    "自动切优",
                                                    &structured_log,
                                                );
                                                let active_backoffs = build_watchdog_backoff_entries(
                                                    &failed_group_backoff_until,
                                                    &groups,
                                                    &consecutive_fail_counts,
                                                    now_inst,
                                                    now_utc,
                                                );
                                                let cooldown_entries =
                                                    build_watchdog_cooldown_entries_with_topology(
                                                        &updated_pool,
                                                        &latest_nodes,
                                                        Some(&topology),
                                                        now_inst,
                                                    );
                                                let _ = st.record_watchdog_decision_event(
                                                    decision_event,
                                                    Some(active_backoffs),
                                                    Some(cooldown_entries),
                                                );
                                                let _ = app_h.emit(
                                                    commands::EVENT_STRATEGY_SWITCH,
                                                    serde_json::json!({
                                                        "group_name": gname,
                                                        "from_node": active_display_name,
                                                        "to_node": next_name,
                                                        "reason": reason,
                                                    }),
                                                );
                                            }
                                            Err(err) if err.starts_with("ACTIVE_NODE_CHANGED") => {
                                                storm_strikes
                                                    .remove(&(gid.clone(), active_node.id.clone()));
                                                silent_drop_detector
                                                    .clear_strikes_for(&gid, &active_node.id);
                                                relay_wave_book
                                                    .clear_for_group_node(&gid, &active_node.id);
                                                cloud_review_parked_silent_drops.remove(&gid);
                                                st.log_app_event(
                                                    "info",
                                                    "自动切优",
                                                    &format!(
                                                        "分组「{gname}」在切优提交瞬间已被手动切换，已放弃覆盖"
                                                    ),
                                                );
                                            }
                                            Err(err) => {
                                                reconcile_silent_drop_strikes_on_hold(
                                                    &mut silent_drop_detector,
                                                    &mut relay_wave_book,
                                                    trigger,
                                                    silent_drop_hit.as_ref(),
                                                    &gid,
                                                    &active_node.id,
                                                    false,
                                                    Instant::now(),
                                                );
                                                st.log_app_event(
                                                    "error",
                                                    "自动切优",
                                                    &format!(
                                                        "分组「{gname}」后台自动切优失败（{active_display_name} -> {next_name}）：{err}"
                                                    ),
                                                );
                                            }
                                        }
                                    }
                                }
                            } else if matches!(trigger, WatchdogFailoverTrigger::L1StallBlackhole) {
                                if st.probe_running.load(Ordering::SeqCst) {
                                    if let Some(ref nid) = l1_stall_active_id {
                                        pending_l1_stalls.insert(group.id.clone(), nid.clone());
                                    }
                                } else {
                                    // Never fail-open, never trigger `StrictCircuitBreak -> REJECT`,
                                    // and never mark `l1_stall_cooldown` on the active node when no
                                    // dual-204 + live-Clean standby was found.
                                    st.log_app_event(
                                        "warning",
                                        "自动切优",
                                        &format!(
                                            "分组「{gname}」现役节点「{active_display_name}」连续保号慢握手超时，但巡检顺位前 {probed_total} 个候选均未找到双绿且实时验净的热备，保持现役不盲切"
                                        ),
                                    );
                                }
                            } else if effective_charge_exit
                                && (!probed_results.is_empty()
                                    || !rejected_dirty_backup_ids.is_empty())
                            {
                                if matches!(
                                    trigger,
                                    WatchdogFailoverTrigger::RepeatedSessionStorm { .. }
                                        | WatchdogFailoverTrigger::SilentDropStorm { .. }
                                ) && matches!(health, DualProbeHealth::FullHealthy(_))
                                {
                                    // Active node already self-healed; do not lock the whole group
                                    // into 180s outage backoff just because no better 2/2 backup
                                    // passed right now. Enter regular cooldown instead.
                                    let now_hold = Instant::now();
                                    last_auto_switch_at.insert(gid.clone(), now_hold);
                                    last_actual_switch_into_node.remove(&gid);
                                    st.clear_group_auto_switch_into(&gid);
                                    if !matches!(
                                        trigger,
                                        WatchdogFailoverTrigger::SilentDropStorm { .. }
                                    ) {
                                        storm_strikes
                                            .remove(&(gid.clone(), active_node.id.clone()));
                                    }
                                    reconcile_silent_drop_strikes_on_hold(
                                        &mut silent_drop_detector,
                                        &mut relay_wave_book,
                                        trigger,
                                        silent_drop_hit.as_ref(),
                                        &gid,
                                        &active_node.id,
                                        false,
                                        now_hold,
                                    );
                                    st.record_group_auto_switch(&gid);
                                    st.log_app_event(
                                        "warning",
                                        "自动切优",
                                        &format!(
                                            "分组「{gname}」节点「{active_display_name}」已自愈，但顺位前 {probed_total} 个备用均未通过双源全绿及纯净度复核，暂维持当前节点"
                                        ),
                                    );
                                } else {
                                    consecutive_fail_counts.remove(&gid);
                                    consecutive_degraded_counts.remove(&gid);
                                    if !matches!(
                                        trigger,
                                        WatchdogFailoverTrigger::SilentDropStorm { .. }
                                    ) {
                                        storm_strikes
                                            .remove(&(gid.clone(), active_node.id.clone()));
                                    }
                                    last_actual_switch_into_node.remove(&gid);
                                    st.clear_group_auto_switch_into(&gid);
                                    let now = Instant::now();
                                    let now_utc = chrono::Utc::now();
                                    let backoff_until = now + ALL_CANDIDATES_FAILED_BACKOFF;
                                    last_auto_switch_at.insert(gid.clone(), now);
                                    st.record_group_auto_switch(&gid);
                                    failed_group_backoff_until.insert(gid.clone(), backoff_until);
                                    st.set_group_backoff_until(&gid, Some(backoff_until));
                                    let mut executed_reject = false;
                                    if latest_group.fallback_policy
                                        == catcloud_core::models::FallbackPolicy::StrictCircuitBreak
                                        && !topology.chain_group_dependents.contains_key(&gid)
                                        && trigger_allows_strict_circuit_break_reject(trigger, false)
                                    {
                                        let expected_active =
                                            latest_group.active_node_id.as_deref();
                                        match commands::circuit_break_group_to_reject_internal(
                                            &app_h,
                                            &st,
                                            &gid,
                                            Some(expected_active),
                                        )
                                        .await
                                        {
                                            Ok(_) => {
                                                executed_reject = true;
                                            }
                                            Err(err) if err.starts_with("ACTIVE_NODE_CHANGED") => {
                                                executed_reject = true;
                                            }
                                            Err(_) => {}
                                        }
                                    }
                                    if executed_reject {
                                        storm_strikes
                                            .remove(&(gid.clone(), active_node.id.clone()));
                                        cloud_review_parked_silent_drops.remove(&gid);
                                    }
                                    reconcile_silent_drop_strikes_on_hold(
                                        &mut silent_drop_detector,
                                        &mut relay_wave_book,
                                        trigger,
                                        silent_drop_hit.as_ref(),
                                        &gid,
                                        &active_node.id,
                                        executed_reject,
                                        now,
                                    );
                                    should_emit_runtime = true;
                                    commands::refresh_tray(&app_h, &st);

                                    let updated_pool = st.snapshot_node_health_pool();
                                    let candidate_traces = build_watchdog_candidate_traces_with_context(
                                        &latest_group,
                                        &latest_nodes,
                                        &latest_snaps,
                                        &updated_pool,
                                        now,
                                        &active_node.id,
                                        &switch_out_cooldowns,
                                        &probed_results,
                                        Some(&rejected_dirty_backup_ids),
                                        None,
                                        Some(&trace_ctx),
                                    );
                                    let next_recheck_at = (now_utc
                                        + chrono::Duration::seconds(
                                            ALL_CANDIDATES_FAILED_BACKOFF.as_secs() as i64,
                                        ))
                                    .to_rfc3339();
                                    let decision_event = WatchdogDecisionEvent {
                                        timestamp: now_utc.to_rfc3339(),
                                        group_id: gid.clone(),
                                        group_name: gname.clone(),
                                        trigger_reason: format!(
                                            "{trigger_reason_text}（顺位前 {probed_total} 个备选均未通过实测或纯净度复核，进入 180 秒退避）"
                                        ),
                                        action: "backoff_all_candidates_failed".to_string(),
                                        from_node_id: Some(active_node.id.clone()),
                                        from_node_name: Some(active_display_name.clone()),
                                        to_node_id: None,
                                        to_node_name: None,
                                        current_probe_summary,
                                        candidates: candidate_traces,
                                        next_recheck_at: Some(next_recheck_at),
                                        keep_existing_connections: true,
                                    };
                                    let structured_log =
                                        format_watchdog_decision_log_line(&decision_event);
                                    st.log_app_event("warning", "自动切优", &structured_log);
                                    let active_backoffs = build_watchdog_backoff_entries(
                                        &failed_group_backoff_until,
                                        &groups,
                                        &consecutive_fail_counts,
                                        now,
                                        now_utc,
                                    );
                                    let cooldown_entries =
                                        build_watchdog_cooldown_entries_with_topology(
                                            &updated_pool,
                                            &latest_nodes,
                                            Some(&topology),
                                            now,
                                        );
                                    let _ = st.record_watchdog_decision_event(
                                        decision_event,
                                        Some(active_backoffs),
                                        Some(cooldown_entries),
                                    );
                                }
                            } else if should_enter_unblamed_hold_reconcile(
                                effective_charge_exit,
                                attempted_any_candidate_probe,
                                probed_results.is_empty(),
                                rejected_dirty_backup_ids.is_empty(),
                            ) {
                                last_actual_switch_into_node.remove(&gid);
                                st.clear_group_auto_switch_into(&gid);
                                if !matches!(
                                    trigger,
                                    WatchdogFailoverTrigger::SilentDropStorm { .. }
                                ) {
                                    storm_strikes.remove(&(gid.clone(), active_node.id.clone()));
                                }
                                reconcile_silent_drop_strikes_on_hold(
                                    &mut silent_drop_detector,
                                    &mut relay_wave_book,
                                    trigger,
                                    silent_drop_hit.as_ref(),
                                    &gid,
                                    &active_node.id,
                                    false,
                                    Instant::now(),
                                );
                                st.log_app_event(
                                    "info",
                                    "自动切优",
                                    &format!(
                                        "分组「{gname}」现役节点「{active_display_name}」触发「{trigger_reason_text}」，顺位前 {probed_total} 个备用暂未通过双源实测与纯净度复核，保持现役等待上游或节点恢复"
                                    ),
                                );
                            }
                        }
                    }
                }

                if urgent_only_round {
                    continue;
                }

                // Step 2: Lightweight round-robin background 204 sweep of 2-3 non-cooling backup
                // members (bounded concurrency <= 2, 3000ms timeout, retry-before-penalize).
                if st.shutting_down.load(Ordering::SeqCst)
                    || st.probe_running.load(Ordering::SeqCst)
                {
                    if st.probe_running.load(Ordering::SeqCst) {
                        aborted_for_probe = true;
                    }
                    requeue_pending_l1_stalls(&st, std::mem::take(&mut pending_l1_stalls));
                    break;
                }
                if is_watchdog_high_throughput(&st) {
                    if pending_storms.is_empty()
                        && pending_l1_stalls.is_empty()
                        && pending_silent_drops.is_empty()
                    {
                        break;
                    }
                    continue;
                }
                let member_ids = collect_enabled_group_member_ids_from_summaries(&group, &nodes);
                let sweep_ids: Vec<String> = {
                    let now = Instant::now();
                    st.node_health_pool
                        .write()
                        .map(|mut pool| {
                            pool.select_background_sweep_ids(
                                &group.id,
                                &member_ids,
                                Some(&effective_active_id),
                                WATCHDOG_SWEEP_BATCH_SIZE,
                                now,
                            )
                        })
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|id| !probed_this_round.contains(id))
                        .collect()
                };
                if !sweep_ids.is_empty() {
                    let sweep_targets: Vec<(String, String)> = sweep_ids
                        .iter()
                        .map(|id| (id.clone(), resolve_node_compiled_proxy(&st, &nodes, id)))
                        .collect();
                    let sweep_results = probe_node_batch_bounded(
                        &st,
                        &http_client,
                        &ctrl_host,
                        rt.controller_port,
                        &secret,
                        &sweep_targets,
                        WATCHDOG_SWEEP_TIMEOUT_MS,
                    )
                    .await;
                    for (node_id, health) in sweep_results {
                        route_guard::record_passive(&st, round_version, &node_id, health);
                        probed_this_round.insert(node_id);
                        should_emit_runtime = true;
                    }
                }

                // Step 3: Low-frequency background recovery check for 1-2 cooldown-expired or
                // penalized members (two consecutive 2/2 probes lift cooldown into probation,
                // never permanently banning any node).
                if st.shutting_down.load(Ordering::SeqCst)
                    || st.probe_running.load(Ordering::SeqCst)
                {
                    if st.probe_running.load(Ordering::SeqCst) {
                        aborted_for_probe = true;
                    }
                    requeue_pending_l1_stalls(&st, std::mem::take(&mut pending_l1_stalls));
                    break;
                }
                if is_watchdog_high_throughput(&st) {
                    if pending_storms.is_empty()
                        && pending_l1_stalls.is_empty()
                        && pending_silent_drops.is_empty()
                    {
                        break;
                    }
                    continue;
                }
                let recovery_ids: Vec<String> = {
                    let now = Instant::now();
                    st.node_health_pool
                        .read()
                        .map(|pool| {
                            pool.select_recovery_check_ids(
                                &member_ids,
                                WATCHDOG_RECOVERY_LIMIT,
                                now,
                            )
                        })
                        .unwrap_or_default()
                        .into_iter()
                        .filter(|id| !probed_this_round.contains(id))
                        .collect()
                };
                if !recovery_ids.is_empty() {
                    let recovery_targets: Vec<(String, String)> = recovery_ids
                        .iter()
                        .map(|id| (id.clone(), resolve_node_compiled_proxy(&st, &nodes, id)))
                        .collect();
                    let recovery_results = probe_node_batch_bounded(
                        &st,
                        &http_client,
                        &ctrl_host,
                        rt.controller_port,
                        &secret,
                        &recovery_targets,
                        WATCHDOG_SWEEP_TIMEOUT_MS,
                    )
                    .await;
                    for (node_id, health) in recovery_results {
                        route_guard::record_passive(&st, round_version, &node_id, health);
                        should_emit_runtime = true;
                    }
                }
            }

            if st.probe_running.load(Ordering::SeqCst) && !pending_l1_stalls.is_empty() {
                requeue_pending_l1_stalls(&st, std::mem::take(&mut pending_l1_stalls));
            }
            // Prevent any unmatched group's silent-drop hit from lingering outside the loop and
            // bypassing Guard #1 on subsequent ticks, while preserving explicitly cooldown-deferred
            // hits that remain within their original TTL and routing version.
            if !aborted_for_probe && !st.probe_running.load(Ordering::SeqCst) {
                pending_silent_drops.clear();
                pending_silent_drop_first_strikes.clear();
            }
            for (gid, hit) in deferred_silent_drops {
                if st.is_routing_version(hit.routing_version)
                    && hit.sampled_at.elapsed() <= SILENT_DROP_HIT_MAX_AGE
                {
                    pending_silent_drops.entry(gid).or_insert(hit);
                }
            }

            if high_throughput
                && !handled_any_urgent_group
                && !st.shutting_down.load(Ordering::SeqCst)
                && !st.probe_running.load(Ordering::SeqCst)
            {
                maybe_refresh_stale_unhealthy_active_nodes_during_high_throughput(
                    &app_h,
                    &st,
                    &cfg,
                    &http_client,
                    &ctrl_host,
                    rt.controller_port,
                    &secret,
                    &mut last_ht_recovery_refresh_at,
                    &mut failed_group_backoff_until,
                )
                .await;
            }

            if should_emit_runtime && !st.shutting_down.load(Ordering::SeqCst) {
                commands::emit_runtime_snapshot(&app_h, &st);
            }
        }
    });
}

/// Query the live domestic pre-acceleration controller state for silent-drop route fingerprinting
/// with a tight 250ms loopback budget.
///
/// Strictly separates `Concrete(relay)`, explicit `NonSingle("DIRECT" | "REJECT" | LB)`, and
/// `Unavailable` (RPC error/timeout) — NEVER collapses explicit `DIRECT`/`LB`/`REJECT` into
/// `Unavailable` and NEVER falls back to stale `chain_runtime` cache to forge a live match.
async fn resolve_live_preaccel_ctrl_state_for_fingerprint(
    st: &AppState,
    preaccel_cfg: &catcloud_core::models::PreAccelConfig,
) -> super::policy::LivePreAccelCtrlState {
    use super::policy::LivePreAccelCtrlState;
    if !preaccel_cfg.enabled {
        return LivePreAccelCtrlState::Disabled;
    }
    let res = tokio::time::timeout(Duration::from_millis(250), async {
        let outer = st
            .adapter
            .get_group_selected_proxy(catcloud_core::core_adapter::PREACCEL_SELECT_GROUP_NAME)
            .await
            .ok()??;
        let outer_trim = outer.trim().to_string();
        if outer_trim.is_empty() {
            return None;
        }
        if outer_trim.eq_ignore_ascii_case("DIRECT") {
            return Some(LivePreAccelCtrlState::NonSingle("DIRECT".to_string()));
        }
        if outer_trim.eq_ignore_ascii_case("REJECT") {
            return Some(LivePreAccelCtrlState::NonSingle("REJECT".to_string()));
        }
        if outer_trim == catcloud_core::preaccel::PREACCEL_LB_GROUP_NAME {
            return Some(LivePreAccelCtrlState::NonSingle(outer_trim));
        }
        if outer_trim == catcloud_core::core_adapter::PREACCEL_FALLBACK_GROUP_NAME {
            let inner = st
                .adapter
                .get_group_selected_proxy(
                    catcloud_core::core_adapter::PREACCEL_FALLBACK_GROUP_NAME,
                )
                .await
                .ok()??;
            let inner_trim = inner.trim().to_string();
            if inner_trim.is_empty() {
                return None;
            }
            if inner_trim.eq_ignore_ascii_case("DIRECT") {
                return Some(LivePreAccelCtrlState::NonSingle("DIRECT".to_string()));
            }
            if inner_trim.eq_ignore_ascii_case("REJECT") {
                return Some(LivePreAccelCtrlState::NonSingle("REJECT".to_string()));
            }
            if inner_trim == catcloud_core::preaccel::PREACCEL_LB_GROUP_NAME {
                return Some(LivePreAccelCtrlState::NonSingle(inner_trim));
            }
            Some(LivePreAccelCtrlState::Concrete(inner_trim))
        } else {
            Some(LivePreAccelCtrlState::Concrete(outer_trim))
        }
    })
    .await
    .ok()
    .flatten();
    res.unwrap_or(LivePreAccelCtrlState::Unavailable)
}

/// Re-verify right before a late penalty or failover commit that a `SilentDropHit` is still within
/// TTL, on the same routing version, with a readable DB relay table and an identical live domestic
/// pre-acceleration carrier fingerprint (fail-closed on DB/controller errors).
#[allow(clippy::too_many_arguments)]
async fn reverify_silent_drop_path_matches(
    st: &AppState,
    cfg_preaccel: &catcloud_core::models::PreAccelConfig,
    hit: &SilentDropHit,
    active_node_id: &str,
    nodes: &[catcloud_core::models::NodeSummary],
    topology: &catcloud_core::core_adapter::config_compiler::CompiledRoutingTopology,
    groups: &[catcloud_core::models::MultiGroup],
    round_version: crate::commands::TopologyVersion,
) -> bool {
    if !st.is_routing_version(round_version)
        || hit.node_id != active_node_id
        || hit.sampled_at.elapsed() > SILENT_DROP_HIT_MAX_AGE
    {
        return false;
    }
    let live_now = resolve_live_preaccel_ctrl_state_for_fingerprint(st, cfg_preaccel).await;
    if !st.is_routing_version(round_version)
        || hit.sampled_at.elapsed() > SILENT_DROP_HIT_MAX_AGE
    {
        return false;
    }
    let Some(enabled_relays) = st
        .storage
        .lock()
        .ok()
        .and_then(|db| db.list_preaccel_relays(true).ok())
    else {
        return false;
    };
    let fallback_names: HashMap<&str, &str> = nodes
        .iter()
        .map(|n| (n.id.as_str(), n.name.as_str()))
        .collect();
    let recheck = super::policy::resolve_node_silent_drop_path_info_by_id(
        active_node_id,
        &fallback_names,
        topology,
        groups,
        cfg_preaccel,
        &enabled_relays,
        round_version.core_session_id,
        &live_now,
    );
    st.is_routing_version(round_version)
        && hit.sampled_at.elapsed() <= SILENT_DROP_HIT_MAX_AGE
        && !recheck.preaccel_identity_uncertain
        && recheck.route_fingerprint == hit.route_fingerprint
}

/// Decide whether a `!effective_charge_exit` (`RecoverOnly`) failover pass that found no
/// qualified backup must enter the hold-reconcile branch (retaining the latest real silent-drop
/// strike and logging the hold). Under `require_strict_clean` (e.g. pure relay-reviewed silent
/// drop), failed/degraded/inconclusive backups are skipped without pushing to `probed_results`,
/// so `attempted_any_candidate_probe` ensures the hold-reconcile branch is NEVER skipped!
fn should_enter_unblamed_hold_reconcile(
    effective_charge_exit: bool,
    attempted_any_candidate_probe: bool,
    probed_results_empty: bool,
    rejected_dirty_empty: bool,
) -> bool {
    !effective_charge_exit
        && (attempted_any_candidate_probe || !probed_results_empty || !rejected_dirty_empty)
}

/// Reconcile silent-drop strike memory when a failover review keeps the active node unchanged:
/// - If the route changed or strict REJECT executed, wipe all strikes for `(group_id, node_id)`.
/// - If a `SilentDropStorm` review kept the same active route because no backup qualified right
///   now, retain ONLY the latest valid in-window strike on the exact `(group, node, route_fp)`
///   source queue so a subsequent independent collapse (e.g. 77s later) re-confirms immediately
///   instead of resetting back to "1st observation".
/// - Unrelated triggers (`L1StallBlackhole`, `RepeatedSessionStorm`, etc.) do not wipe or
///   fabricate silent-drop strikes.
#[allow(clippy::too_many_arguments)]
fn reconcile_silent_drop_strikes_on_hold(
    silent_drop_detector: &mut SilentDropDetector,
    relay_wave_book: &mut RelayWaveBook,
    trigger: WatchdogFailoverTrigger,
    silent_drop_hit: Option<&SilentDropHit>,
    group_id: &str,
    active_node_id: &str,
    route_changed_or_rejected: bool,
    now: Instant,
) {
    if route_changed_or_rejected {
        silent_drop_detector.clear_strikes_for(group_id, active_node_id);
        relay_wave_book.clear_for_group_node(group_id, active_node_id);
        return;
    }
    if matches!(trigger, WatchdogFailoverTrigger::SilentDropStorm { .. })
        && let Some(hit) = silent_drop_hit
        && hit.group_id == group_id
        && hit.node_id == active_node_id
    {
        if hit.relay_reviewed {
            relay_wave_book.retain_latest_strike_for(
                group_id,
                active_node_id,
                &hit.route_fingerprint,
                hit.routing_version,
                now,
            );
        } else {
            silent_drop_detector.retain_latest_strike_for(
                group_id,
                active_node_id,
                &hit.route_fingerprint,
                hit.escalated_from_chain_front,
                now,
            );
        }
    }
}

/// Resolve current `(version, active_map, display_map, uncertain_groups)` for active business
/// groups so `RelayWaveBook::apply_receipt` verifies live path identity and generation at commit
/// time while distinguishing transient unreadable carrier identity (`uncertain_groups` -> Busy)
/// from genuine route changes.
async fn resolve_live_wave_group_active_map(
    st: &AppState,
    cfg: &catcloud_core::models::AppConfig,
) -> Option<(
    crate::commands::TopologyVersion,
    HashMap<String, (String, String)>,
    HashMap<String, (String, String)>,
    HashSet<String>,
)> {
    let (version, topology) = st.routing_snapshot();
    let (groups, full_nodes, enabled_relays) = st.storage.lock().ok().and_then(|db| {
        let groups = db.list_multi_groups().ok()?;
        let full_nodes = db.list_nodes().ok()?;
        let enabled_relays = db.list_preaccel_relays(true).ok()?;
        Some((groups, full_nodes, enabled_relays))
    })?;
    let live_preaccel_state =
        resolve_live_preaccel_ctrl_state_for_fingerprint(st, &cfg.preaccel).await;
    if !st.is_routing_version(version) {
        return None;
    }
    let node_map: HashMap<&str, &catcloud_core::models::ProxyNode> =
        full_nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let mut active_map = HashMap::new();
    let mut display_map = HashMap::new();
    let mut uncertain_groups = HashSet::new();
    for g in &groups {
        if route_guard::pure_front(&topology, g) {
            continue;
        }
        let Some(active_node) = commands::resolve_valid_group_active_node(g, &full_nodes) else {
            continue;
        };
        let path_info = resolve_node_silent_drop_path_info(
            &active_node,
            &node_map,
            &topology,
            &groups,
            &cfg.preaccel,
            &enabled_relays,
            version.core_session_id,
            &live_preaccel_state,
        );
        if path_info.preaccel_identity_uncertain {
            uncertain_groups.insert(g.id.clone());
            continue;
        }
        let nname = disambiguate_node_display_name(&active_node.id, &full_nodes, Some(&topology));
        active_map.insert(
            g.id.clone(),
            (active_node.id.clone(), path_info.route_fingerprint),
        );
        display_map.insert(g.id.clone(), (g.name.clone(), nname));
    }
    Some((version, active_map, display_map, uncertain_groups))
}

/// Perform one lightweight loopback `/connections` snapshot sample for the silent-drop detector.
/// Logs 1st-wave observations, wakes `preaccel_guard` on concurrent domestic relay `Inner` tunnel
/// drops, and enqueues confirmed 2nd-wave hits for the watchdog's normal `route_guard`-protected
/// failover path.
async fn run_silent_drop_sample_pass(
    st: &AppState,
    cfg: &catcloud_core::models::AppConfig,
    detector: &mut SilentDropDetector,
    relay_wave_book: &mut RelayWaveBook,
    pending_silent_drops: &mut HashMap<String, SilentDropHit>,
    pending_silent_drop_first_strikes: &mut HashMap<String, SilentDropHit>,
    cloud_review_parked_silent_drops: &mut HashMap<String, (String, SilentDropHit)>,
) {
    let (version, topology) = st.routing_snapshot();
    // Fail closed on any DB read error (never degrade `list_preaccel_relays(true)` error into an
    // empty slice that could masquerade as "confirmed zero relays").
    let db_snap = st.storage.lock().ok().and_then(|db| {
        let groups = db.list_multi_groups().ok()?;
        let full_nodes = db.list_nodes().ok()?;
        let enabled_relays = db.list_preaccel_relays(true).ok()?;
        Some((groups, full_nodes, enabled_relays))
    });
    let Some((groups, full_nodes, enabled_relays)) = db_snap else {
        return;
    };
    if groups.is_empty() || full_nodes.is_empty() {
        detector.reset_all();
        relay_wave_book.reset_all();
        pending_silent_drops.clear();
        pending_silent_drop_first_strikes.clear();
        cloud_review_parked_silent_drops.clear();
        return;
    }

    let primary_gid = cfg
        .active_group_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|aid| {
            groups
                .iter()
                .find(|g| g.id == aid && !topology.chain_only_group_ids.contains(aid))
                .map(|g| g.id.clone())
        })
        .or_else(|| {
            groups
                .iter()
                .find(|group| !topology.chain_only_group_ids.contains(&group.id))
                .map(|g| g.id.clone())
        });

    let node_map: HashMap<&str, &catcloud_core::models::ProxyNode> =
        full_nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let mut targets: Vec<MonitoredGroupTarget> = Vec::new();
    let mut group_display_names: HashMap<String, String> = HashMap::new();
    let mut node_display_names: HashMap<String, String> = HashMap::new();
    // Query global live domestic pre-acceleration controller state ONCE per sample pass outside
    // the group loop (avoids N*250ms head-of-line blocking across multiple failover groups).
    let live_preaccel_state =
        resolve_live_preaccel_ctrl_state_for_fingerprint(st, &cfg.preaccel).await;

    for g in &groups {
        if route_guard::pure_front(&topology, g) {
            continue;
        }
        let is_primary = primary_gid.as_deref() == Some(g.id.as_str());
        if !(is_primary || g.independent_routing) {
            continue;
        }
        if !matches!(
            g.mode,
            MultiGroupMode::StickyBest | MultiGroupMode::ConditionalPool
        ) {
            continue;
        }
        let enabled_members = super::policy::collect_enabled_group_member_ids(g, &full_nodes);
        if enabled_members.len() < 2 {
            continue;
        }
        let Some(active_node) = commands::resolve_valid_group_active_node(g, &full_nodes) else {
            continue;
        };
        let g_proxy_name = topology
            .group_names
            .get(&g.id)
            .cloned()
            .unwrap_or_else(|| g.name.trim().to_string());
        let active_proxy_name = st.resolve_compiled_proxy_name(&active_node.id, &active_node.name);
        let path_info = resolve_node_silent_drop_path_info(
            &active_node,
            &node_map,
            &topology,
            &groups,
            &cfg.preaccel,
            &enabled_relays,
            version.core_session_id,
            &live_preaccel_state,
        );
        group_display_names.insert(g.id.clone(), g.name.clone());
        node_display_names.insert(
            active_node.id.clone(),
            disambiguate_node_display_name(&active_node.id, &full_nodes, Some(&topology)),
        );
        targets.push(MonitoredGroupTarget {
            group_id: g.id.clone(),
            group_proxy_name: g_proxy_name,
            active_node_id: active_node.id.clone(),
            active_node_proxy_name: active_proxy_name,
            route_fingerprint: path_info.route_fingerprint,
            uses_domestic_preaccel: path_info.uses_domestic_preaccel,
            preaccel_is_multi_member: path_info.preaccel_is_multi_member,
            chain_front_is_multi_member: path_info.chain_front_is_multi_member,
            chain_front_has_switchable_group: path_info.chain_front_has_switchable_group,
            preaccel_identity_uncertain: path_info.preaccel_identity_uncertain,
            preaccel_inner_tokens: path_info.preaccel_inner_tokens,
            chain_front_inner_tokens: path_info.chain_front_inner_tokens,
        });
    }

    if targets.is_empty() {
        detector.reset_all();
        relay_wave_book.reset_all();
        pending_silent_drops.clear();
        pending_silent_drop_first_strikes.clear();
        cloud_review_parked_silent_drops.clear();
        return;
    }

    let Ok(Ok(conn_snap)) =
        tokio::time::timeout(Duration::from_millis(800), st.adapter.list_connections()).await
    else {
        return;
    };
    if !st.is_routing_version(version) || st.probe_running.load(Ordering::SeqCst) {
        return;
    }

    let suppress_planned_close = st.is_in_planned_close_window(SILENT_DROP_PLANNED_CLOSE_GRACE);
    let in_relay_failover_grace = st.is_in_relay_failover_storm_grace();
    let has_recent_direct_outage = st.has_recent_direct_outage();

    let verdicts = detector.observe_snapshot(
        version,
        &targets,
        &conn_snap.connections,
        suppress_planned_close,
        in_relay_failover_grace,
        has_recent_direct_outage,
        Instant::now(),
        chrono::Utc::now(),
    );

    let domestic_cohort_size = verdicts
        .iter()
        .filter(|v| matches!(v, SilentDropVerdict::SuspectDomesticRelay { .. }))
        .count();
    let mut suspect_relay_woken = false;
    let now_verdict = Instant::now();
    for verdict in verdicts {
        match verdict {
            SilentDropVerdict::SuspectDomesticRelay {
                group_id,
                node_id,
                route_key,
                routing_version,
                sampled_at,
                dropped_app_count,
                prev_app_established,
                distinct_procs,
                distinct_hosts,
                new_conn_count,
                correlated_new_conn_count,
                dropped_relay_inner_count,
                prev_relay_inner_established,
                dropped_front_inner_count,
                prev_front_inner_established,
                uses_domestic_preaccel,
                preaccel_is_multi_member,
                preaccel_identity_uncertain,
                has_chain_front,
            } => {
                // Pause any stale pending exit-blaming silent-drop hit for this group while
                // domestic relay arbitration runs; only replace a parked cloud-review hit if a
                // fresh wave ticket is actually reserved or ordinary suspect review is queued.
                pending_silent_drops.remove(&group_id);
                pending_silent_drop_first_strikes.remove(&group_id);
                st.clear_silent_drop_first_strike(&group_id, &node_id);
                let gname = group_display_names
                    .get(&group_id)
                    .map(String::as_str)
                    .unwrap_or(&group_id);
                let nname = node_display_names
                    .get(&node_id)
                    .map(String::as_str)
                    .unwrap_or(&node_id);
                let attributable_direct_global = uses_domestic_preaccel
                    && !preaccel_is_multi_member
                    && !preaccel_identity_uncertain
                    && !has_chain_front
                    && matches!(
                        super::policy::extract_route_fingerprint_relay_identity(&route_key),
                        Some(super::policy::RouteFingerprintRelayIdentity::Live { .. })
                    )
                    && cfg.preaccel.enabled
                    && cfg.preaccel.auto_failover
                    && matches!(
                        topology.bindings.get(&node_id),
                        Some(catcloud_core::core_adapter::config_compiler::CompiledDialerBinding::GlobalPreAccel)
                    );
                if attributable_direct_global {
                    let reserved = relay_wave_book.reserve(
                        RelayWaveKey {
                            routing_version,
                            group_id: group_id.clone(),
                            node_id: node_id.clone(),
                            route_fingerprint: route_key.clone(),
                        },
                        sampled_at,
                        RelayWaveStats {
                            dropped_count: dropped_app_count,
                            prev_established: prev_app_established,
                            distinct_procs,
                            distinct_hosts,
                            new_conn_count,
                            correlated_new_conn_count,
                            chain_front_dropped_count: dropped_front_inner_count,
                            chain_front_prev_established: prev_front_inner_established,
                        },
                        domestic_cohort_size,
                        now_verdict,
                    );
                    if reserved {
                        cloud_review_parked_silent_drops.remove(&group_id);
                    }
                    let queue_note = if reserved {
                        "暂不直接归责海外出口并已排队精确国内中转端到端复核"
                    } else {
                        "同路径精确复核已在途或处于去重冷却窗，暂不直接归责海外出口"
                    };
                    st.log_app_event(
                        "warning",
                        "国内提速",
                        &format!(
                            "检测到分组「{gname}」节点「{nname}」活跃长连接骤降（{prev_app_established} 条跌去 {dropped_app_count} 条）且对应国内中转隧道同秒跌去 {dropped_relay_inner_count}/{prev_relay_inner_established} 条，{queue_note}"
                        ),
                    );
                } else {
                    cloud_review_parked_silent_drops.remove(&group_id);
                    st.log_app_event(
                        "warning",
                        "国内提速",
                        &format!(
                            "检测到分组「{gname}」节点「{nname}」活跃长连接骤降（{prev_app_established} 条跌去 {dropped_app_count} 条）且对应国内中转隧道同秒跌去 {dropped_relay_inner_count}/{prev_relay_inner_established} 条，暂不归责海外出口并已排队国内中转端到端复核"
                        ),
                    );
                    if !suspect_relay_woken {
                        st.request_preaccel_suspect_e2e_check_for_route(Some(route_key));
                        suspect_relay_woken = true;
                    }
                }
            }
            SilentDropVerdict::SuspectChainFront {
                group_id,
                node_id,
                route_key,
                dropped_app_count,
                prev_app_established,
                dropped_front_inner_count,
                prev_front_inner_established,
            } => {
                // Revoke any stale pending exit-blaming silent-drop hit for this group.
                pending_silent_drops.remove(&group_id);
                pending_silent_drop_first_strikes.remove(&group_id);
                st.clear_silent_drop_first_strike(&group_id, &node_id);
                cloud_review_parked_silent_drops.remove(&group_id);
                let gname = group_display_names
                    .get(&group_id)
                    .map(String::as_str)
                    .unwrap_or(&group_id);
                let nname = node_display_names
                    .get(&node_id)
                    .map(String::as_str)
                    .unwrap_or(&node_id);
                st.log_app_event(
                    "warning",
                    "自动切优",
                    &format!(
                        "检测到分组「{gname}」链式落地节点「{nname}」活跃长连接骤降（{prev_app_established} 条跌去 {dropped_app_count} 条），且底层可切换前置组隧道同秒跌去 {dropped_front_inner_count}/{prev_front_inner_established} 条（路径：{route_key}），15 分钟内第 1 次暂不归责海外落地；若同路径未切换前置再次复发将自动升级切离"
                    ),
                );
            }
            SilentDropVerdict::ActiveNodeSilentDrop(hit) => {
                let gname = group_display_names
                    .get(&hit.group_id)
                    .map(String::as_str)
                    .unwrap_or(&hit.group_id);
                let nname = node_display_names
                    .get(&hit.node_id)
                    .map(String::as_str)
                    .unwrap_or(&hit.node_id);
                let scope = if hit.distinct_procs > 0 {
                    format!("{} 类进程", hit.distinct_procs)
                } else {
                    format!("{} 个目标域", hit.distinct_hosts)
                };
                let front_note = if hit.chain_front_prev_established > 0 {
                    if hit.escalated_from_chain_front {
                        format!(
                            "；可切换前置组同路径再次塌陷（{}/{} 条）且未自愈，防死锁升级触发切优复核",
                            hit.chain_front_dropped_count, hit.chain_front_prev_established
                        )
                    } else {
                        format!(
                            "，含绑死链式前置隧道同步跌去 {}/{} 条",
                            hit.chain_front_dropped_count, hit.chain_front_prev_established
                        )
                    }
                } else {
                    String::new()
                };
                if hit.confirmed_for_failover {
                    st.log_app_event(
                        "warning",
                        "自动切优",
                        &format!(
                            "分组「{gname}」现役节点「{nname}」15 分钟内第 {} 次出现非计划活跃长连接静默骤降（{} 条跌去 {} 条，波及 {scope}，新建 {} 条 / 相关重连 {} 条{front_note}），立即触发切优复核",
                            hit.strikes_in_window,
                            hit.prev_established,
                            hit.dropped_count,
                            hit.new_conn_count,
                            hit.correlated_new_conn_count
                        ),
                    );
                    cloud_review_parked_silent_drops.remove(&hit.group_id);
                    pending_silent_drop_first_strikes.remove(&hit.group_id);
                    pending_silent_drops.insert(hit.group_id.clone(), hit);
                } else {
                    st.record_silent_drop_first_strike(
                        &hit.group_id,
                        &hit.node_id,
                        hit.routing_version,
                        hit.sampled_at,
                    );
                    st.log_app_event(
                        "warning",
                        "自动切优",
                        &format!(
                            "分组「{gname}」现役节点「{nname}」检测到非计划活跃长连接静默骤降（{} 条跌去 {} 条，波及 {scope}，新建 {} 条 / 相关重连 {} 条{front_note}；15 分钟内第 {} 次观察，立即进行双源实测复核）",
                            hit.prev_established,
                            hit.dropped_count,
                            hit.new_conn_count,
                            hit.correlated_new_conn_count,
                            hit.strikes_in_window
                        ),
                    );
                    if !pending_silent_drops.contains_key(&hit.group_id) {
                        pending_silent_drop_first_strikes.insert(hit.group_id.clone(), hit);
                    }
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ConfirmedOutageInstabilityAction {
    event_kind: NodeInstabilityEventKind,
    engage_storm_strong_cooldown: bool,
}

fn resolve_confirmed_outage_instability_action(
    trigger: WatchdogFailoverTrigger,
    any_backup_dual_probe_passed: bool,
    has_storm_alert: bool,
) -> Option<ConfirmedOutageInstabilityAction> {
    if !any_backup_dual_probe_passed {
        return None;
    }
    match trigger {
        WatchdogFailoverTrigger::TotalOutage { .. } => {
            if has_storm_alert {
                Some(ConfirmedOutageInstabilityAction {
                    event_kind: NodeInstabilityEventKind::SessionStorm,
                    engage_storm_strong_cooldown: true,
                })
            } else {
                Some(ConfirmedOutageInstabilityAction {
                    event_kind: NodeInstabilityEventKind::TotalOutage,
                    engage_storm_strong_cooldown: false,
                })
            }
        }
        WatchdogFailoverTrigger::SilentDropStorm { .. }
        | WatchdogFailoverTrigger::RepeatedSessionStorm { .. }
            if has_storm_alert =>
        {
            Some(ConfirmedOutageInstabilityAction {
                event_kind: NodeInstabilityEventKind::SessionStorm,
                engage_storm_strong_cooldown: true,
            })
        }
        _ => None,
    }
}

#[cfg_attr(not(test), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
pub(super) fn persist_attributed_outage(
    gate: route_guard::Gate,
    storage: &std::sync::Mutex<catcloud_core::storage::Storage>,
    health_pool: &std::sync::RwLock<catcloud_core::strategy::health_pool::NodeHealthPool>,
    node_id: &str,
    trigger: WatchdogFailoverTrigger,
    backup_verified: bool,
    storm: bool,
    reason: &str,
    now: Instant,
) -> bool {
    persist_attributed_outage_with_escape(
        gate,
        storage,
        health_pool,
        node_id,
        trigger,
        backup_verified,
        storm,
        false,
        reason,
        now,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn persist_attributed_outage_with_escape(
    gate: route_guard::Gate,
    storage: &std::sync::Mutex<catcloud_core::storage::Storage>,
    health_pool: &std::sync::RwLock<catcloud_core::strategy::health_pool::NodeHealthPool>,
    node_id: &str,
    trigger: WatchdogFailoverTrigger,
    backup_verified: bool,
    storm: bool,
    used_emergency_escape: bool,
    reason: &str,
    now: Instant,
) -> bool {
    if !gate.may_charge() { return false; }
    let recorded_storm = persist_confirmed_outage_instability_with_escape(
        storage,
        health_pool,
        node_id,
        trigger,
        backup_verified,
        storm,
        used_emergency_escape,
        reason,
        now,
    );
    if gate == route_guard::Gate::ConfirmedLanding && backup_verified && !storm
        && matches!(trigger, WatchdogFailoverTrigger::TotalOutage { .. })
    {
        if let Ok(mut pool) = health_pool.write() {
            pool.record_verified_landing_failure(node_id, now);
            return true;
        }
    }
    recorded_storm
}

/// Apply bounded, strictly in-memory (`NodeHealthPool`) same-upstream positive-control charging
/// when `gate == Gate::RecoverOnly` (e.g. global/affinity domestic `:443` pre-acceleration or
/// single-select chain) and a backup sharing the **exact same** verified single upstream binding
/// as `active_node_id` passed live verification while controller group selections stayed unchanged:
/// - NEVER writes persistent 24h SQLite instability rows (those remain strictly reserved for
///   `Gate::Accountable` / `Gate::ConfirmedLanding`), eliminating any chance of permanently
///   tainting innocent exits during fake-green shared-cloud incidents.
/// - Failed/degraded backup candidates sharing `active_binding` receive in-memory backoff so dead
///   backups (e.g. half-dead AnyTLS lines) immediately lose stale high formula rank.
/// - An active node triggering `RepeatedSessionStorm` OR `TotalOutage` with `has_storm_alert`
///   receives the escalating in-memory `SessionStorm` strong cooldown (`900s -> 2700s -> 7200s`,
///   or `2700s -> 7200s` on rapid bad-backup emergency escape) plus 2h in-memory instability demotion.
/// - An active node triggering `SustainedDegraded` or non-storm `TotalOutage` (when upstream was
///   verified single-path and not an unconfirmed shared-cloud `Inconclusive + TotalFailure`)
///   receives bounded in-memory `NodeHealthPool` backoff/degraded state.
#[cfg_attr(not(test), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
pub(super) fn commit_same_upstream_positive_control_penalties(
    gate: route_guard::Gate,
    health_pool: &std::sync::RwLock<catcloud_core::strategy::health_pool::NodeHealthPool>,
    topology: &catcloud_core::core_adapter::config_compiler::CompiledRoutingTopology,
    active_upstream_positive_control_verified: bool,
    active_node_id: &str,
    active_health: DualProbeHealth,
    trigger: WatchdogFailoverTrigger,
    has_storm_alert: bool,
    deferred_backup_probes: &[(String, DualProbeHealth)],
    now: Instant,
) -> (bool, bool) {
    commit_same_upstream_positive_control_penalties_with_escape(
        gate,
        health_pool,
        topology,
        active_upstream_positive_control_verified,
        active_node_id,
        active_health,
        trigger,
        has_storm_alert,
        false,
        deferred_backup_probes,
        now,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn commit_same_upstream_positive_control_penalties_with_escape(
    gate: route_guard::Gate,
    health_pool: &std::sync::RwLock<catcloud_core::strategy::health_pool::NodeHealthPool>,
    topology: &catcloud_core::core_adapter::config_compiler::CompiledRoutingTopology,
    active_upstream_positive_control_verified: bool,
    active_node_id: &str,
    active_health: DualProbeHealth,
    trigger: WatchdogFailoverTrigger,
    has_storm_alert: bool,
    used_emergency_escape: bool,
    deferred_backup_probes: &[(String, DualProbeHealth)],
    now: Instant,
) -> (bool, bool) {
    if !active_upstream_positive_control_verified {
        return (false, false);
    }
    let Some(active_binding) = topology.bindings.get(active_node_id) else {
        return (false, false);
    };
    if !route_guard::same_upstream_binding_eligible(active_binding, Some(active_binding), true) {
        return (false, false);
    }

    let mut any_recorded = false;
    for (cand_id, cand_health) in deferred_backup_probes {
        if matches!(cand_health, DualProbeHealth::FullHealthy(_)) {
            continue;
        }
        let same_verified_upstream = topology.bindings.get(cand_id) == Some(active_binding);
        if same_verified_upstream {
            let (rt_health, rt_ms) = dual_health_to_runtime(*cand_health);
            if let Ok(mut pool) = health_pool.write() {
                pool.record_probe_result(cand_id, rt_health, rt_ms, now);
                any_recorded = true;
            }
        }
    }

    if !gate.may_charge() && gate.may_recover() {
        match trigger {
            WatchdogFailoverTrigger::RepeatedSessionStorm { .. } => {
                if let Ok(mut pool) = health_pool.write() {
                    if used_emergency_escape {
                        pool.record_rapid_dud_storm_failure(active_node_id, now);
                    } else {
                        pool.record_session_storm_failure(active_node_id, now);
                    }
                }
                any_recorded = true;
            }
            WatchdogFailoverTrigger::SilentDropStorm { .. } if has_storm_alert => {
                if let Ok(mut pool) = health_pool.write() {
                    if used_emergency_escape {
                        pool.record_rapid_dud_storm_failure(active_node_id, now);
                    } else {
                        pool.record_session_storm_failure(active_node_id, now);
                    }
                }
                any_recorded = true;
            }
            WatchdogFailoverTrigger::SilentDropStorm { .. } => {
                // Pure relay-reviewed `RecoveryOnly` (no independent `storm_alert` / non-reviewed
                // silent-drop blame): preserve failed same-upstream backup penalties above, while
                // keeping ZERO active-node 900s/2700s strong cooldown side effects.
            }
            WatchdogFailoverTrigger::TotalOutage { .. } if has_storm_alert => {
                if let Ok(mut pool) = health_pool.write() {
                    if used_emergency_escape {
                        pool.record_rapid_dud_storm_failure(active_node_id, now);
                    } else {
                        pool.record_session_storm_failure(active_node_id, now);
                    }
                }
                any_recorded = true;
            }
            WatchdogFailoverTrigger::TotalOutage { .. }
            | WatchdogFailoverTrigger::SustainedDegraded { .. } => {
                let (rt_health, rt_ms) = dual_health_to_runtime(active_health);
                if let Ok(mut pool) = health_pool.write() {
                    pool.record_probe_result(active_node_id, rt_health, rt_ms, now);
                }
                any_recorded = true;
            }
            WatchdogFailoverTrigger::L1StallBlackhole => {}
        }
    }

    (any_recorded, true)
}

#[cfg_attr(not(test), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
fn persist_confirmed_outage_instability(
    storage: &std::sync::Mutex<catcloud_core::storage::Storage>,
    health_pool: &std::sync::RwLock<catcloud_core::strategy::health_pool::NodeHealthPool>,
    node_id: &str,
    trigger: WatchdogFailoverTrigger,
    any_backup_dual_probe_passed: bool,
    has_storm_alert: bool,
    trigger_reason_text: &str,
    now: Instant,
) -> bool {
    persist_confirmed_outage_instability_with_escape(
        storage,
        health_pool,
        node_id,
        trigger,
        any_backup_dual_probe_passed,
        has_storm_alert,
        false,
        trigger_reason_text,
        now,
    )
}

#[allow(clippy::too_many_arguments)]
fn persist_confirmed_outage_instability_with_escape(
    storage: &std::sync::Mutex<catcloud_core::storage::Storage>,
    health_pool: &std::sync::RwLock<catcloud_core::strategy::health_pool::NodeHealthPool>,
    node_id: &str,
    trigger: WatchdogFailoverTrigger,
    any_backup_dual_probe_passed: bool,
    has_storm_alert: bool,
    used_emergency_escape: bool,
    trigger_reason_text: &str,
    now: Instant,
) -> bool {
    let Some(action) = resolve_confirmed_outage_instability_action(
        trigger,
        any_backup_dual_probe_passed,
        has_storm_alert,
    ) else {
        return false;
    };
    if let Ok(db) = storage.lock() {
        let _ = db.record_node_instability_event(node_id, action.event_kind, trigger_reason_text);
    }
    if action.engage_storm_strong_cooldown {
        if let Ok(mut pool) = health_pool.write() {
            if used_emergency_escape {
                pool.record_rapid_dud_storm_failure(node_id, now);
            } else {
                pool.record_session_storm_failure(node_id, now);
            }
        }
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::storm::SessionStormAlert;
    use catcloud_core::models::{ProxyNode, SubscriptionRecord, node_instability_tier};
    use catcloud_core::storage::Storage;
    use catcloud_core::strategy::health_pool::{NodeHealthPool, SESSION_STORM_COOLDOWN_SECS};

    #[test]
    fn storm_accompanied_total_outage_upgrades_to_session_storm_with_900s_cooldown() {
        let storage = Storage::open_in_memory().expect("open in-memory storage");
        storage
            .upsert_subscription(&SubscriptionRecord {
                id: "sub-1".to_string(),
                name: "Sub 1".to_string(),
                ..Default::default()
            })
            .expect("insert subscription");
        for id in ["node-storm", "node-plain"] {
            storage
                .upsert_node(&ProxyNode {
                    id: id.to_string(),
                    sub_id: "sub-1".to_string(),
                    name: id.to_string(),
                    protocol: "anytls".to_string(),
                    enabled: true,
                    multiplier: 1.0,
                    ..Default::default()
                })
                .expect("insert node");
        }
        let storage_lock = std::sync::Mutex::new(storage);
        let pool_lock = std::sync::RwLock::new(NodeHealthPool::new());

        let now = Instant::now();
        let storm_alert = SessionStormAlert {
            group_name: "AI".to_string(),
            burst_count: 10,
            window_secs: 10,
            triggered_at: now,
            severe_session_create: false,
        };
        let mut fails = 0u32;
        let mut degraded = 0u32;
        let mut strikes = VecDeque::new();
        let tick = super::super::policy::evaluate_storm_assisted_tick(
            DualProbeHealth::TotalFailure,
            Some(&storm_alert),
            &mut fails,
            &mut degraded,
            2,
            true,
            &mut strikes,
            now,
        );
        let WatchdogTickDecision::Trigger(trigger) = tick else {
            panic!("expected TotalOutage trigger for storm + TotalFailure, got {tick:?}");
        };
        assert!(matches!(trigger, WatchdogFailoverTrigger::TotalOutage { .. }));

        // 1. When no backup passed dual probe (possible local ISP outage), persist nothing and
        //    do NOT engage 900s strong cooldown.
        assert!(!persist_confirmed_outage_instability(
            &storage_lock,
            &pool_lock,
            "node-storm",
            trigger,
            false,
            true,
            "storm + total failure",
            now,
        ));
        assert!(
            storage_lock
                .lock()
                .unwrap()
                .get_probe_snapshot("node-storm", None)
                .unwrap()
                .is_none()
        );
        assert!(!pool_lock.read().unwrap().is_in_cooldown("node-storm", now));

        // 2. Once at least one backup passes dual probe AND a storm alert accompanied TotalFailure:
        //    upgrade SQLite evidence to `SessionStorm`, engage 900s strong cooldown, and request
        //    runtime snapshot emission (`true`).
        assert!(persist_confirmed_outage_instability(
            &storage_lock,
            &pool_lock,
            "node-storm",
            trigger,
            true,
            true,
            "storm + total failure",
            now,
        ));
        let storm_snap = storage_lock
            .lock()
            .unwrap()
            .get_probe_snapshot("node-storm", None)
            .unwrap()
            .expect("synthetic instability snapshot persisted");
        assert!(!storm_snap.has_real_probe_data());
        assert_eq!(storm_snap.recent_instability_count, 1);
        assert_eq!(storm_snap.recent_storm_count, 1);
        assert_eq!(storm_snap.recent_6h_storm_count, 1);
        assert_eq!(node_instability_tier(Some(&storm_snap)), 1);
        {
            let mut pool = pool_lock.write().unwrap();
            assert!(pool.is_in_cooldown("node-storm", now));
            let entry = pool.get("node-storm").expect("storm entry exists");
            assert!(entry.is_in_storm_cooldown(now));
            assert_eq!(entry.cooldown_remaining_sec(now), SESSION_STORM_COOLDOWN_SECS);
            pool.reset_node_at("node-storm", now);
            assert!(
                pool.is_in_cooldown("node-storm", now),
                "routine reset_node must NOT lift 900s storm strong cooldown"
            );
        }

        // 3. Without a storm alert, confirmed TotalOutage stays `TotalOutage` (no 900s storm cooldown).
        assert!(!persist_confirmed_outage_instability(
            &storage_lock,
            &pool_lock,
            "node-plain",
            trigger,
            true,
            false,
            "plain total failure",
            now,
        ));
        let plain_snap = storage_lock
            .lock()
            .unwrap()
            .get_probe_snapshot("node-plain", None)
            .unwrap()
            .expect("plain outage snapshot persisted");
        assert_eq!(plain_snap.recent_instability_count, 1);
        assert_eq!(plain_snap.recent_storm_count, 0);
        assert_eq!(plain_snap.recent_6h_storm_count, 0);
        assert!(!pool_lock.read().unwrap().is_in_cooldown("node-plain", now));

        // 4. Non-TotalOutage triggers do not double-record through this path.
        assert_eq!(
            resolve_confirmed_outage_instability_action(
                WatchdogFailoverTrigger::SustainedDegraded {
                    degraded_rounds: 4,
                    failed_source: "Google",
                },
                true,
                true,
            ),
            None
        );
    }

    #[tokio::test]
    async fn pending_l1_stalls_requeue_survives_probe_running_and_bypasses_group_backoff() {
        use catcloud_core::models::AppConfig;
        use catcloud_core::process_guard::JobGuard;
        use catcloud_core::AppPaths;

        let tmp = std::env::temp_dir().join(format!(
            "catcloud_watchdog_l1_requeue_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let paths = AppPaths::from_data_dir(tmp.clone(), true).expect("create temp AppPaths");
        let storage = Storage::open(&paths.db_path).expect("open temp sqlite storage");
        let job_guard = Arc::new(JobGuard::new().expect("create JobGuard"));
        let state = AppState::new(paths, AppConfig::default(), storage, job_guard);

        // 1. `should_run_watchdog_active_step` penetrates 180s `in_group_backoff` when L1 stall
        //    alert is present, while still honoring backoff during routine ticks.
        assert!(!should_run_watchdog_active_step(true, false));
        assert!(should_run_watchdog_active_step(true, true));
        assert!(should_run_watchdog_active_step(false, false));
        assert!(should_run_watchdog_active_step(false, true));

        // 2. Draining alerts then hitting `probe_running` / `mitigated_faulty_relay` must requeue
        //    all unconsumed alerts without firing an immediate wake notification (no busy loop).
        state.push_l1_stall_alert("g-main", "node-blackhole-1");
        state.push_l1_stall_alert("g-aux", "node-blackhole-2");
        // Consume the notification generated by `push_l1_stall_alert`.
        state.watchdog_wake_notify.notified().await;

        let mut drained = state.drain_l1_stall_alerts();
        assert_eq!(drained.len(), 2);
        assert!(state.drain_l1_stall_alerts().is_empty());

        // Simulate a newer alert arriving for `g-aux` while this tick was in flight.
        state.push_l1_stall_alert("g-aux", "node-blackhole-2-newer");
        state.watchdog_wake_notify.notified().await;

        // Requeue remaining unconsumed alerts on transient `probe_running` interruption.
        state.probe_running.store(true, Ordering::SeqCst);
        requeue_pending_l1_stalls(&state, std::mem::take(&mut drained));

        // Verify requeue did NOT trigger a new `watchdog_wake_notify` permit (preventing spin).
        let woken_immediately = tokio::time::timeout(
            Duration::from_millis(30),
            state.watchdog_wake_notify.notified(),
        )
        .await
        .is_ok();
        assert!(
            !woken_immediately,
            "requeue_pending_l1_stalls must NOT immediately re-notify watchdog_wake_notify"
        );

        let after_requeue = state.drain_l1_stall_alerts();
        assert_eq!(
            after_requeue.get("g-main").map(String::as_str),
            Some("node-blackhole-1"),
            "unconsumed g-main L1 stall alert must survive probe_running interruption"
        );
        assert_eq!(
            after_requeue.get("g-aux").map(String::as_str),
            Some("node-blackhole-2-newer"),
            "requeue must preserve newer alert already queued for the same group"
        );

        // 3. When shutting down, requeue is a no-op so shutdown exits cleanly.
        state.shutting_down.store(true, Ordering::SeqCst);
        let mut late = HashMap::new();
        late.insert("g-main".to_string(), "node-blackhole-1".to_string());
        requeue_pending_l1_stalls(&state, late);
        assert!(state.drain_l1_stall_alerts().is_empty());

        drop(state);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn same_upstream_positive_control_charges_in_memory_only_and_blocks_cross_upstream_bleed() {
        use catcloud_core::core_adapter::config_compiler::{
            CompiledDialerBinding, CompiledRoutingTopology,
        };

        let pool = std::sync::RwLock::new(NodeHealthPool::new());
        let mut topology = CompiledRoutingTopology::default();
        for id in ["tw-02-a", "tw-03-a", "tw-05", "tw-06", "tw-08"] {
            topology
                .bindings
                .insert(id.into(), CompiledDialerBinding::GlobalPreAccel);
        }
        topology.bindings.insert(
            "aff-fail".into(),
            CompiledDialerBinding::AffinityPreAccel("aff-other".into()),
        );
        topology
            .bindings
            .insert("direct-node".into(), CompiledDialerBinding::Direct);
        let now = Instant::now();
        let storm_trigger = WatchdogFailoverTrigger::RepeatedSessionStorm {
            burst_count: 20,
            window_secs: 180,
            strikes_in_window: 2,
        };
        let total_trigger = WatchdogFailoverTrigger::TotalOutage { fail_count: 2 };
        let degraded = DualProbeHealth::Degraded {
            passed_delay_ms: 187,
            failed_source: "Cloudflare",
        };
        let deferred = vec![
            ("tw-03-a".to_string(), DualProbeHealth::TotalFailure),
            ("aff-fail".to_string(), DualProbeHealth::TotalFailure),
        ];

        // 1. Unverified upstream / TOCTOU readback mismatch / no same-upstream pass => ZERO penalties.
        assert_eq!(
            commit_same_upstream_positive_control_penalties(
                route_guard::Gate::RecoverOnly,
                &pool,
                &topology,
                false,
                "tw-02-a",
                degraded,
                storm_trigger,
                true,
                &deferred,
                now,
            ),
            (false, false)
        );
        // Direct active node is ineligible for positive-control helper (Direct already charges natively).
        assert_eq!(
            commit_same_upstream_positive_control_penalties(
                route_guard::Gate::RecoverOnly,
                &pool,
                &topology,
                true,
                "direct-node",
                degraded,
                storm_trigger,
                true,
                &deferred,
                now,
            ),
            (false, false)
        );
        assert!(pool.read().unwrap().is_empty());

        // 2. Verified same-upstream positive control on `GlobalPreAccel`:
        //    - Failed same-cloud backup `tw-03-a` enters 60s in-memory backoff cooldown.
        //    - Different affinity cloud backup `aff-fail` MUST NOT be charged (blocks A-P0-1 / B-P1-4).
        //    - Storming `tw-02-a` gets 900s in-memory strong storm cooldown (no SQLite taint, A-P0-2).
        assert_eq!(
            commit_same_upstream_positive_control_penalties(
                route_guard::Gate::RecoverOnly,
                &pool,
                &topology,
                true,
                "tw-02-a",
                degraded,
                storm_trigger,
                true,
                &deferred,
                now,
            ),
            (true, true)
        );
        {
            let p = pool.read().unwrap();
            assert!(p.is_in_cooldown("tw-03-a", now));
            assert!(
                p.get("aff-fail").is_none(),
                "different affinity cloud backup must NOT be charged by GlobalPreAccel control"
            );
            let active_entry = p.get("tw-02-a").expect("storm active entry");
            assert!(active_entry.is_in_storm_cooldown(now));
            assert_eq!(
                active_entry.cooldown_remaining_sec(now),
                SESSION_STORM_COOLDOWN_SECS
            );
        }

        // 3. `TotalOutage + storm` (B-P0-2 path B) ALSO gets 900s strong storm cooldown so a
        //    totally-dead storming line is NEVER penalized less than a half-dead degraded line.
        assert_eq!(
            commit_same_upstream_positive_control_penalties(
                route_guard::Gate::RecoverOnly,
                &pool,
                &topology,
                true,
                "tw-05",
                DualProbeHealth::TotalFailure,
                total_trigger,
                true,
                &[],
                now,
            ),
            (true, true)
        );
        {
            let p = pool.read().unwrap();
            let entry = p.get("tw-05").expect("tw-05 storm total outage entry");
            assert!(entry.is_in_storm_cooldown(now));
            assert_eq!(entry.cooldown_remaining_sec(now), SESSION_STORM_COOLDOWN_SECS);
        }

        // 4. Plain `TotalOutage` (no storm) with verified single-path positive control gets
        //    standard in-memory backoff cooldown so it cannot bounce back after 45s.
        assert_eq!(
            commit_same_upstream_positive_control_penalties(
                route_guard::Gate::RecoverOnly,
                &pool,
                &topology,
                true,
                "tw-08",
                DualProbeHealth::TotalFailure,
                total_trigger,
                false,
                &[],
                now,
            ),
            (true, true)
        );
        {
            let p = pool.read().unwrap();
            let entry = p.get("tw-08").expect("tw-08 plain total outage entry");
            assert!(entry.is_in_cooldown(now));
            assert!(!entry.is_in_storm_cooldown(now));
        }

        // 5. Rapid bad-backup emergency escape under `RecoverOnly` starts directly at the 2700s
        //    (45m) escalated in-memory storm tier and marks 2h runtime instability tier 1,
        //    escalating to 7200s (2h) on relapse — still with ZERO SQLite taint.
        assert_eq!(
            commit_same_upstream_positive_control_penalties_with_escape(
                route_guard::Gate::RecoverOnly,
                &pool,
                &topology,
                true,
                "tw-06",
                DualProbeHealth::TotalFailure,
                total_trigger,
                true,
                true,
                &[],
                now,
            ),
            (true, true)
        );
        {
            let p = pool.read().unwrap();
            let entry = p.get("tw-06").expect("tw-06 rapid dud escape entry");
            assert!(entry.is_in_storm_cooldown(now));
            assert_eq!(
                entry.cooldown_remaining_sec(now),
                catcloud_core::strategy::health_pool::SESSION_STORM_COOLDOWN_LADDER_SECS[1]
            );
            assert_eq!(p.runtime_instability_tier("tw-06", now), 1);
        }
    }

    #[test]
    fn reconcile_silent_drop_strikes_on_hold_retains_latest_for_silent_drop_and_clears_on_reject() {
        let mut det = SilentDropDetector::new();
        let mut book = RelayWaveBook::new();
        let ver = crate::commands::TopologyVersion {
            core_session_id: 1,
            topology_gen: 1,
            route_selection_gen: 1,
        };
        let fp = "sess:1:pa:global:ri:live:r1@ep1=Ali-HZ:palb:0:cflb:0:cf:";
        let key = RelayWaveKey {
            routing_version: ver,
            group_id: "grp-tw".into(),
            node_id: "tw-05".into(),
            route_fingerprint: fp.into(),
        };
        let live = HashMap::from([(
            "grp-tw".to_string(),
            ("tw-05".to_string(), fp.to_string()),
        )]);
        let stats = RelayWaveStats {
            dropped_count: 54,
            prev_established: 64,
            distinct_procs: 3,
            distinct_hosts: 4,
            new_conn_count: 5,
            correlated_new_conn_count: 4,
            chain_front_dropped_count: 0,
            chain_front_prev_established: 0,
        };
        let t0 = Instant::now();
        assert!(book.reserve(key.clone(), t0, stats, 1, t0));
        let tk1 = book.take_due_ticket(t0, ver).unwrap();
        let _ = book.apply_receipt(
            super::super::relay_wave_book::WaveReviewReceipt {
                ticket_seq: tk1.ticket_seq,
                at: t0 + Duration::from_secs(1),
                observation: super::super::relay_wave_book::WaveReviewObservation::ControlHealthy {
                    active_relay_name: "Ali-HZ".into(),
                    reference_group_id: "grp-tw".into(),
                    reference_node_id: "tw-05".into(),
                },
            },
            t0 + Duration::from_secs(1),
            ver,
            &live,
            false,
            false,
        );
        let t60 = t0 + Duration::from_secs(60);
        assert!(book.reserve(key.clone(), t60, stats, 1, t60));
        let tk2 = book.take_due_ticket(t60, ver).unwrap();
        let hit = match book.apply_receipt(
            super::super::relay_wave_book::WaveReviewReceipt {
                ticket_seq: tk2.ticket_seq,
                at: t60 + Duration::from_secs(1),
                observation: super::super::relay_wave_book::WaveReviewObservation::ControlHealthy {
                    active_relay_name: "Ali-HZ".into(),
                    reference_group_id: "grp-tw".into(),
                    reference_node_id: "tw-05".into(),
                },
            },
            t60 + Duration::from_secs(1),
            ver,
            &live,
            false,
            false,
        ) {
            WaveApplyOutcome::Confirmed { hit, .. } => hit,
            other => panic!("expected confirmed hit, got {other:?}"),
        };
        assert_eq!(book.verified_strike_count(&key), 2);

        // Unrelated L1 trigger must NOT wipe silent-drop strikes!
        reconcile_silent_drop_strikes_on_hold(
            &mut det,
            &mut book,
            WatchdogFailoverTrigger::L1StallBlackhole,
            Some(&hit),
            "grp-tw",
            "tw-05",
            false,
            t60 + Duration::from_secs(2),
        );
        assert_eq!(book.verified_strike_count(&key), 2);

        // SilentDropStorm kept active (no qualified backup) -> retain latest 1 real strike.
        let silent_trigger = WatchdogFailoverTrigger::SilentDropStorm {
            dropped_count: 54,
            prev_established: 64,
            distinct_procs: 3,
            strikes_in_window: 2,
        };
        reconcile_silent_drop_strikes_on_hold(
            &mut det,
            &mut book,
            silent_trigger,
            Some(&hit),
            "grp-tw",
            "tw-05",
            false,
            t60 + Duration::from_secs(3),
        );
        assert_eq!(book.verified_strike_count(&key), 1);

        // StrictCircuitBreak REJECT or route change -> hard clear all strikes to 0.
        reconcile_silent_drop_strikes_on_hold(
            &mut det,
            &mut book,
            silent_trigger,
            Some(&hit),
            "grp-tw",
            "tw-05",
            true,
            t60 + Duration::from_secs(4),
        );
        assert_eq!(book.verified_strike_count(&key), 0);
    }

    #[test]
    fn relay_reviewed_recovery_only_never_charges_active_strong_cooldown_and_strict_clean_rejects_inconclusive()
    {
        use catcloud_core::core_adapter::config_compiler::{
            CompiledDialerBinding, CompiledRoutingTopology,
        };
        use catcloud_core::strategy::health_pool::NodeHealthPool;
        use std::sync::RwLock;

        let mut topology = CompiledRoutingTopology::default();
        topology
            .bindings
            .insert("tw-05".to_string(), CompiledDialerBinding::GlobalPreAccel);
        topology
            .bindings
            .insert("tw-bad-bk".to_string(), CompiledDialerBinding::GlobalPreAccel);
        let pool = RwLock::new(NodeHealthPool::new());
        let now = Instant::now();
        let silent_trigger = WatchdogFailoverTrigger::SilentDropStorm {
            dropped_count: 54,
            prev_established: 64,
            distinct_procs: 3,
            strikes_in_window: 2,
        };
        let deferred = vec![("tw-bad-bk".to_string(), DualProbeHealth::TotalFailure)];

        // 1. Pure relay-reviewed RecoveryOnly (`has_storm_alert = false`):
        //    failed same-upstream backup STILL gets in-memory backoff, while active `tw-05`
        //    receives ZERO strong cooldown / health-pool charge!
        let (recorded, verified) = commit_same_upstream_positive_control_penalties_with_escape(
            route_guard::Gate::RecoverOnly,
            &pool,
            &topology,
            true,
            "tw-05",
            DualProbeHealth::FullHealthy(48),
            silent_trigger,
            false,
            false,
            &deferred,
            now,
        );
        assert!(recorded && verified);
        {
            let p = pool.read().unwrap();
            assert!(
                p.is_in_cooldown("tw-bad-bk", now),
                "failed same-upstream backup should still record backoff"
            );
            assert!(
                p.get("tw-05").is_none(),
                "pure relay-reviewed RecoveryOnly MUST NOT charge active node strong cooldown"
            );
        }

        // 2. Non-reviewed / independent storm evidence (`has_storm_alert = true`) STILL applies
        //    normal 900s in-memory storm cooldown.
        let _ = commit_same_upstream_positive_control_penalties_with_escape(
            route_guard::Gate::RecoverOnly,
            &pool,
            &topology,
            true,
            "tw-05",
            DualProbeHealth::FullHealthy(48),
            silent_trigger,
            true,
            false,
            &[],
            now,
        );
        assert!(
            pool.read()
                .unwrap()
                .get("tw-05")
                .is_some_and(|e| e.is_in_storm_cooldown(now))
        );

        // 3. Strict-clean pre-switch gate for pure relay-reviewed silent-drop rejects Inconclusive
        //    and RiskDetected while accepting Clean.
        let inc = crate::account_guard::PreSwitchVerifyOutcome::Inconclusive {
            reason: "timeout".to_string(),
        };
        let risk = crate::account_guard::PreSwitchVerifyOutcome::RiskDetected {
            reasons: vec!["gemini_blocked".to_string()],
        };
        assert_eq!(
            evaluate_pre_switch_gate_for_trigger_with_strict(silent_trigger, true, &inc),
            PreSwitchGateAction::RejectInconclusiveStrict
        );
        assert_eq!(
            evaluate_pre_switch_gate_for_trigger_with_strict(silent_trigger, true, &risk),
            PreSwitchGateAction::RejectRisk
        );
        assert_eq!(
            evaluate_pre_switch_gate_for_trigger_with_strict(
                silent_trigger,
                true,
                &crate::account_guard::PreSwitchVerifyOutcome::Clean
            ),
            PreSwitchGateAction::Accept
        );

        // 4. Unblamed RecoveryOnly (`!effective_charge_exit`) under `require_strict_clean`
        //    leaves `probed_results` AND `rejected_dirty_backup_ids` empty when all backups fail
        //    with TotalFailure / Degraded / Inconclusive: `attempted_any_candidate_probe = true`
        //    MUST still enter Branch 4 hold-reconcile (never fall through and drop retain_latest!).
        assert!(should_enter_unblamed_hold_reconcile(false, true, true, true));
        assert!(!should_enter_unblamed_hold_reconcile(false, false, true, true));
        assert!(!should_enter_unblamed_hold_reconcile(true, true, true, true));
    }

    #[test]
    fn relay_fault_four_book_cleanup_scopes_to_faulty_carrier_and_preserves_affinity_carrier() {
        use super::super::relay_wave_book::{
            RelayWaveBook, RelayWaveKey, RelayWaveStats, WaveApplyOutcome, WaveReviewObservation,
            WaveReviewReceipt,
        };
        use super::super::silent_drop::SilentDropHit;

        let ver = crate::commands::TopologyVersion {
            core_session_id: 9,
            topology_gen: 1,
            route_selection_gen: 1,
        };
        let now = Instant::now();
        let fp_global_a = "sess:9:pa:global:ri:live:r1@anytls:443:aaa=Ali-HZ:443:palb:0:cflb:0:cf:";
        let fp_affinity_b = "sess:9:pa:aff-1:ri:pool:[1:r2@anytls:443:bbb]:palb:0:cflb:0:cf:";

        let mut book = RelayWaveBook::new();
        let key_a = RelayWaveKey {
            routing_version: ver,
            group_id: "grp-a".into(),
            node_id: "node-a".into(),
            route_fingerprint: fp_global_a.into(),
        };
        let stats = RelayWaveStats {
            dropped_count: 10,
            prev_established: 12,
            distinct_procs: 3,
            distinct_hosts: 3,
            new_conn_count: 2,
            correlated_new_conn_count: 2,
            chain_front_dropped_count: 0,
            chain_front_prev_established: 0,
        };
        assert!(book.reserve(key_a.clone(), now, stats, 1, now));
        let tk = book.take_due_ticket(now, ver).expect("ticket due");

        let mk_hit = |gid: &str, nid: &str, fp: &str| SilentDropHit {
            group_id: gid.into(),
            node_id: nid.into(),
            route_fingerprint: fp.into(),
            uses_domestic_preaccel: true,
            routing_version: ver,
            sampled_at: now,
            dropped_count: 10,
            prev_established: 12,
            distinct_procs: 3,
            distinct_hosts: 3,
            new_conn_count: 2,
            correlated_new_conn_count: 2,
            strikes_in_window: 2,
            confirmed_for_failover: true,
            chain_front_dropped_count: 0,
            chain_front_prev_established: 0,
            escalated_from_chain_front: false,
            relay_reviewed: true,
        };
        let mut parked: HashMap<String, (String, SilentDropHit)> = HashMap::from([
            ("grp-a".into(), ("r1".into(), mk_hit("grp-a", "node-a", fp_global_a))),
            ("grp-b".into(), ("r2".into(), mk_hit("grp-b", "node-b", fp_affinity_b))),
        ]);
        let mut pending: HashMap<String, SilentDropHit> = HashMap::from([
            ("grp-a".into(), mk_hit("grp-a", "node-a", fp_global_a)),
            ("grp-b".into(), mk_hit("grp-b", "node-b", fp_affinity_b)),
        ]);

        let outcome = book.apply_receipt(
            WaveReviewReceipt {
                ticket_seq: tk.ticket_seq,
                at: now + Duration::from_secs(1),
                observation: WaveReviewObservation::RelayFault {
                    active_relay_name: "Ali-HZ:443".into(),
                },
            },
            now + Duration::from_secs(1),
            ver,
            &HashMap::new(),
            false,
            false,
        );
        let WaveApplyOutcome::RelayFaultCleared { active_relay_name } = outcome else {
            panic!("expected RelayFaultCleared, got {outcome:?}");
        };
        assert_eq!(active_relay_name, "Ali-HZ:443");

        // Mirror runner four-book carrier-scoped cleanup.
        parked.retain(|_, (_, hit)| {
            !super::super::policy::route_fingerprint_uses_concrete_relay(
                &hit.route_fingerprint,
                &active_relay_name,
                None,
            )
        });
        pending.retain(|_, hit| {
            !super::super::policy::route_fingerprint_uses_concrete_relay(
                &hit.route_fingerprint,
                &active_relay_name,
                None,
            )
        });
        assert!(!parked.contains_key("grp-a"), "faulty global relay A parked hit must be revoked");
        assert!(!pending.contains_key("grp-a"), "faulty global relay A pending mailbox hit must be revoked");
        assert!(parked.contains_key("grp-b"), "independent affinity carrier B parked hit MUST survive");
        assert!(pending.contains_key("grp-b"), "independent affinity carrier B pending hit MUST survive");
    }

    #[test]
    fn deferred_cross_cloud_slot_preserves_base_revs_across_unrelated_mid_window_noop_wakes() {
        use super::super::chain_runtime::{ChainRuntime, FinishCloudReviewResult};

        let ver = crate::commands::TopologyVersion {
            core_session_id: 11,
            topology_gen: 3,
            route_selection_gen: 2,
        };
        let t0 = Instant::now();

        // Scenario A: initial pure-stale review enters 15s deferred retry (`base=(1, 0)`) ->
        // unrelated mid-window L1 stall wake returns Noop (`on_non_retry_tick`) ->
        // new shared concern S coalesces onto reviewing -> due retry refreshes to S yet gets
        // RetryPending -> old 15s budget expires -> S MUST be re-queued ONCE (`shared_requeued`),
        // keeping sibling exits protected and owner parked hit alive; then S's own dedicated 15s
        // budget without further upgrades terminates cleanly!
        let rt_a = ChainRuntime::default();
        assert!(rt_a.observe_cloud_incident(ver, "cloud-a", "exit-1", true, false, Some(t0)));
        let req0 = rt_a.take_cross_cloud_request(ver).expect("initial pure-stale");
        assert!(req0.stale_revision >= 1);
        assert_eq!(req0.shared_revision, 0);

        let mut slot_a = DeferredCrossCloudSlot::default();
        slot_a.record_retry_pending(None, ver, t0, Some(req0.clone()));
        assert!(slot_a.is_active());

        // Mid-window unrelated L1 wake at t0 + 1s (cooling -> poll returns CoolingOrEmpty, guard returns Noop).
        assert!(matches!(
            slot_a.poll_for_tick(ver, t0 + Duration::from_secs(1), false),
            DeferredBudgetPoll::CoolingOrEmpty
        ));
        slot_a.on_non_retry_tick();
        assert!(slot_a.is_active());
        assert_eq!(
            slot_a.active.as_ref().and_then(|b| b.base_revs),
            Some((req0.stale_revision, 0)),
            "unrelated mid-window Noop wake MUST NOT clear deferred base_revs"
        );

        // New shared-cloud concern S arrives during the window.
        let _ = rt_a.observe_cloud_incident(ver, "cloud-a", "exit-2", true, false, None);

        // At t0 + 4s due retry: refreshes to live target (now carrying S > 0), hits RetryPending again.
        let due_a = match slot_a.poll_for_tick(ver, t0 + Duration::from_secs(4), true) {
            DeferredBudgetPoll::Due(b) => b,
            _ => panic!("expected Due at t0+4s"),
        };
        let refreshed_s = rt_a
            .refresh_reviewing_target(ver, due_a.target.as_ref().unwrap())
            .expect("live reviewing with S");
        assert!(refreshed_s.shared_revision > 0);
        slot_a.record_retry_pending(Some(due_a), ver, t0 + Duration::from_secs(4), Some(refreshed_s));
        assert_eq!(
            slot_a.active.as_ref().and_then(|b| b.base_revs),
            Some((req0.stale_revision, 0)),
            "RetryPending refresh MUST keep original opening base_revs"
        );

        // At t0 + 16s old budget expires -> finish with opening base_revs MUST re-queue pure-shared S!
        let exp_a = match slot_a.poll_for_tick(ver, t0 + Duration::from_secs(16), true) {
            DeferredBudgetPoll::Expired(b) => b,
            _ => panic!("expected Expired at t0+16s"),
        };
        let (bs, bsh) = exp_a.base_revs.unwrap();
        let et = exp_a.target.unwrap();
        let res_exp = rt_a.finish_cloud_review_for_target(
            ver,
            &et.cloud_id,
            &et.node_id,
            bs,
            bsh,
            false,
            false,
        );
        assert_eq!(
            res_exp,
            FinishCloudReviewResult::Settled {
                stale_cleared: false,
                replay_parked: false,
                shared_requeued: true,
            }
        );
        assert!(
            rt_a.cloud_review_blocking_target(ver, "cloud-a", "exit-sibling", true),
            "sibling exit MUST stay protected by re-queued shared concern S"
        );
        assert!(
            rt_a.cloud_review_pending_for_target(ver, "cloud-a", "exit-1"),
            "owner parked hit stays valid while re-queued shared concern S awaits review"
        );

        // Now S opens its OWN dedicated 15s budget (`base=(0, S)`) and expires with no newer revision -> terminates!
        let req_s = rt_a.take_cross_cloud_request(ver).expect("re-queued pure-shared S");
        assert!(req_s.stale_suspected_at.is_none());
        assert!(req_s.shared_revision > 0);
        slot_a.record_retry_pending(None, ver, t0 + Duration::from_secs(17), Some(req_s.clone()));
        let exp_s = match slot_a.poll_for_tick(ver, t0 + Duration::from_secs(33), true) {
            DeferredBudgetPoll::Expired(b) => b,
            _ => panic!("expected dedicated S budget to expire"),
        };
        let (bs2, bsh2) = exp_s.base_revs.unwrap();
        assert_eq!(
            rt_a.finish_cloud_review_for_target(ver, "cloud-a", "exit-1", bs2, bsh2, false, false),
            FinishCloudReviewResult::Settled {
                stale_cleared: false,
                replay_parked: false,
                shared_requeued: false,
            },
            "dedicated S budget without newer revisions MUST terminate cleanly"
        );
        assert!(!rt_a.cloud_review_blocking_target(ver, "cloud-a", "exit-sibling", true));

        // Scenario B: initial pure-shared review (`base=(0, 1)`) -> unrelated mid-window Noop wake ->
        // mid-flight stale upgrade (`stale_rev > 0`) -> RetryPending -> old 15s budget expires ->
        // MUST return `UpgradedRequeued` instead of swallowing the newer stale upgrade!
        let rt_b = ChainRuntime::default();
        assert!(rt_b.observe_cloud_incident(ver, "cloud-b", "exit-1", true, false, None));
        let req_b0 = rt_b.take_cross_cloud_request(ver).expect("initial pure-shared");
        assert_eq!(req_b0.stale_revision, 0);
        let mut slot_b = DeferredCrossCloudSlot::default();
        slot_b.record_retry_pending(None, ver, t0, Some(req_b0.clone()));
        assert!(matches!(
            slot_b.poll_for_tick(ver, t0 + Duration::from_secs(1), false),
            DeferredBudgetPoll::CoolingOrEmpty
        ));
        slot_b.on_non_retry_tick();
        let _ = rt_b.observe_cloud_incident(ver, "cloud-b", "exit-1", true, false, Some(t0 + Duration::from_secs(2)));
        let due_b = match slot_b.poll_for_tick(ver, t0 + Duration::from_secs(4), true) {
            DeferredBudgetPoll::Due(b) => b,
            _ => panic!("expected Due at t0+4s"),
        };
        let refreshed_stale = rt_b
            .refresh_reviewing_target(ver, due_b.target.as_ref().unwrap())
            .expect("live reviewing with stale upgrade");
        assert!(refreshed_stale.stale_revision > 0);
        slot_b.record_retry_pending(Some(due_b), ver, t0 + Duration::from_secs(4), Some(refreshed_stale));
        let exp_b = match slot_b.poll_for_tick(ver, t0 + Duration::from_secs(16), true) {
            DeferredBudgetPoll::Expired(b) => b,
            _ => panic!("expected Expired at t0+16s"),
        };
        let (bbs, bbsh) = exp_b.base_revs.unwrap();
        assert_eq!(
            rt_b.finish_cloud_review_for_target(ver, "cloud-b", "exit-1", bbs, bbsh, false, false),
            FinishCloudReviewResult::UpgradedRequeued,
            "mid-window stale upgrade must be re-queued even after unrelated Noop wake + RetryPending"
        );

        // Scenario C (R9 P1): Due tick retires expired stale target (`requested = None`), then
        // accompanying `relay_dial_alerts` hits `RetryPending` -> MUST NOT resurrect zombie
        // `target` or `base_revs` so later `Expired` cannot mis-delete parked hits awaiting the
        // re-queued pure-shared review!
        let mut slot_c = DeferredCrossCloudSlot::default();
        slot_c.record_retry_pending(None, ver, t0, Some(req0.clone()));
        let due_c = match slot_c.poll_for_tick(ver, t0 + Duration::from_secs(4), true) {
            DeferredBudgetPoll::Due(b) => b,
            _ => panic!("expected Due at t0+4s"),
        };
        // Simulate defense-in-depth inside `record_retry_pending` even if a caller passes a Due
        // budget whose fields weren't pre-cleared.
        slot_c.record_retry_pending(Some(due_c), ver, t0 + Duration::from_secs(4), None);
        assert!(
            slot_c.active.as_ref().is_some_and(|b| b.target.is_none() && b.base_revs.is_none()),
            "RetryPending with requested=None on a resumed Due budget MUST clear target and base_revs"
        );
        let exp_c = match slot_c.poll_for_tick(ver, t0 + Duration::from_secs(16), true) {
            DeferredBudgetPoll::Expired(b) => b,
            _ => panic!("expected Expired at t0+16s"),
        };
        assert!(exp_c.target.is_none(), "expired targetless relay-dial budget must NOT yield zombie target");
        assert!(exp_c.base_revs.is_none());
    }
}
