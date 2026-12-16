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
    disambiguate_node_display_name, dual_health_to_runtime, evaluate_pre_switch_gate_for_trigger,
    evaluate_storm_assisted_tick_with_context, evaluate_watchdog_active_health_tick,
    filter_l1_stall_failover_candidates, format_dual_probe_summary, format_trigger_reason,
    format_watchdog_decision_log_line, has_verified_fast_clean_standby,
    is_watchdog_high_throughput, prioritize_with_topology_and_pool,
    resolve_effective_watchdog_cooldown_elapsed_with_signal,
    resolve_effective_watchdog_switch_close_policy, resolve_l1_stall_override_trigger,
    resolve_node_compiled_proxy, should_skip_tick_after_wake,
    should_suppress_watchdog_for_high_throughput, trigger_allows_strict_circuit_break_reject,
};
use super::preaccel_guard::{
    PreAccelGuardState, PreAccelGuardTickOutcome, maybe_run_preaccel_guard_tick,
    sync_enabled_relay_endpoints_from_db,
};
use super::probes::{
    maybe_refresh_stale_unhealthy_active_nodes_during_high_throughput,
    probe_compiled_proxy_dual_health_with_retry, probe_node_batch_bounded,
};
use super::{
    WATCHDOG_ACTIVE_PROBE_TIMEOUT_MS, WATCHDOG_CANDIDATE_PROBE_TIMEOUT_MS, WATCHDOG_INTERVAL_SECS,
    WATCHDOG_MAX_FAILOVER_CANDIDATES, WATCHDOG_RECOVERY_LIMIT, WATCHDOG_STORM_STRIKE_WINDOW,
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
        const DEFERRED_CROSS_CLOUD_MAX_WINDOW: Duration = Duration::from_secs(15);
        const DEFERRED_CROSS_CLOUD_SLEEP_CAP: Duration = Duration::from_secs(4);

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
        let mut deferred_cross_cloud = None;
        let mut deferred_target = None;
        let mut deferred_relay_alerts = HashMap::new();
        if let Some(st) = app_h.try_state::<AppState>() {
            sync_enabled_relay_endpoints_from_db(&st);
        }

        loop {
            let deferred_wake = deferred_cross_cloud.is_some();
            let sleep_duration = if deferred_wake {
                DEFERRED_CROSS_CLOUD_SLEEP_CAP
            } else {
                Duration::from_secs(WATCHDOG_INTERVAL_SECS)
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

            let Some(st) = app_h.try_state::<AppState>() else {
                break;
            };
            if st.shutting_down.load(Ordering::SeqCst) {
                break;
            }

            // Skip health checks while isolated speed probes are saturating local bandwidth
            // (do NOT drain pending storm / L1-stall alerts here so real alerts survive brief probes).
            if st.probe_running.load(Ordering::SeqCst) {
                continue;
            }

            let cfg = st.snapshot_config();
            if cfg.proxy_mode == ProxyMode::Direct {
                let _ = st.drain_session_storm_alerts();
                let _ = st.drain_l1_stall_alerts();
                let _ = st.drain_relay_dial_alerts();
                let _ = st.take_preaccel_suspect_e2e_check();
                let _ = st.take_preaccel_health_recheck();
                st.clear_active_relay_throughput_audit();
                if let Some((prev_version, _)) = deferred_cross_cloud.take() {
                    st.chain_runtime.finish_cloud_review(prev_version);
                }
                deferred_target = None;
                deferred_relay_alerts.clear();
                consecutive_fail_counts.clear();
                consecutive_degraded_counts.clear();
                preaccel_guard_state.reset();
                st.chain_runtime.clear_relay_health();
                continue;
            }

            if !st.adapter.has_live_controller().await {
                let _ = st.drain_session_storm_alerts();
                let _ = st.drain_l1_stall_alerts();
                let _ = st.drain_relay_dial_alerts();
                let _ = st.take_preaccel_suspect_e2e_check();
                let _ = st.take_preaccel_health_recheck();
                st.clear_active_relay_throughput_audit();
                if let Some((prev_version, _)) = deferred_cross_cloud.take() {
                    st.chain_runtime.finish_cloud_review(prev_version);
                }
                deferred_target = None;
                deferred_relay_alerts.clear();
                consecutive_fail_counts.clear();
                consecutive_degraded_counts.clear();
                preaccel_guard_state.reset();
                st.chain_runtime.clear_relay_health();
                continue;
            }
            let rt = st.adapter.runtime_status().await;
            if !rt.running {
                let _ = st.drain_session_storm_alerts();
                let _ = st.drain_l1_stall_alerts();
                let _ = st.drain_relay_dial_alerts();
                let _ = st.take_preaccel_suspect_e2e_check();
                let _ = st.take_preaccel_health_recheck();
                st.clear_active_relay_throughput_audit();
                if let Some((prev_version, _)) = deferred_cross_cloud.take() {
                    st.chain_runtime.finish_cloud_review(prev_version);
                }
                deferred_target = None;
                deferred_relay_alerts.clear();
                consecutive_fail_counts.clear();
                consecutive_degraded_counts.clear();
                preaccel_guard_state.reset();
                st.chain_runtime.clear_relay_health();
                continue;
            }

            let mut pending_storms = st.drain_session_storm_alerts();
            let mut pending_l1_stalls = st.drain_l1_stall_alerts();
            let start_version = st.routing_snapshot().0;
            let mut pending_relay_dial_alerts = st.drain_relay_dial_alerts();
            let prev_deferred = deferred_cross_cloud.take();
            let retry = prev_deferred.filter(|(version, until)| {
                start_version == *version && Instant::now() < *until
            });
            if retry.is_none() && deferred_target.take().is_some() {
                if let Some((prev_version, _)) = prev_deferred {
                    st.chain_runtime.finish_cloud_review(prev_version);
                }
                st.chain_runtime.finish_cloud_review(start_version);
            }
            if retry.is_some() {
                for (name, alert) in deferred_relay_alerts.drain() {
                    pending_relay_dial_alerts.entry(name).or_insert(alert);
                }
            } else {
                deferred_relay_alerts.clear();
            }
            let high_throughput = is_watchdog_high_throughput(&st);
            let mut has_pending_storms = !pending_storms.is_empty();
            let has_pending_l1_stalls = !pending_l1_stalls.is_empty();
            let has_relay_dial_alerts = !pending_relay_dial_alerts.is_empty();
            // Keep overseas urgent alerts strictly decoupled from domestic relay-dial alerts so
            // a one-off relay dial timeout never bypasses Guard #1 for overseas probing.
            let mut has_urgent_alerts = has_pending_storms || has_pending_l1_stalls;
            let requested = st.chain_runtime.take_cross_cloud_request(start_version)
                .or_else(|| deferred_target.take().filter(|_| retry.is_some()));
            let force_cross_cloud = requested.is_some() || retry.is_some();
            let has_sub_reconcile = st
                .watchdog_sub_reconcile_pending
                .swap(false, Ordering::AcqRel);
            let has_suspect_e2e_request = st.take_preaccel_suspect_e2e_check();
            let has_health_recheck_request = st.take_preaccel_health_recheck();
            let has_any_wake_reason = has_urgent_alerts
                || has_relay_dial_alerts
                || force_cross_cloud
                || has_sub_reconcile
                || has_suspect_e2e_request
                || has_health_recheck_request;

            let secret = st.adapter.controller_secret().await;
            let ctrl_host = match rt.controller_host.trim() {
                "" | "0.0.0.0" | "::" => "127.0.0.1".to_string(),
                h if h.contains(':') && !h.starts_with('[') => format!("[{h}]"),
                h => h.to_string(),
            };

            // Domestic pre-acceleration runtime health guard: runs at most once every 45s (or
            // promptly during confirmed session storms / live relay dial failures) when
            // `preaccel.enabled && auto_failover`, failing over broken/E2E-blackhole/degraded
            // relays before overseas node checks run.
            let mut relay_guard_outcome = PreAccelGuardTickOutcome::Noop;
            if !(woken_by_signal && !has_any_wake_reason) {
                relay_guard_outcome = maybe_run_preaccel_guard_tick(
                    &app_h,
                    &st,
                    &cfg,
                    &http_client,
                    &ctrl_host,
                    rt.controller_port,
                    &secret,
                    has_pending_storms,
                    force_cross_cloud,
                    requested.as_ref(),
                    &pending_relay_dial_alerts,
                    has_suspect_e2e_request,
                    has_health_recheck_request,
                    high_throughput,
                    &mut preaccel_guard_state,
                )
                .await;
                if preaccel_guard_state.cross_cloud_retry_pending() && st.is_routing_version(start_version) {
                    deferred_cross_cloud = retry.or_else(|| Some((
                        start_version,
                        Instant::now() + DEFERRED_CROSS_CLOUD_MAX_WINDOW,
                    )));
                    deferred_relay_alerts = pending_relay_dial_alerts;
                    deferred_target = requested;
                } else {
                    if requested.is_some() {
                        let mark_stale_cleared =
                            relay_guard_outcome == PreAccelGuardTickOutcome::Noop;
                        st.chain_runtime.finish_cloud_review_with_stale_clearance(
                            start_version,
                            mark_stale_cleared,
                        );
                    }
                    deferred_target = None;
                }
                if should_clear_pending_storms_after_relay_guard(
                    relay_guard_outcome,
                    st.is_in_relay_failover_storm_grace(),
                ) && !pending_storms.is_empty()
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
                    has_pending_storms = !pending_storms.is_empty();
                    has_urgent_alerts = has_pending_storms || has_pending_l1_stalls;
                }
                if st.shutting_down.load(Ordering::SeqCst)
                    || st.probe_running.load(Ordering::SeqCst)
                {
                    requeue_pending_l1_stalls(&st, std::mem::take(&mut pending_l1_stalls));
                    continue;
                }
            }

            // Skip overseas probing on this tick if we were only woken by a signal whose alerts
            // have already cleared, if a deferred cross-cloud retry is armed with no new urgent
            // overseas alerts (so a slow routine sweep never burns the 15s cross-cloud retry
            // window or amplifies 4s retries into full sweeps), or if the domestic relay just
            // switched/degraded.
            if !has_sub_reconcile
                && ((deferred_cross_cloud.is_some() && !has_urgent_alerts)
                    || should_skip_tick_after_wake(
                        woken_by_signal,
                        has_pending_storms,
                        has_pending_l1_stalls,
                        relay_guard_outcome == PreAccelGuardTickOutcome::MitigatedFaultyRelay
                            && !has_urgent_alerts,
                    ))
            {
                requeue_pending_l1_stalls(&st, std::mem::take(&mut pending_l1_stalls));
                continue;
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

            // When woken by an urgent signal or bypassing Guard #1 during high throughput, restrict
            // this round strictly to affected groups and skip unrelated read-only / background sweeps.
            let urgent_only_round = woken_by_signal || (high_throughput && has_urgent_alerts);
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

            for group in failover_groups {
                if st.shutting_down.load(Ordering::SeqCst)
                    || st.probe_running.load(Ordering::SeqCst)
                {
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
                let has_l1_stall_for_group = l1_stall_active_id.is_some();
                let has_urgent_for_group = storm_alert.is_some() || has_l1_stall_for_group;
                if has_urgent_for_group {
                    handled_any_urgent_group = true;
                }
                if urgent_only_round && !has_urgent_for_group && !has_sub_reconcile {
                    continue;
                }
                if !has_urgent_for_group && !has_sub_reconcile && is_watchdog_high_throughput(&st) {
                    if pending_storms.is_empty() && pending_l1_stalls.is_empty() {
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
                if should_run_watchdog_active_step(in_group_backoff, has_l1_stall_for_group) || storm_alert.is_some() {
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
                        if let Some(ref nid) = l1_stall_active_id {
                            pending_l1_stalls.insert(group.id.clone(), nid.clone());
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
                        if pending_storms.is_empty() && pending_l1_stalls.is_empty() {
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
                    let route_guard::ActiveRouteEvaluation {
                        gate,
                        upstream_verified_single_path,
                        observed_upstream_selections,
                        upstream_has_cloud,
                        clear_storm_strikes_on_hold,
                    } = route_guard::evaluate_active(
                        &app_h,
                        &st,
                        &active_node.id,
                        round_version,
                        health,
                        has_urgent_for_group,
                        storm_alert.is_some(),
                        l1_stall_matches_active,
                        true,
                    )
                    .await;
                    if !gate.may_recover() || !st.is_routing_version(round_version) {
                        if st.probe_running.load(Ordering::SeqCst) {
                            if let Some(ref nid) = l1_stall_active_id {
                                pending_l1_stalls.insert(group.id.clone(), nid.clone());
                            }
                            requeue_pending_l1_stalls(&st, std::mem::take(&mut pending_l1_stalls));
                        }
                        consecutive_fail_counts.remove(&group.id);
                        consecutive_degraded_counts.remove(&group.id);
                        if clear_storm_strikes_on_hold || !st.is_routing_version(round_version) {
                            storm_strikes.remove(&(group.id.clone(), active_node.id.clone()));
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
                    let (effective_cooldown_elapsed, used_emergency_escape) =
                        resolve_effective_watchdog_cooldown_elapsed_with_signal(
                            cooldown_elapsed,
                            in_group_backoff,
                            switched_into_active_elapsed,
                            health,
                            storm_alert.is_some(),
                            severe_session_create && exit_fault_attributable,
                            prior_valid_strikes,
                            emergency_escapes.get(&group.id),
                            now_tick,
                        );
                    let used_immediate_dud_escape = recently_switched_in_dud_window
                        && severe_session_create
                        && matches!(health, DualProbeHealth::FullHealthy(_))
                        && prior_valid_strikes == 0;
                    let treat_as_rapid_dud = used_emergency_escape || used_immediate_dud_escape;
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
                    let failover_trigger = if gate.may_recover() {
                        resolve_l1_stall_override_trigger(base_trigger, l1_stall_active_id.as_deref(), &active_node.id)
                    } else {
                        base_trigger
                    };

                    if let Some(trigger) = failover_trigger {
                        let trigger_reason_text = format_trigger_reason(trigger);
                        // Confirmed RepeatedSessionStorm (already gated against local DIRECT outage
                        // and verified with >= 1 reachable probe origin so it is not a local
                        // full-network disconnect): immediately persist 24h SQLite instability
                        // evidence and engage the 900s monotonic strong cooldown BEFORE attempting
                        // backup probing or switching so failed/slow failover never loses the record.
                        if charge_exit && matches!(
                            trigger,
                            WatchdogFailoverTrigger::RepeatedSessionStorm { .. }
                        ) && !matches!(health, DualProbeHealth::TotalFailure)
                        {
                            if let Ok(db) = st.storage.lock() {
                                let _ = db.record_node_instability_event(
                                    &active_node.id,
                                    NodeInstabilityEventKind::SessionStorm,
                                    &trigger_reason_text,
                                );
                            }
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
                            }
                            should_emit_runtime = true;
                        }

                        // Guard #2: combine `NodeHealthPool` exponential backoff with shared
                        // per-group recently-switched-out anti-ping-pong cooldowns.
                        let rank_now = Instant::now();
                        let switch_out_cooldowns =
                            st.active_recently_switched_out_for_group(&group.id, rank_now);
                        let health_pool_snap = st.snapshot_node_health_pool();

                        // Re-read latest group, nodes, and probe snapshots under a brief sync lock
                        // before ranking up to `WATCHDOG_MAX_FAILOVER_CANDIDATES` backup candidates
                        // fused with the runtime health pool, pre-acceleration preference, and
                        // cross-provider diversification.
                        let candidate_plan = st.storage.lock().ok().and_then(|db| {
                            let latest_group = db.get_multi_group(&group.id).ok().flatten()?;
                            let latest_nodes = db.list_nodes().ok()?;
                            let latest_subs = db.list_subscriptions().unwrap_or_default();
                            let latest_active = commands::resolve_valid_group_active_node(
                                &latest_group,
                                &latest_nodes,
                            )?;
                            if latest_active.id != active_node.id {
                                return None;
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
                            let candidate_ids = prioritize_with_topology_and_pool(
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
                            );
                            let shortlisted_candidate_ids: HashSet<String> =
                                candidate_ids.iter().cloned().collect();
                            if candidate_ids.is_empty() {
                                return Some((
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
                            Some((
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
                        });

                        if let Some((
                            latest_group,
                            latest_nodes,
                            latest_snaps,
                            latest_enabled_relays,
                            latest_preaccel_active,
                            effective_node_ids,
                            ranked_buckets,
                            shortlisted_candidate_ids,
                            candidates,
                        )) = candidate_plan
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
                                if !charge_exit {
                                    continue;
                                }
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
                                    storm_strikes.remove(&(gid.clone(), active_node.id.clone()));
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
                                continue;
                            }
                            let gid = latest_group.id.clone();
                            let gname = latest_group.name.clone();
                            let current_probe_summary = format_dual_probe_summary(health);

                            // Guard #3: sequentially dual-probe top candidates outside sync locks
                            // with retry-before-penalize (`timeout=3500ms`), and run bounded
                            // pre-switch cleanliness verification so dirty/hijacked backups are
                            // skipped BEFORE switching. For `L1StallBlackhole`, strictly require
                            // dual-204 `FullHealthy` AND live `PreSwitchVerifyOutcome::Clean`
                            // (never fail-open on `Inconclusive`).
                            let is_l1_stall_trigger =
                                matches!(trigger, WatchdogFailoverTrigger::L1StallBlackhole);
                            let bypass_ht_guard = storm_alert.is_some()
                                || matches!(
                                    trigger,
                                    WatchdogFailoverTrigger::TotalOutage { .. }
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
                            } else {
                                Duration::from_secs(8)
                            };
                            let max_live_verify_probes: usize = if is_l1_stall_trigger { 3 } else { 2 };
                            let mut pre_verify_elapsed = Duration::ZERO;
                            let mut pre_verify_live_probes: usize = 0;
                            let mut rejected_dirty_backup_ids: HashSet<String> = HashSet::new();
                            for (cand_id, cand_name, cand_compiled) in candidates {
                                if st.shutting_down.load(Ordering::SeqCst)
                                    || st.probe_running.load(Ordering::SeqCst)
                                    || (!bypass_ht_guard && is_watchdog_high_throughput(&st))
                                {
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
                                    break;
                                }
                                if !st.is_routing_version(round_version) {
                                    break;
                                }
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
                                        charge_exit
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
                                        if is_l1_stall_trigger {
                                            continue;
                                        }
                                        probed_results.push(((cand_id, cand_name), cand_health));
                                        continue;
                                    };
                                    // Beyond the live-probe cap, pass Duration::ZERO so known-dirty
                                    // checks still block bad backups without spawning another core
                                    // (and under `L1StallBlackhole`, strict rejection stops blind switches).
                                    let remaining_budget = if pre_verify_live_probes < max_live_verify_probes {
                                        let rem = pre_verify_total_budget
                                            .saturating_sub(pre_verify_elapsed);
                                        if is_l1_stall_trigger {
                                            rem.min(Duration::from_secs(10))
                                        } else {
                                            rem
                                        }
                                    } else {
                                        Duration::ZERO
                                    };
                                    let verify_started = Instant::now();
                                    let verify_outcome = if is_l1_stall_trigger {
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
                                    match evaluate_pre_switch_gate_for_trigger(
                                        trigger,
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
                                            st.log_app_event(
                                                "info",
                                                "自动切优",
                                                &format!(
                                                    "L1 黑洞切离拒绝未实时验净通过的候选「{cand_name}」（{reason_str}），绝不盲切，继续检测下一候选"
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
                            if !st.is_routing_version(round_version) {
                                continue;
                            }
                            if persist_attributed_outage_with_escape(
                                gate,
                                &st.storage,
                                &st.node_health_pool,
                                &active_node.id,
                                trigger,
                                any_backup_dual_probe_passed,
                                storm_alert.is_some(),
                                treat_as_rapid_dud,
                                &trigger_reason_text,
                                Instant::now(),
                            ) {
                                should_emit_runtime = true;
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
                            let (positive_control_recorded, active_same_upstream_verified) =
                                commit_same_upstream_positive_control_penalties_with_escape(
                                    gate,
                                    &st.node_health_pool,
                                    &topology,
                                    upstream_verified_single_path
                                        && active_binding_verified_healthy
                                        && upstream_selections_stable,
                                    &active_node.id,
                                    health,
                                    trigger,
                                    storm_alert.is_some(),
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
                            };

                            if let Some(((next_id, next_name), verified_delay_ms, is_full_healthy)) =
                                choose_verified_candidate_from_probes(trigger, &probed_results)
                                    .filter(|(_, _, is_full)| charge_exit || *is_full)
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
                                        if let Some(ref nid) = l1_stall_active_id {
                                            pending_l1_stalls.insert(group.id.clone(), nid.clone());
                                        }
                                    }
                                    if blocked_by_ht {
                                        if pending_storms.is_empty() && pending_l1_stalls.is_empty() {
                                            consecutive_fail_counts.clear();
                                            consecutive_degraded_counts.clear();
                                        } else {
                                            consecutive_fail_counts.remove(&gid);
                                            consecutive_degraded_counts.remove(&gid);
                                        }
                                    }
                                } else {
                                    // Guard #4: briefly re-verify DB `active_node_id` right before
                                    // switching so we never overwrite a manual node selection.
                                    let still_same_active = st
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
                                        })
                                        .unwrap_or(false);
                                    if !still_same_active {
                                        consecutive_fail_counts.remove(&gid);
                                        consecutive_degraded_counts.remove(&gid);
                                        failed_group_backoff_until.remove(&gid);
                                        st.set_group_backoff_until(&gid, None);
                                        st.log_app_event(
                                            "info",
                                            "自动切优",
                                            &format!(
                                                "分组「{gname}」在备用候选探活期间已被手动切换节点，后台守护已放弃本次自动覆盖（原探测节点：{active_display_name}）"
                                            ),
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
                                                st.set_group_backoff_until(&gid, None);
                                                last_auto_switch_at.insert(gid.clone(), now_inst);
                                                last_actual_switch_into_node.insert(
                                                    gid.clone(),
                                                    (next_id.clone(), now_inst),
                                                );
                                                st.record_group_auto_switch(&gid);
                                                if treat_as_rapid_dud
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
                                                st.log_app_event(
                                                    "info",
                                                    "自动切优",
                                                    &format!(
                                                        "分组「{gname}」在切优提交瞬间已被手动切换，已放弃覆盖"
                                                    ),
                                                );
                                            }
                                            Err(err) => {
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
                            } else if charge_exit && (!probed_results.is_empty() || !rejected_dirty_backup_ids.is_empty()) {
                                if matches!(
                                    trigger,
                                    WatchdogFailoverTrigger::RepeatedSessionStorm { .. }
                                ) && matches!(health, DualProbeHealth::FullHealthy(_))
                                {
                                    // Active node already self-healed; do not lock the whole group
                                    // into 180s outage backoff just because no better 2/2 backup
                                    // passed right now. Enter regular cooldown instead.
                                    last_auto_switch_at.insert(gid.clone(), Instant::now());
                                    last_actual_switch_into_node.remove(&gid);
                                    st.clear_group_auto_switch_into(&gid);
                                    storm_strikes.remove(&(gid.clone(), active_node.id.clone()));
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
                                    storm_strikes.remove(&(gid.clone(), active_node.id.clone()));
                                    last_actual_switch_into_node.remove(&gid);
                                    st.clear_group_auto_switch_into(&gid);
                                    let now = Instant::now();
                                    let now_utc = chrono::Utc::now();
                                    let backoff_until = now + ALL_CANDIDATES_FAILED_BACKOFF;
                                    last_auto_switch_at.insert(gid.clone(), now);
                                    st.record_group_auto_switch(&gid);
                                    failed_group_backoff_until.insert(gid.clone(), backoff_until);
                                    st.set_group_backoff_until(&gid, Some(backoff_until));
                                    if latest_group.fallback_policy
                                        == catcloud_core::models::FallbackPolicy::StrictCircuitBreak
                                        && !topology.chain_group_dependents.contains_key(&gid)
                                        && trigger_allows_strict_circuit_break_reject(trigger, false)
                                    {
                                        let expected_active =
                                            latest_group.active_node_id.as_deref();
                                        let _ = commands::circuit_break_group_to_reject_internal(
                                            &app_h,
                                            &st,
                                            &gid,
                                            Some(expected_active),
                                        )
                                        .await;
                                    }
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
                            } else if !charge_exit
                                && (!probed_results.is_empty()
                                    || !rejected_dirty_backup_ids.is_empty())
                            {
                                last_actual_switch_into_node.remove(&gid);
                                st.clear_group_auto_switch_into(&gid);
                                storm_strikes.remove(&(gid.clone(), active_node.id.clone()));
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
                    requeue_pending_l1_stalls(&st, std::mem::take(&mut pending_l1_stalls));
                    break;
                }
                if is_watchdog_high_throughput(&st) {
                    if pending_storms.is_empty() && pending_l1_stalls.is_empty() {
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
                    requeue_pending_l1_stalls(&st, std::mem::take(&mut pending_l1_stalls));
                    break;
                }
                if is_watchdog_high_throughput(&st) {
                    if pending_storms.is_empty() && pending_l1_stalls.is_empty() {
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
    if !matches!(trigger, WatchdogFailoverTrigger::TotalOutage { .. })
        || !any_backup_dual_probe_passed
    {
        return None;
    }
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
}
