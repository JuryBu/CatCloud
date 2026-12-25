//! Background runtime AI account-protection guard (`v0.2.8`).
//!
//! Periodically and on stale-snapshot startup/switch verifies the true exit IP cleanliness,
//! Google/YouTube region integrity (catching `google.com.hk` / `pref=hkredirect` and `/sorry/`),
//! and configured AI services (Gemini, Claude, ChatGPT, Windsurf) via a short-lived isolated
//! probe core (`0 MB` idle footprint), then automatically switches away with forced old-connection
//! teardown (or `StrictCircuitBreak -> REJECT`) on confirmed risk while never false-triggering
//! on transient network timeouts.

mod cycle;
mod policy;
mod probe_exec;

#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use catcloud_core::models::{AccountGuardConfig, ProxyMode, ProxyNode};
use chrono::Utc;
use tauri::{AppHandle, Manager, State};

use crate::commands::{self, AccountGuardStatusDto, AccountGuardTargetStatusDto, AppState};

use cycle::{
    CircuitOpenTarget, CollectedGuardTargets, UnavailableActiveTarget,
    build_circuit_open_target_status_dto, build_unavailable_active_target_status_dto,
    collect_active_guard_targets, reconcile_live_group_active_nodes, run_guard_cycle,
    select_focus_target_status,
};
use policy::{
    GuardBackoffTracker, GuardCycleMode, active_signature_for_targets,
    compute_guard_loop_next_sleep,
};
use probe_exec::{emit_guard_status, is_high_throughput_busy};

pub use probe_exec::{
    verify_candidate_clean_before_switch, verify_candidate_clean_before_switch_strict_fresh_or_live,
    verify_candidate_clean_before_switch_strict_live,
};
pub(crate) use probe_exec::{
    apply_live_relay_guidance_to_probe_relays, load_preaccel_probe_plan,
    partition_probe_nodes_with_chain_affinity,
};
#[allow(unused_imports)]
pub(crate) use policy::{
    aggregate_overall_guard_state, evaluate_fresh_snapshot_risk, evaluate_pre_switch_fresh_snapshot,
    google_home_passes_for_snapshot, is_l1_snapshot_stale, latest_required_l1_tested_at,
    oldest_required_l1_tested_at, pick_stale_dirty_recheck_candidates, select_pool_sweep_candidates,
    stale_dirty_recheck_cooldown_secs,
};

pub(super) const ACCOUNT_GUARD_STARTUP_SILENT_SECS: u64 = 12;
pub(super) const ACCOUNT_GUARD_SWITCH_DEBOUNCE_SECS: u64 = 12;
pub(super) const ACCOUNT_GUARD_BUSY_RETRY_SECS: u64 = 60;
pub(super) const ACCOUNT_GUARD_PER_REQ_TIMEOUT_SECS: u64 = 6;
pub(super) const ACCOUNT_GUARD_MAX_FAILOVER_CANDIDATES: usize = 4;
pub(super) const ACCOUNT_GUARD_MAX_FAILOVER_SCAN_TOTAL: usize = 16;
pub(super) const ACCOUNT_GUARD_FAILOVER_TOTAL_BUDGET_SECS: u64 = 35;
pub(super) const ACCOUNT_GUARD_DIRTY_RECHECK_MIN_AGE_SECS: i64 = 30 * 60;
pub(super) const ACCOUNT_GUARD_FULL_POOL_SWEEP_MAX: usize = 12;
pub(super) const ACCOUNT_GUARD_MANUAL_POOL_SWEEP_MAX: usize = 4;
pub(super) const ACCOUNT_GUARD_PROBE_CONCURRENCY: usize = 6;
pub(super) const ACCOUNT_GUARD_FULL_POOL_REFRESH_AGE_SECS: i64 = 15 * 60;
pub(super) const ACCOUNT_GUARD_HISTORY_DIRTY_SWEEP_AGE_SECS: i64 = 10 * 60;
pub(super) const ACCOUNT_GUARD_BG_DIRTY_RECHECK_LIMIT: usize = 2;
pub(super) const ACCOUNT_GUARD_MAX_RECENT_EVENTS: usize = 20;
pub(super) const ACCOUNT_GUARD_HIGH_THROUGHPUT_THRESHOLD_BPS: u64 = 1024 * 1024;
pub(super) const ACCOUNT_GUARD_HIGH_THROUGHPUT_WINDOW_MS: i64 = 10_000;
/// Maximum cumulative duration that continuous high-throughput traffic may defer a due
/// account-guard check before a lightweight active-node-only check (no standby prewarm) runs.
pub(super) const ACCOUNT_GUARD_MAX_BUSY_DEFER_SECS: u64 = 10 * 60;
pub(super) const ACCOUNT_GUARD_INCONCLUSIVE_BACKOFFS_SECS: &[u64] = &[120, 300, 600];
pub(super) const ACCOUNT_GUARD_CONSECUTIVE_INCONCLUSIVE_SWITCH_THRESHOLD: usize = 3;
pub(super) const ACCOUNT_GUARD_L1_STALL_ALERT_COOLDOWN_SECS: u64 = 15 * 60;
pub(super) const ACCOUNT_GUARD_ALL_DIRTY_BACKOFF_SECS: u64 = 300;
pub(super) const ACCOUNT_GUARD_ANTI_PINGPONG_MIN_SECS: u64 = 300;
pub(super) const ACCOUNT_GUARD_PRUNE_KEEP_PER_PROBE: usize = 20;

/// Result of a bounded pre-switch cleanliness verification gate used by `watchdog.rs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreSwitchVerifyOutcome {
    Clean,
    RiskDetected { reasons: Vec<String> },
    Inconclusive { reason: String },
}

pub(crate) fn should_force_active_only_after_busy_defer(
    busy_deferred_since: Option<Instant>,
    now: Instant,
) -> bool {
    busy_deferred_since.is_some_and(|since| {
        now.saturating_duration_since(since) >= Duration::from_secs(ACCOUNT_GUARD_MAX_BUSY_DEFER_SECS)
    })
}

/// Update `busy_deferred_since` after a guard cycle finishes:
/// - On `Err(_)` (e.g. `busy` or `cancelled`), preserve the existing defer start timestamp so a
///   brief lock contention never restarts the 10-minute deferral clock from scratch.
/// - On `Ok(_)` under `bypass_busy_active_only` while high throughput is still active, re-anchor
///   to `Some(now)` so active-only verification runs at most once per 10 minutes without busy-looping,
///   while leaving `last_periodic_run_at` unadvanced so the full standby sweep runs immediately once
///   traffic settles.
pub(crate) fn resolve_busy_defer_after_cycle(
    prev: Option<Instant>,
    bypass_busy_active_only: bool,
    cycle_ok: bool,
    still_high_throughput: bool,
    now: Instant,
) -> Option<Instant> {
    if !cycle_ok {
        return prev;
    }
    if bypass_busy_active_only && still_high_throughput {
        Some(now)
    } else {
        None
    }
}

/// Decide whether `last_periodic_run_at` should advance after an `Ok` cycle: an active-only
/// high-throughput override skipped standby prewarm, so it MUST NOT consume the periodic full sweep.
pub(crate) fn should_advance_periodic_after_cycle(
    cycle_mode: GuardCycleMode,
    last_periodic_run_at: Option<Instant>,
    covered_all_targets: bool,
    bypass_busy_active_only: bool,
) -> bool {
    if bypass_busy_active_only {
        return false;
    }
    cycle_mode == GuardCycleMode::FullPeriodic
        || (last_periodic_run_at.is_none() && covered_all_targets)
}

/// Return `true` when the cached `AccountGuardStatusDto` still carries stale target/active/risk
/// fields after the verified target set has become empty and should be reset to `idle` (#16).
pub(crate) fn should_publish_empty_target_idle(prev: &AccountGuardStatusDto) -> bool {
    prev.state != "idle"
        || prev.running
        || prev.active_node_id.is_some()
        || prev.active_node_name.is_some()
        || prev.exit_country.is_some()
        || prev.ip_risk_level.is_some()
        || !prev.targets.is_empty()
        || !prev.failed_services.is_empty()
        || !prev.reasons.is_empty()
        || prev.next_check_at.is_some()
}

/// Build an authoritative `idle` status DTO when no applicable account-guard target exists (#16):
/// clears stale `active_node_*`, `exit_country`, `ip_risk_level`, `failed_services`, `reasons`,
/// `next_check_at`, and `targets`, while preserving historical `recent_events` and `last_checked_at`.
pub(crate) fn build_idle_no_target_status(
    prev: &AccountGuardStatusDto,
    guard_cfg: &AccountGuardConfig,
) -> AccountGuardStatusDto {
    let mut idle = AccountGuardStatusDto::initial_for_config(guard_cfg);
    idle.enabled = guard_cfg.enabled;
    idle.running = false;
    idle.state = if guard_cfg.enabled {
        "idle".to_string()
    } else {
        "disabled".to_string()
    };
    idle.last_checked_at = prev.last_checked_at.clone();
    idle.last_action_summary = if guard_cfg.enabled {
        Some("当前暂无适用的保号验净目标，已转为空闲状态".to_string())
    } else {
        None
    };
    idle.recent_events = prev.recent_events.clone();
    idle
}

/// Build a degraded status DTO when local SQLite storage temporarily fails to read (#16):
/// preserves the last known `active_node_*`, `targets`, `last_checked_at`, and `recent_events`
/// (never wiping valid state on transient DB errors), while refusing to keep displaying a false
/// green (`protected` / `switched`) pill by downgrading it to `inconclusive`.
pub(crate) fn build_storage_error_status(
    prev: &AccountGuardStatusDto,
    err: &str,
) -> AccountGuardStatusDto {
    let mut next = prev.clone();
    next.running = false;
    let downgraded_from_green =
        matches!(next.state.as_str(), "protected" | "switched" | "checking");
    if downgraded_from_green {
        next.state = "inconclusive".to_string();
    }
    let reason = format!("本地存储暂时不可读，暂无法确认当前状态（待重试）：{err}");
    if downgraded_from_green || next.reasons.is_empty() {
        next.reasons = vec![reason.clone()];
    } else if !next.reasons.iter().any(|r| r.contains("本地存储暂时不可读")) {
        next.reasons.push(reason.clone());
    }
    next.last_action_summary = Some(format!("本地存储暂时不可读，保号守卫待重试：{err}"));
    next
}

fn build_non_probed_only_status(
    prev: &AccountGuardStatusDto,
    guard_cfg: &AccountGuardConfig,
    circuit_open_targets: &[CircuitOpenTarget],
    unavailable_targets: &[UnavailableActiveTarget],
    all_nodes: &[ProxyNode],
    compiled_name_map: Option<&HashMap<String, String>>,
) -> AccountGuardStatusDto {
    let mut target_statuses: Vec<AccountGuardTargetStatusDto> =
        Vec::with_capacity(circuit_open_targets.len() + unavailable_targets.len());
    for co in circuit_open_targets {
        target_statuses.push(build_circuit_open_target_status_dto(co));
    }
    for ua in unavailable_targets {
        target_statuses.push(build_unavailable_active_target_status_dto(
            ua,
            all_nodes,
            compiled_name_map,
        ));
    }
    let overall_state = aggregate_overall_guard_state(guard_cfg.enabled, false, &target_statuses);
    let focus_target = select_focus_target_status(&target_statuses);
    let summary = if !circuit_open_targets.is_empty() {
        Some("受保护分组当前处于 REJECT 严格熔断状态，暂无现役代理出口".to_string())
    } else {
        unavailable_targets
            .first()
            .map(|ua| format!("当前现役节点订阅不可用或链式前置失效：{}", ua.reason))
    };
    AccountGuardStatusDto {
        enabled: guard_cfg.enabled,
        running: false,
        state: overall_state,
        active_node_id: focus_target.and_then(|t| t.node_id.clone()),
        active_node_name: focus_target.and_then(|t| t.node_name.clone()),
        exit_country: None,
        ip_risk_level: None,
        checked_services: focus_target
            .map(|t| t.checked_services.clone())
            .unwrap_or_default(),
        failed_services: Vec::new(),
        reasons: focus_target
            .map(|t| t.reasons.clone())
            .unwrap_or_default(),
        last_checked_at: prev.last_checked_at.clone(),
        next_check_at: None,
        last_action_summary: summary.or_else(|| prev.last_action_summary.clone()),
        last_switched_from: prev.last_switched_from.clone(),
        last_switched_to: if !circuit_open_targets.is_empty() {
            Some("REJECT".to_string())
        } else {
            prev.last_switched_to.clone()
        },
        closed_connections: 0,
        l1_stale_hours: commands::ACCOUNT_GUARD_L1_STALE_HOURS,
        targets: target_statuses,
        recent_events: prev.recent_events.clone(),
    }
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
        let mut busy_deferred_since: Option<Instant> = None;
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
                backoffs.clear_backoffs_only();
                pending_switch_debounce_until = None;
                busy_deferred_since = None;
                let res = run_guard_cycle(
                    &app_h,
                    &st,
                    GuardCycleMode::Manual,
                    last_periodic_run_at,
                    &mut backoffs,
                    false,
                )
                .await;
                if res.is_ok() {
                    last_periodic_run_at = Some(Instant::now());
                }
                if let Ok(post) = collect_active_guard_targets(
                    &st,
                    &st.snapshot_config(),
                    Utc::now(),
                    GuardCycleMode::TargetedRetryOrStale,
                ) {
                    last_active_sig = active_signature_for_targets(&post.targets);
                    let post_active_ids: HashSet<&str> = post
                        .targets
                        .iter()
                        .map(|t| t.active_node.id.as_str())
                        .collect();
                    let post_active_scopes: HashSet<(&str, &str)> = post
                        .targets
                        .iter()
                        .map(|t| {
                            let scope = t
                                .group
                                .as_ref()
                                .map(|g| g.id.as_str())
                                .unwrap_or("__single__");
                            (scope, t.active_node.id.as_str())
                        })
                        .collect();
                    backoffs.prune_inactive(&post_active_ids);
                    backoffs.prune_inactive_scopes(&post_active_scopes);
                }
                st.resolve_account_guard_manual_waiters(res.map(|o| o.status));
                let cur_seq = *st.account_guard_round_tx.borrow();
                let _ = st.account_guard_round_tx.send(cur_seq.wrapping_add(1));
                continue;
            }

            if !guard_cfg.enabled {
                last_periodic_run_at = None;
                pending_switch_debounce_until = None;
                busy_deferred_since = None;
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
                busy_deferred_since = None;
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
            let collected = match collect_active_guard_targets(
                &st,
                &cfg,
                now_utc,
                GuardCycleMode::TargetedRetryOrStale,
            ) {
                Ok(c) => c,
                Err(db_err) => {
                    // Transient storage error (#16): preserve last valid state without wiping
                    // `active_node`/`targets`, but never keep displaying a false green pill.
                    let prev = st.snapshot_account_guard_status();
                    let next = build_storage_error_status(&prev, &db_err);
                    if prev.state != next.state
                        || prev.running
                        || prev.last_action_summary != next.last_action_summary
                    {
                        emit_guard_status(&app_h, &st, next);
                    }
                    let notify = std::sync::Arc::clone(&st.account_guard_wake_notify);
                    let _ = tokio::time::timeout(Duration::from_secs(15), notify.notified()).await;
                    continue;
                }
            };
            let CollectedGuardTargets {
                mut targets,
                mut circuit_open_targets,
                unavailable_targets,
                nodes: nodes_for_reconcile,
                snaps,
                ..
            } = collected;
            let reconcile_out = reconcile_live_group_active_nodes(
                &app_h,
                &st,
                &mut targets,
                &nodes_for_reconcile,
            )
            .await;
            if !reconcile_out.rejected_group_ids.is_empty() {
                let mut kept = Vec::with_capacity(targets.len());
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
                        kept.push(t);
                    }
                }
                targets = kept;
            }

            // Confirmed empty applicable target set (#16): publish `idle` clearing stale
            // `active_node` and `targets` (preserving historical `recent_events`) and reset
            // expired periodic baseline so the loop never busy-scans every 5 seconds.
            if targets.is_empty()
                && circuit_open_targets.is_empty()
                && unavailable_targets.is_empty()
            {
                if !last_active_sig.is_empty() {
                    for (old_scope, old_nid) in &last_active_sig {
                        backoffs.clear_node(old_nid);
                        if old_scope != "__single__" {
                            backoffs.clear_group_all_dirty(old_scope);
                        }
                    }
                    last_active_sig.clear();
                }
                last_periodic_run_at = None;
                pending_switch_debounce_until = None;
                busy_deferred_since = None;
                let prev = st.snapshot_account_guard_status();
                if should_publish_empty_target_idle(&prev) {
                    emit_guard_status(&app_h, &st, build_idle_no_target_status(&prev, &guard_cfg));
                }
                let notify = std::sync::Arc::clone(&st.account_guard_wake_notify);
                let _ = tokio::time::timeout(Duration::from_secs(30), notify.notified()).await;
                continue;
            }

            // Only CircuitOpen (`REJECT`) or subscription-unavailable targets exist right now:
            // surface their real status without probing them as active nodes or spinning every 5s.
            if targets.is_empty() {
                if !last_active_sig.is_empty() {
                    for (old_scope, old_nid) in &last_active_sig {
                        backoffs.clear_node(old_nid);
                        if old_scope != "__single__" {
                            backoffs.clear_group_all_dirty(old_scope);
                        }
                    }
                    last_active_sig.clear();
                }
                last_periodic_run_at = None;
                pending_switch_debounce_until = None;
                busy_deferred_since = None;
                let compiled_map = st.node_proxy_name_map.read().ok().map(|m| m.clone());
                let prev = st.snapshot_account_guard_status();
                let next = build_non_probed_only_status(
                    &prev,
                    &guard_cfg,
                    &circuit_open_targets,
                    &unavailable_targets,
                    &nodes_for_reconcile,
                    compiled_map.as_ref(),
                );
                let targets_changed = prev.targets.len() != next.targets.len()
                    || prev
                        .targets
                        .iter()
                        .zip(next.targets.iter())
                        .any(|(a, b)| {
                            a.group_id != b.group_id
                                || a.node_id != b.node_id
                                || a.state != b.state
                                || a.reasons != b.reasons
                        });
                if prev.state != next.state
                    || prev.running
                    || prev.active_node_id != next.active_node_id
                    || targets_changed
                {
                    emit_guard_status(&app_h, &st, next);
                }
                let notify = std::sync::Arc::clone(&st.account_guard_wake_notify);
                let _ = tokio::time::timeout(Duration::from_secs(30), notify.notified()).await;
                continue;
            }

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
                        backoffs.clear_scope_node(scope, new_nid);
                        if let Some(old) = old_nid {
                            if !cur_map.values().any(|&nid| nid == old) {
                                backoffs.clear_node(old);
                            } else {
                                backoffs.clear_scope_node(scope, old);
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
                        } else {
                            backoffs.clear_scope_node(old_scope, old_nid);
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
            let active_scopes: HashSet<(&str, &str)> = targets
                .iter()
                .map(|t| {
                    let scope = t
                        .group
                        .as_ref()
                        .map(|g| g.id.as_str())
                        .unwrap_or("__single__");
                    (scope, t.active_node.id.as_str())
                })
                .collect();
            backoffs.prune_inactive(&active_node_ids);
            backoffs.prune_inactive_scopes(&active_scopes);

            let any_target_stale = targets.iter().any(|t| {
                let scope_id = t
                    .group
                    .as_ref()
                    .map(|g| g.id.as_str())
                    .unwrap_or("__single__");
                is_l1_snapshot_stale(
                    snaps.get(&t.active_node.id),
                    &t.required_services,
                    guard_cfg.stale_snapshot_min,
                    now_utc,
                ) && !backoffs.is_scope_node_in_inconclusive_backoff(
                    scope_id,
                    &t.active_node.id,
                    now_inst,
                )
            });
            let inconclusive_retry_due =
                backoffs.has_due_inconclusive_retry_for_scopes(&active_scopes, now_inst);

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

            // Whenever a route switch finishes its 12s debounce (`debounce_ready`), run a targeted
            // cycle even if all active targets already have fresh cached snapshots (`!any_target_stale`):
            // `run_guard_cycle` spawns ZERO probes when `batch_items.is_empty()` and cleanly
            // recomputes `AccountGuardStatusDto` symmetrically in BOTH directions (dirty -> fresh
            // clean clears `risk_alert`; clean -> freshly known-dirty immediately raises `risk_alert`),
            // while clearing `pending_switch_debounce_until = None` so it runs exactly once.
            let should_run_now = !debounce_waiting
                && !targets.is_empty()
                && (debounce_ready
                    || periodic_due
                    || inconclusive_retry_due
                    || (last_periodic_run_at.is_none() && any_target_stale));

            if should_run_now {
                if st.probe_running.load(Ordering::SeqCst) {
                    let notify = std::sync::Arc::clone(&st.account_guard_wake_notify);
                    let _ = tokio::time::timeout(
                        Duration::from_secs(ACCOUNT_GUARD_BUSY_RETRY_SECS),
                        notify.notified(),
                    )
                    .await;
                    continue;
                }
                let mut bypass_busy_active_only = false;
                if is_high_throughput_busy(&st) {
                    let first_defer = *busy_deferred_since.get_or_insert(now_inst);
                    if !should_force_active_only_after_busy_defer(Some(first_defer), now_inst) {
                        let notify = std::sync::Arc::clone(&st.account_guard_wake_notify);
                        let _ = tokio::time::timeout(
                            Duration::from_secs(ACCOUNT_GUARD_BUSY_RETRY_SECS),
                            notify.notified(),
                        )
                        .await;
                        continue;
                    }
                    bypass_busy_active_only = true;
                } else {
                    busy_deferred_since = None;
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
                    bypass_busy_active_only,
                )
                .await;
                let is_err = res.is_err();
                let post_cycle_now = Instant::now();
                busy_deferred_since = resolve_busy_defer_after_cycle(
                    busy_deferred_since,
                    bypass_busy_active_only,
                    !is_err,
                    is_high_throughput_busy(&st),
                    post_cycle_now,
                );
                if let Ok(ref outcome) = res {
                    if should_advance_periodic_after_cycle(
                        cycle_mode,
                        last_periodic_run_at,
                        outcome.covered_all_targets,
                        bypass_busy_active_only,
                    ) {
                        last_periodic_run_at = Some(post_cycle_now);
                    }
                }
                // Sync `last_active_sig` to the post-cycle active nodes so an automatic
                // risk-failover switch (A -> B) NEVER re-triggers a 12s switch debounce that
                // would re-probe B and overwrite the `"switched"` banner on Home.
                if let Ok(post) = collect_active_guard_targets(
                    &st,
                    &st.snapshot_config(),
                    Utc::now(),
                    GuardCycleMode::TargetedRetryOrStale,
                ) {
                    last_active_sig = active_signature_for_targets(&post.targets);
                    let post_active_ids: HashSet<&str> = post
                        .targets
                        .iter()
                        .map(|t| t.active_node.id.as_str())
                        .collect();
                    let post_active_scopes: HashSet<(&str, &str)> = post
                        .targets
                        .iter()
                        .map(|t| {
                            let scope = t
                                .group
                                .as_ref()
                                .map(|g| g.id.as_str())
                                .unwrap_or("__single__");
                            (scope, t.active_node.id.as_str())
                        })
                        .collect();
                    backoffs.prune_inactive(&post_active_ids);
                    backoffs.prune_inactive_scopes(&post_active_scopes);
                }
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
            if !debounce_waiting {
                busy_deferred_since = None;
            }

            // Compute exact sleep until the next interesting event (debounce deadline,
            // next active inconclusive retry, or periodic interval), guarding against zero-spin.
            let next_retry_at =
                backoffs.next_inconclusive_retry_at_for_scopes(&active_scopes, now_inst);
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
