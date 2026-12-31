//! Unexpected Mihomo core exit detector and exponential-backoff auto-restart supervisor.
//!
//! Solves the silent-outage gap where `mihomo.exe` terminates unexpectedly (e.g. Wintun ring
//! fault, Go runtime panic, or external kill) while `catcloud-desktop.exe` stays alive:
//! 1. Polls managed core liveness every 5 seconds with zero disk/network I/O whenever
//!    `desired_core_running == true` and no intentional stop/handoff/transition is active.
//! 2. Immediately captures and logs the exact PID, hosting mode, OS exit status, and persisted
//!    `stderr` tail into `catcloud.log` (`[error] [核心守护]`).
//! 3. Automatically relaunches the core via `start_core_internal` (preserving active TUN,
//!    multi-groups, and domestic pre-acceleration, including Wintun ghost-adapter rotation) with
//!    bounded exponential backoff (`3s -> 10s -> 30s -> 60s -> 180s`, max 5 attempts per 10 min).
//! 4. Trips a 10-minute cooldown and clears OS system proxy to prevent host blackholing if the
//!    core crashes repeatedly beyond the safety cap.

use std::collections::VecDeque;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use catcloud_core::core_adapter::CoreCrashEvidence;
use tauri::Manager;

use crate::commands::{self, AppState};

const CORE_SUPERVISOR_POLL_INTERVAL: Duration = Duration::from_secs(5);
const CORE_SUPERVISOR_RECHECK_DELAYS: [Duration; 2] = [
    Duration::from_millis(1200),
    Duration::from_millis(1800),
];
const CORE_SUPERVISOR_CRASH_WINDOW: Duration = Duration::from_secs(10 * 60);
const CORE_SUPERVISOR_STABLE_RESET_SECS: u64 = 5 * 60;
const CORE_SUPERVISOR_COOLDOWN_SECS: u64 = 10 * 60;
const CORE_SUPERVISOR_MAX_ATTEMPTS_PER_WINDOW: usize = 5;
const CORE_SUPERVISOR_BACKOFF_SECS: [u64; CORE_SUPERVISOR_MAX_ATTEMPTS_PER_WINDOW] =
    [3, 10, 30, 60, 180];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CoreSupervisorDecision {
    /// Schedule automatic restart after `delay`, recording attempt number (`1..=5`) in the window.
    RestartAfter {
        delay: Duration,
        attempt_in_window: usize,
    },
    /// Too many crashes within the 10-minute window: pause auto-restart until cooldown elapses.
    CooldownActive {
        retry_after: Duration,
        just_tripped: bool,
    },
}

#[derive(Debug, Default)]
pub(crate) struct CoreCrashSupervisorPolicy {
    crash_timestamps: VecDeque<Instant>,
    cooldown_until: Option<Instant>,
    healthy_since: Option<Instant>,
}

impl CoreCrashSupervisorPolicy {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Observe a healthy tick; once the core stays continuously healthy for 5 minutes, clear any
    /// prior crash history and cooldown so future isolated incidents recover immediately in 3s.
    pub(crate) fn observe_healthy(&mut self, now: Instant) {
        let start = *self.healthy_since.get_or_insert(now);
        if now.saturating_duration_since(start)
            >= Duration::from_secs(CORE_SUPERVISOR_STABLE_RESET_SECS)
        {
            self.crash_timestamps.clear();
            self.cooldown_until = None;
        }
    }

    /// Reset all crash history when the user intentionally stops the core or starts a fresh session.
    pub(crate) fn reset(&mut self) {
        self.crash_timestamps.clear();
        self.cooldown_until = None;
        self.healthy_since = None;
    }

    /// Record an unexpected core termination and compute the next bounded recovery decision.
    pub(crate) fn record_unexpected_exit(&mut self, now: Instant) -> CoreSupervisorDecision {
        self.healthy_since = None;

        if let Some(until) = self.cooldown_until {
            if now < until {
                return CoreSupervisorDecision::CooldownActive {
                    retry_after: until.saturating_duration_since(now),
                    just_tripped: false,
                };
            }
            // Cooldown expired: allow a fresh recovery cycle.
            self.cooldown_until = None;
            self.crash_timestamps.clear();
        }

        while let Some(&front) = self.crash_timestamps.front() {
            if now.saturating_duration_since(front) > CORE_SUPERVISOR_CRASH_WINDOW {
                self.crash_timestamps.pop_front();
            } else {
                break;
            }
        }

        if self.crash_timestamps.len() >= CORE_SUPERVISOR_MAX_ATTEMPTS_PER_WINDOW {
            let cooldown = Duration::from_secs(CORE_SUPERVISOR_COOLDOWN_SECS);
            self.cooldown_until = Some(now + cooldown);
            return CoreSupervisorDecision::CooldownActive {
                retry_after: cooldown,
                just_tripped: true,
            };
        }

        let attempt_idx = self.crash_timestamps.len();
        self.crash_timestamps.push_back(now);
        let delay_secs = CORE_SUPERVISOR_BACKOFF_SECS
            [attempt_idx.min(CORE_SUPERVISOR_BACKOFF_SECS.len() - 1)];
        CoreSupervisorDecision::RestartAfter {
            delay: Duration::from_secs(delay_secs),
            attempt_in_window: attempt_idx + 1,
        }
    }
}

pub(crate) fn format_unexpected_exit_log_message(evidence: Option<&CoreCrashEvidence>) -> String {
    let Some(ev) = evidence else {
        return "检测到代理核心意外消失（期望处于运行态但受管进程已不存在，未捕获到额外退出码/stderr 遗言）"
            .to_string();
    };
    let pid_text = ev
        .pid
        .map(|p| format!("PID {p}"))
        .unwrap_or_else(|| "PID 未知".to_string());
    let exit_text = ev
        .exit_status
        .as_deref()
        .map(|s| format!("，退出状态：{s}"))
        .unwrap_or_default();
    let stderr_text = match ev.stderr_tail.as_deref().map(str::trim) {
        Some(tail) if !tail.is_empty() => {
            let one_line: String = tail
                .replace('\0', " ")
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .collect::<Vec<_>>()
                .join(" | ");
            let capped: String = one_line.chars().take(600).collect();
            format!("，stderr 遗言：{capped}")
        }
        _ => "，stderr 遗言为空（进程可能被外部终止或未刷出日志）".to_string(),
    };
    format!(
        "检测到代理核心意外退出（{}，{}{}{}）",
        ev.mode, pid_text, exit_text, stderr_text
    )
}

fn should_supervise_now(st: &AppState) -> bool {
    st.desired_core_running.load(Ordering::SeqCst)
        && !st.shutting_down.load(Ordering::SeqCst)
        && !st.handoff_exit_active.load(Ordering::SeqCst)
        && !st.update_apply_in_progress.load(Ordering::SeqCst)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LivenessRecheckOutcome {
    /// Core was already alive or recovered during bounded rechecks (`stages_run` in `0..=2`).
    Alive { stages_run: usize },
    /// Core is confirmed dead (either initial/recheck probe captured explicit crash evidence, or
    /// all bounded recheck stages elapsed without a live controller).
    ConfirmedDead {
        crash_evidence: Option<CoreCrashEvidence>,
        stages_run: usize,
    },
    /// Supervision was interrupted or a concurrent lifecycle/config transition acquired the lock.
    Aborted,
}

/// Bounded multi-stage confirmation helper for unconfirmed liveness misses (`!initial_alive &&
/// initial_evidence.is_none()`):
/// - Immediately returns `Alive { stages_run: 0 }` when `initial_alive == true`.
/// - Immediately skips all waits (`ConfirmedDead { stages_run: 0 }`) when `initial_evidence` is
///   already present so real core exits enter restart recovery without extra delay.
/// - Otherwise sleeps one stage at a time (`[1200ms, 1800ms]`), running at most one atomic probe
///   per stage and breaking immediately as soon as `alive || evidence.is_some()`.
pub(crate) async fn confirm_unconfirmed_dead_with_rechecks<SleepFn, SleepFut, ProbeFn, ProbeFut>(
    initial_alive: bool,
    initial_evidence: Option<CoreCrashEvidence>,
    recheck_delays: &[Duration],
    mut sleep_stage: SleepFn,
    mut probe_stage: ProbeFn,
) -> LivenessRecheckOutcome
where
    SleepFn: FnMut(Duration) -> SleepFut,
    SleepFut: std::future::Future<Output = bool>,
    ProbeFn: FnMut(usize) -> ProbeFut,
    ProbeFut: std::future::Future<Output = Option<(bool, Option<CoreCrashEvidence>)>>,
{
    if initial_alive {
        return LivenessRecheckOutcome::Alive { stages_run: 0 };
    }
    if initial_evidence.is_some() {
        return LivenessRecheckOutcome::ConfirmedDead {
            crash_evidence: initial_evidence,
            stages_run: 0,
        };
    }

    let mut stages_run = 0usize;
    for &delay in recheck_delays {
        if !sleep_stage(delay).await {
            return LivenessRecheckOutcome::Aborted;
        }
        stages_run += 1;
        let Some((alive, evidence)) = probe_stage(stages_run).await else {
            return LivenessRecheckOutcome::Aborted;
        };
        if alive {
            return LivenessRecheckOutcome::Alive { stages_run };
        }
        if evidence.is_some() {
            return LivenessRecheckOutcome::ConfirmedDead {
                crash_evidence: evidence,
                stages_run,
            };
        }
    }

    LivenessRecheckOutcome::ConfirmedDead {
        crash_evidence: None,
        stages_run,
    }
}

async fn sleep_interruptible_for_supervisor(app: &tauri::AppHandle, delay: Duration) -> bool {
    let deadline = Instant::now() + delay;
    while Instant::now() < deadline {
        let remain = deadline.saturating_duration_since(Instant::now());
        tokio::time::sleep(remain.min(Duration::from_secs(1))).await;
        let Some(st) = app.try_state::<AppState>() else {
            return false;
        };
        if !should_supervise_now(&st) {
            return false;
        }
    }
    true
}

pub(crate) fn spawn_core_crash_supervisor(app: &tauri::AppHandle) {
    let app_h = app.clone();
    tauri::async_runtime::spawn(async move {
        let mut policy = CoreCrashSupervisorPolicy::new();

        loop {
            tokio::time::sleep(CORE_SUPERVISOR_POLL_INTERVAL).await;

            let Some(st) = app_h.try_state::<AppState>() else {
                break;
            };
            if st.shutting_down.load(Ordering::SeqCst) {
                break;
            }
            if !should_supervise_now(&st) {
                if !st.desired_core_running.load(Ordering::SeqCst) {
                    policy.reset();
                }
                continue;
            }

            // Skip poll while an explicit start/stop/L3 reload or config transition holds the lock.
            let Ok(_cfg_guard) = Arc::clone(&st.config_transition_lock).try_lock_owned() else {
                continue;
            };
            let Ok(_life_guard) = Arc::clone(&st.core_lifecycle_lock).try_lock_owned() else {
                continue;
            };

            if !should_supervise_now(&st) {
                continue;
            }

            // Single atomic liveness + unexpected-exit probe under both global locks (never runs
            // back-to-back `take_unexpected_core_exit` + `has_live_controller` + `runtime_status`).
            let (initial_alive, initial_evidence) = st.adapter.probe_managed_liveness().await;

            let crash_evidence = if initial_alive {
                if st.has_attached_streams() {
                    // Fast steady-state heartbeat path: streams already attached and controller
                    // confirmed live in a single atomic check.
                    if should_supervise_now(&st) {
                        policy.observe_healthy(Instant::now());
                    }
                    continue;
                }
                let live_status = st.adapter.cached_runtime_status(true).await;
                if live_status.running {
                    if !should_supervise_now(&st) {
                        continue;
                    }
                    let secret = st.adapter.controller_secret().await;
                    let cfg_snap = st.snapshot_config();
                    if !should_supervise_now(&st) {
                        continue;
                    }
                    let already_attached = st.has_attached_streams();
                    let attached_now = if already_attached {
                        true
                    } else {
                        st.attach_streams(
                            &live_status.controller_host,
                            live_status.controller_port,
                            &secret,
                            cfg_snap.log_level.clone(),
                        )
                    };
                    st.update_cached_runtime(live_status);
                    commands::emit_runtime_snapshot(&app_h, &st);
                    if attached_now {
                        policy.observe_healthy(Instant::now());
                    } else {
                        st.log_app_event(
                            "warning",
                            "核心守护",
                            "代理核心保持在线但重接日志与状态流未就绪，将在下轮继续复核",
                        );
                    }
                    continue;
                }
                let offline_status = st.adapter.cached_runtime_status(false).await;
                st.stop_streams();
                st.update_cached_runtime(offline_status);
                commands::emit_runtime_snapshot(&app_h, &st);
                let cfg_snap = st.snapshot_config();
                commands::sync_tray_and_window_side_effects(&app_h, &st, &cfg_snap);
                drop(_life_guard);
                drop(_cfg_guard);
                None
            } else if initial_evidence.is_some() {
                // Explicit exit evidence captured (process exit code or helper service confirmed
                // stop/PID change): skip bounded recheck waits and enter restart recovery right away.
                let offline_status = st.adapter.cached_runtime_status(false).await;
                st.stop_streams();
                st.update_cached_runtime(offline_status);
                commands::emit_runtime_snapshot(&app_h, &st);
                let cfg_snap = st.snapshot_config();
                commands::sync_tray_and_window_side_effects(&app_h, &st, &cfg_snap);
                drop(_life_guard);
                drop(_cfg_guard);
                initial_evidence
            } else {
                // Unconfirmed dead (`!initial_alive && initial_evidence.is_none()`): immediately
                // release both global locks and run bounded two-stage confirmation
                // `[1200ms, 1800ms]`, breaking immediately on recovery or explicit crash evidence.
                drop(_life_guard);
                drop(_cfg_guard);

                let recheck_streams_ready = Arc::new(std::sync::atomic::AtomicBool::new(true));
                let app_for_sleep = app_h.clone();
                let app_for_probe = app_h.clone();
                let streams_ready_for_probe = Arc::clone(&recheck_streams_ready);
                let total_stages = CORE_SUPERVISOR_RECHECK_DELAYS.len();

                let outcome = confirm_unconfirmed_dead_with_rechecks(
                    false,
                    None,
                    &CORE_SUPERVISOR_RECHECK_DELAYS,
                    move |delay| {
                        let app_s = app_for_sleep.clone();
                        async move { sleep_interruptible_for_supervisor(&app_s, delay).await }
                    },
                    move |stage_idx| {
                        let app_p = app_for_probe.clone();
                        let ready_flag = Arc::clone(&streams_ready_for_probe);
                        async move {
                            let st_recheck = app_p.try_state::<AppState>()?;
                            if !should_supervise_now(&st_recheck) {
                                return None;
                            }
                            // Strict lock order: `config_transition_lock -> core_lifecycle_lock`.
                            let _cfg_recheck = Arc::clone(&st_recheck.config_transition_lock)
                                .try_lock_owned()
                                .ok()?;
                            let _life_recheck = Arc::clone(&st_recheck.core_lifecycle_lock)
                                .try_lock_owned()
                                .ok()?;
                            if !should_supervise_now(&st_recheck) {
                                return None;
                            }
                            let (mut alive, ev) = st_recheck.adapter.probe_managed_liveness().await;
                            if alive {
                                if !st_recheck.has_attached_streams() {
                                    let live_status =
                                        st_recheck.adapter.cached_runtime_status(true).await;
                                    if !live_status.running {
                                        alive = false;
                                    } else {
                                        if !should_supervise_now(&st_recheck) {
                                            return None;
                                        }
                                        let secret = st_recheck.adapter.controller_secret().await;
                                        let cfg_snap = st_recheck.snapshot_config();
                                        if !should_supervise_now(&st_recheck) {
                                            return None;
                                        }
                                        let already_attached = st_recheck.has_attached_streams();
                                        let attached_now = if already_attached {
                                            true
                                        } else {
                                            st_recheck.attach_streams(
                                                &live_status.controller_host,
                                                live_status.controller_port,
                                                &secret,
                                                cfg_snap.log_level.clone(),
                                            )
                                        };
                                        st_recheck.update_cached_runtime(live_status);
                                        commands::emit_runtime_snapshot(&app_p, &st_recheck);
                                        ready_flag.store(attached_now, Ordering::Release);
                                        if !attached_now {
                                            st_recheck.log_app_event(
                                                "warning",
                                                "核心守护",
                                                &format!(
                                                    "代理核心在第 {stage_idx} 段复核中保持在线，但重接日志与状态流未就绪，将在下轮继续复核"
                                                ),
                                            );
                                        }
                                    }
                                } else {
                                    ready_flag.store(true, Ordering::Release);
                                }
                            }
                            if !alive && (ev.is_some() || stage_idx >= total_stages) {
                                let offline_status =
                                    st_recheck.adapter.cached_runtime_status(false).await;
                                st_recheck.stop_streams();
                                st_recheck.update_cached_runtime(offline_status);
                                commands::emit_runtime_snapshot(&app_p, &st_recheck);
                                let cfg_snap = st_recheck.snapshot_config();
                                commands::sync_tray_and_window_side_effects(
                                    &app_p,
                                    &st_recheck,
                                    &cfg_snap,
                                );
                            }
                            Some((alive, ev))
                        }
                    },
                )
                .await;

                match outcome {
                    LivenessRecheckOutcome::Alive { stages_run } => {
                        tracing::debug!(
                            stages_run,
                            "core supervisor transient liveness probe miss recovered on bounded recheck"
                        );
                        if recheck_streams_ready.load(Ordering::Acquire) {
                            if let Some(st_now) = app_h.try_state::<AppState>() {
                                if should_supervise_now(&st_now) {
                                    policy.observe_healthy(Instant::now());
                                }
                            }
                        }
                        continue;
                    }
                    LivenessRecheckOutcome::Aborted => continue,
                    LivenessRecheckOutcome::ConfirmedDead {
                        crash_evidence: confirmed_ev,
                        ..
                    } => confirmed_ev,
                }
            };

            let crash_msg = format_unexpected_exit_log_message(crash_evidence.as_ref());
            let decision = policy.record_unexpected_exit(Instant::now());
            match decision {
                CoreSupervisorDecision::RestartAfter {
                    delay,
                    attempt_in_window,
                } => {
                    st.log_app_event(
                        "error",
                        "核心守护",
                        &format!(
                            "{crash_msg}；将在 {} 秒后自动尝试第 {attempt_in_window}/{CORE_SUPERVISOR_MAX_ATTEMPTS_PER_WINDOW} 次守护拉起",
                            delay.as_secs()
                        ),
                    );

                    if !sleep_interruptible_for_supervisor(&app_h, delay).await {
                        continue;
                    }

                    let Some(st_retry) = app_h.try_state::<AppState>() else {
                        break;
                    };
                    let _cfg_guard_retry = Arc::clone(&st_retry.config_transition_lock)
                        .lock_owned()
                        .await;
                    if !should_supervise_now(&st_retry) {
                        continue;
                    }
                    let recovered_online = {
                        // Acquire `core_lifecycle_lock` (strict lock order:
                        // `config_transition_lock -> core_lifecycle_lock`) while verifying live
                        // recovery and re-attaching streams so concurrent L3 reloads cannot race
                        // with stale port/secret overwrites; release before falling through to
                        // `start_core_internal` when the core is NOT genuinely running.
                        let _life_guard_retry = Arc::clone(&st_retry.core_lifecycle_lock)
                            .lock_owned()
                            .await;
                        if !should_supervise_now(&st_retry) {
                            true
                        } else if st_retry.adapter.probe_managed_liveness().await.0 {
                            let live_status = st_retry.adapter.cached_runtime_status(true).await;
                            if live_status.running {
                                if !should_supervise_now(&st_retry) {
                                    true
                                } else {
                                    let secret = st_retry.adapter.controller_secret().await;
                                    if !should_supervise_now(&st_retry) {
                                        true
                                    } else {
                                        let cfg_snap = st_retry.snapshot_config();
                                        let already_attached = st_retry.has_attached_streams();
                                        let attached_now = if already_attached {
                                            true
                                        } else {
                                            st_retry.attach_streams(
                                                &live_status.controller_host,
                                                live_status.controller_port,
                                                &secret,
                                                cfg_snap.log_level.clone(),
                                            )
                                        };
                                        let pid_desc = live_status
                                            .pid
                                            .map(|p| format!("PID {p}"))
                                            .unwrap_or_else(|| "PID 未知".to_string());
                                        let mixed_port = live_status.mixed_port;
                                        st_retry.update_cached_runtime(live_status);
                                        commands::emit_runtime_snapshot(&app_h, &st_retry);
                                        commands::sync_tray_and_window_side_effects(
                                            &app_h, &st_retry, &cfg_snap,
                                        );
                                        if already_attached {
                                            st_retry.log_app_event(
                                                "info",
                                                "核心守护",
                                                &format!(
                                                    "代理核心在退避复核时已恢复在线（{pid_desc}，混合端口 {mixed_port}），原有日志与状态流订阅句柄仍在挂载，无需重复拉起"
                                                ),
                                            );
                                            policy.observe_healthy(Instant::now());
                                        } else if attached_now {
                                            st_retry.log_app_event(
                                                "info",
                                                "核心守护",
                                                &format!(
                                                    "代理核心在退避复核时已恢复在线（{pid_desc}，混合端口 {mixed_port}），已重新启动日志与状态流订阅，无需重复拉起"
                                                ),
                                            );
                                            policy.observe_healthy(Instant::now());
                                        } else {
                                            st_retry.log_app_event(
                                                "warning",
                                                "核心守护",
                                                &format!(
                                                    "代理核心在退避复核时已恢复在线（{pid_desc}，混合端口 {mixed_port}），但重接日志与状态流未就绪，将在下轮继续复核"
                                                ),
                                            );
                                        }
                                        true
                                    }
                                }
                            } else {
                                // `probe_managed_liveness` returned true briefly, yet cached runtime
                                // status reports not running: do NOT log false recovery or skip relaunch!
                                false
                            }
                        } else {
                            false
                        }
                    };
                    if recovered_online || !should_supervise_now(&st_retry) {
                        continue;
                    }

                    match commands::start_core_internal(&app_h, &st_retry).await {
                        Ok(_) => {
                            let rt_after = st_retry.snapshot_runtime();
                            let pid_desc = rt_after
                                .pid
                                .map(|p| format!("PID {p}"))
                                .unwrap_or_else(|| "PID 未知".to_string());
                            let tun_desc = if rt_after.tun_active_in_core {
                                "开启"
                            } else {
                                "关闭"
                            };
                            st_retry.log_app_event(
                                "warning",
                                "核心守护",
                                &format!(
                                    "代理核心意外退出后已自动拉起恢复（{pid_desc}，混合端口 {}，虚拟网卡 {tun_desc}，10 分钟内第 {attempt_in_window} 次恢复）",
                                    rt_after.mixed_port
                                ),
                            );
                        }
                        Err(err) => {
                            st_retry.log_app_event(
                                "error",
                                "核心守护",
                                &format!(
                                    "代理核心自动守护拉起失败（第 {attempt_in_window}/{CORE_SUPERVISOR_MAX_ATTEMPTS_PER_WINDOW} 次）：{err}"
                                ),
                            );
                        }
                    }
                }
                CoreSupervisorDecision::CooldownActive {
                    retry_after,
                    just_tripped,
                } => {
                    if just_tripped {
                        let summary = format!(
                            "{crash_msg}；10 分钟内连续意外退出已达上限（{CORE_SUPERVISOR_MAX_ATTEMPTS_PER_WINDOW} 次），已暂缓自动拉起 {} 分钟并清理系统代理防止断网",
                            retry_after.as_secs().div_ceil(60)
                        );
                        st.log_app_event("error", "核心守护", &summary);
                        st.set_app_error(summary);
                        let was_sys = st.snapshot_config().system_proxy.enabled;
                        let _ = commands::clear_system_proxy_if_owned_with_hint(&st, was_sys);
                        commands::emit_runtime_snapshot(&app_h, &st);
                    }
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supervisor_policy_applies_exponential_backoff_cooldown_and_stable_reset() {
        let mut policy = CoreCrashSupervisorPolicy::new();
        let t0 = Instant::now();

        let expected_delays = [3u64, 10, 30, 60, 180];
        for (idx, &sec) in expected_delays.iter().enumerate() {
            assert_eq!(
                policy.record_unexpected_exit(t0 + Duration::from_secs(idx as u64 * 15)),
                CoreSupervisorDecision::RestartAfter {
                    delay: Duration::from_secs(sec),
                    attempt_in_window: idx + 1,
                }
            );
        }

        // 6th crash within 10 minutes trips cooldown once (`just_tripped = true`).
        assert_eq!(
            policy.record_unexpected_exit(t0 + Duration::from_secs(100)),
            CoreSupervisorDecision::CooldownActive {
                retry_after: Duration::from_secs(CORE_SUPERVISOR_COOLDOWN_SECS),
                just_tripped: true,
            }
        );
        // Subsequent poll during cooldown does not re-trip spam logs (`just_tripped = false`).
        assert!(matches!(
            policy.record_unexpected_exit(t0 + Duration::from_secs(110)),
            CoreSupervisorDecision::CooldownActive {
                just_tripped: false,
                ..
            }
        ));

        // After cooldown expires, recovery restarts fresh at 3s.
        let after_cd = t0 + Duration::from_secs(100 + CORE_SUPERVISOR_COOLDOWN_SECS + 1);
        assert_eq!(
            policy.record_unexpected_exit(after_cd),
            CoreSupervisorDecision::RestartAfter {
                delay: Duration::from_secs(3),
                attempt_in_window: 1,
            }
        );

        // Staying healthy for 5 minutes resets crash history so next crash starts at attempt 1.
        policy.observe_healthy(after_cd + Duration::from_secs(10));
        policy.observe_healthy(
            after_cd + Duration::from_secs(10 + CORE_SUPERVISOR_STABLE_RESET_SECS),
        );
        assert_eq!(
            policy.record_unexpected_exit(
                after_cd + Duration::from_secs(20 + CORE_SUPERVISOR_STABLE_RESET_SECS)
            ),
            CoreSupervisorDecision::RestartAfter {
                delay: Duration::from_secs(3),
                attempt_in_window: 1,
            }
        );
    }

    #[test]
    fn format_unexpected_exit_log_message_flattens_stderr_and_handles_empty() {
        let ev = CoreCrashEvidence {
            pid: Some(26600),
            mode: "桌面直启模式",
            exit_status: Some("exit code: 2".to_string()),
            stderr_tail: Some("panic: wintun ring\n\0goroutine 1 [running]\n".to_string()),
        };
        let msg = format_unexpected_exit_log_message(Some(&ev));
        assert!(msg.contains("PID 26600"));
        assert!(msg.contains("exit code: 2"));
        assert!(msg.contains("panic: wintun ring | goroutine 1 [running]"));
        assert!(!msg.contains('\0'));

        let empty_ev = CoreCrashEvidence {
            pid: Some(26600),
            mode: "后台服务模式",
            exit_status: None,
            stderr_tail: None,
        };
        let empty_msg = format_unexpected_exit_log_message(Some(&empty_ev));
        assert!(empty_msg.contains("stderr 遗言为空"));
    }

    #[tokio::test]
    async fn recheck_skips_waits_on_crash_evidence_and_stops_immediately_on_stage1_recovery() {
        use std::sync::Mutex as StdMutex;
        use std::sync::atomic::AtomicUsize;

        // 1. Explicit crash evidence present initially -> skips all recheck waits immediately.
        let sleeps_1 = Arc::new(StdMutex::new(Vec::<Duration>::new()));
        let probes_1 = Arc::new(AtomicUsize::new(0));
        let ev_init = CoreCrashEvidence {
            pid: Some(4242),
            mode: "后台服务模式",
            exit_status: None,
            stderr_tail: Some("service reported exit".to_string()),
        };
        let sleeps_1_cb = Arc::clone(&sleeps_1);
        let probes_1_cb = Arc::clone(&probes_1);
        let out_1 = confirm_unconfirmed_dead_with_rechecks(
            false,
            Some(ev_init.clone()),
            &CORE_SUPERVISOR_RECHECK_DELAYS,
            move |d| {
                let s = Arc::clone(&sleeps_1_cb);
                async move {
                    s.lock().unwrap().push(d);
                    true
                }
            },
            move |_| {
                let p = Arc::clone(&probes_1_cb);
                async move {
                    p.fetch_add(1, Ordering::SeqCst);
                    Some((false, None))
                }
            },
        )
        .await;
        assert_eq!(
            out_1,
            LivenessRecheckOutcome::ConfirmedDead {
                crash_evidence: Some(ev_init),
                stages_run: 0,
            }
        );
        assert!(sleeps_1.lock().unwrap().is_empty());
        assert_eq!(probes_1.load(Ordering::SeqCst), 0);

        // 2. Stage 1 recovers (`alive=true`) -> stops immediately after 1200ms without sleeping 1800ms.
        let sleeps_2 = Arc::new(StdMutex::new(Vec::<Duration>::new()));
        let probes_2 = Arc::new(AtomicUsize::new(0));
        let sleeps_2_cb = Arc::clone(&sleeps_2);
        let probes_2_cb = Arc::clone(&probes_2);
        let out_2 = confirm_unconfirmed_dead_with_rechecks(
            false,
            None,
            &CORE_SUPERVISOR_RECHECK_DELAYS,
            move |d| {
                let s = Arc::clone(&sleeps_2_cb);
                async move {
                    s.lock().unwrap().push(d);
                    true
                }
            },
            move |stage| {
                let p = Arc::clone(&probes_2_cb);
                async move {
                    p.fetch_add(1, Ordering::SeqCst);
                    Some((stage == 1, None))
                }
            },
        )
        .await;
        assert_eq!(out_2, LivenessRecheckOutcome::Alive { stages_run: 1 });
        assert_eq!(*sleeps_2.lock().unwrap(), vec![Duration::from_millis(1200)]);
        assert_eq!(probes_2.load(Ordering::SeqCst), 1);

        // 3. Stage 1 captures explicit crash evidence -> breaks immediately without sleeping stage 2.
        let sleeps_3 = Arc::new(StdMutex::new(Vec::<Duration>::new()));
        let ev_stage1 = CoreCrashEvidence {
            pid: Some(5151),
            mode: "后台服务模式",
            exit_status: None,
            stderr_tail: None,
        };
        let sleeps_3_cb = Arc::clone(&sleeps_3);
        let ev_stage1_cb = ev_stage1.clone();
        let out_3 = confirm_unconfirmed_dead_with_rechecks(
            false,
            None,
            &CORE_SUPERVISOR_RECHECK_DELAYS,
            move |d| {
                let s = Arc::clone(&sleeps_3_cb);
                async move {
                    s.lock().unwrap().push(d);
                    true
                }
            },
            move |_| {
                let ev = ev_stage1_cb.clone();
                async move { Some((false, Some(ev))) }
            },
        )
        .await;
        assert_eq!(
            out_3,
            LivenessRecheckOutcome::ConfirmedDead {
                crash_evidence: Some(ev_stage1),
                stages_run: 1,
            }
        );
        assert_eq!(*sleeps_3.lock().unwrap(), vec![Duration::from_millis(1200)]);

        // 4. Persistent unconfirmed dead runs both `[1200ms, 1800ms]` stages then confirms dead.
        let sleeps_4 = Arc::new(StdMutex::new(Vec::<Duration>::new()));
        let sleeps_4_cb = Arc::clone(&sleeps_4);
        let out_4 = confirm_unconfirmed_dead_with_rechecks(
            false,
            None,
            &CORE_SUPERVISOR_RECHECK_DELAYS,
            move |d| {
                let s = Arc::clone(&sleeps_4_cb);
                async move {
                    s.lock().unwrap().push(d);
                    true
                }
            },
            |_| async move { Some((false, None)) },
        )
        .await;
        assert_eq!(
            out_4,
            LivenessRecheckOutcome::ConfirmedDead {
                crash_evidence: None,
                stages_run: 2,
            }
        );
        assert_eq!(
            *sleeps_4.lock().unwrap(),
            vec![Duration::from_millis(1200), Duration::from_millis(1800)]
        );

        // 5. Interrupted sleep or contended lock during recheck aborts cleanly.
        let out_5 = confirm_unconfirmed_dead_with_rechecks(
            false,
            None,
            &CORE_SUPERVISOR_RECHECK_DELAYS,
            |_| async move { false },
            |_| async move { Some((false, None)) },
        )
        .await;
        assert_eq!(out_5, LivenessRecheckOutcome::Aborted);
    }
}
