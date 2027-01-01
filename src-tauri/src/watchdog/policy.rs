use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use catcloud_core::models::{
    ChainFrontResilienceIndex, MultiGroup, MultiGroupMode, NodeSummary, PreAccelRelay,
    ProbeSnapshot, ProxyNode, SubscriptionRecord, SwitchMode, node_instability_tier,
};
use catcloud_core::preaccel::{normalize_relay_host_key, resolve_effective_affinity_relays};
use catcloud_core::core_adapter::config_compiler::{CompiledDialerBinding, CompiledRoutingTopology};
use catcloud_core::probe::account_guard::AccountGuardService;
use catcloud_core::strategy::evaluator::evaluate_group_candidates_with_runtime_and_subs_and_groups;
use catcloud_core::strategy::health_pool::{
    NodeHealthPool, RuntimeDualHealth, SESSION_STORM_ESCALATION_WINDOW_SECS,
    WatchdogCandidateTrace, WatchdogCooldownNodeEntry, WatchdogDecisionEvent,
    WatchdogGroupBackoffEntry,
};
#[cfg(test)]
use catcloud_core::strategy::health_pool::{WatchdogStateSnapshot, write_watchdog_state_snapshot};
use chrono::{DateTime, Utc};

use crate::account_guard::{PreSwitchVerifyOutcome, evaluate_pre_switch_fresh_snapshot};
use crate::commands::{self, AppState};

use super::silent_drop::{
    SILENT_DROP_LONG_STRIKE_THRESHOLD, SILENT_DROP_STRIKE_THRESHOLD, SilentDropHit,
};
use super::storm::SessionStormAlert;
use super::{
    WATCHDOG_DEGRADED_THRESHOLD_ROUNDS, WATCHDOG_MAX_FAILOVER_CANDIDATES,
    WATCHDOG_STORM_LONG_STRIKE_THRESHOLD, WATCHDOG_STORM_LONG_STRIKE_WINDOW,
    WATCHDOG_STORM_STRIKE_THRESHOLD, WATCHDOG_STORM_STRIKE_WINDOW,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DualProbeHealth {
    /// Both independent origins (Google + Cloudflare) succeeded.
    FullHealthy(u64),
    /// Exactly one origin succeeded while the other timed out / errored (partial outage or
    /// probabilistic packet loss such as 50% broken new-connection routing).
    Degraded {
        passed_delay_ms: u64,
        failed_source: &'static str,
    },
    /// Both independent origins failed — confirmed true outage.
    TotalFailure,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WatchdogFailoverTrigger {
    TotalOutage {
        fail_count: u32,
    },
    SustainedDegraded {
        degraded_rounds: u32,
        failed_source: &'static str,
    },
    RepeatedSessionStorm {
        burst_count: usize,
        window_secs: u64,
        strikes_in_window: u32,
    },
    SilentDropStorm {
        dropped_count: usize,
        prev_established: usize,
        distinct_procs: usize,
        strikes_in_window: u32,
    },
    L1StallBlackhole,
    /// Chronic exit-node degradation: dual-origin 204 still passes (`FullHealthy`) yet BOTH
    /// independent origins show sustained high latency under strictly quiescent uplink, while a
    /// verified clean standby beats the active node on both runtime score hysteresis and live
    /// same-tick dual-204 contrast. Always zero-taint (`Gate::Hold`) and graceful (`Some(false)`).
    ChronicDegradedHysteresis {
        active_delay_ms: u64,
        degraded_rounds: u32,
        score_gain_pct_x10: u32,
    },
    /// 10-minute cross-minute chronic slow-drip dial/session failure escape (B3):
    /// strictly excludes benign local idle closes, diversifies physical fault domains, keeps
    /// `effective_charge_exit = false`, requires strict clean verification, and switches
    /// gracefully (`Some(false)`) when the active node still probes `FullHealthy`.
    ChronicDialDrip {
        error_count: usize,
        distinct_minutes: usize,
        window_secs: u64,
    },
}

pub(super) fn classify_dual_probe_health(
    primary_google_ms: Option<u64>,
    secondary_cf_ms: Option<u64>,
) -> DualProbeHealth {
    match (primary_google_ms, secondary_cf_ms) {
        (Some(g), Some(c)) => DualProbeHealth::FullHealthy((g.saturating_add(c)) / 2),
        (Some(g), None) => DualProbeHealth::Degraded {
            passed_delay_ms: g,
            failed_source: "Cloudflare",
        },
        (None, Some(c)) => DualProbeHealth::Degraded {
            passed_delay_ms: c,
            failed_source: "Google",
        },
        (None, None) => DualProbeHealth::TotalFailure,
    }
}

pub(super) fn dual_health_to_runtime(health: DualProbeHealth) -> (RuntimeDualHealth, Option<f64>) {
    match health {
        DualProbeHealth::FullHealthy(avg_ms) => {
            (RuntimeDualHealth::FullHealthy, Some(avg_ms as f64))
        }
        DualProbeHealth::Degraded {
            passed_delay_ms, ..
        } => (RuntimeDualHealth::Degraded, Some(passed_delay_ms as f64)),
        DualProbeHealth::TotalFailure => (RuntimeDualHealth::Failed, None),
    }
}

pub(super) fn collect_enabled_group_member_ids(group: &MultiGroup, nodes: &[ProxyNode]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen: HashSet<&str> = HashSet::new();
    if !group.member_node_ids.is_empty() {
        for mid in &group.member_node_ids {
            if let Some(n) = nodes.iter().find(|n| &n.id == mid && n.enabled) {
                if seen.insert(n.id.as_str()) {
                    out.push(n.id.clone());
                }
            }
        }
    } else if group.mode != MultiGroupMode::Manual
        && (matches!(group.mode, MultiGroupMode::ConditionalPool)
            || group.dynamic_filter.is_some())
    {
        for n in nodes.iter().filter(|n| n.enabled) {
            if seen.insert(n.id.as_str()) {
                out.push(n.id.clone());
            }
        }
    }
    out
}

pub(super) fn collect_enabled_group_member_ids_from_summaries(
    group: &MultiGroup,
    nodes: &[NodeSummary],
) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen: HashSet<&str> = HashSet::new();
    if !group.member_node_ids.is_empty() {
        for mid in &group.member_node_ids {
            if let Some(n) = nodes.iter().find(|n| &n.id == mid && n.enabled) {
                if seen.insert(n.id.as_str()) {
                    out.push(n.id.clone());
                }
            }
        }
    } else if group.mode != MultiGroupMode::Manual
        && (matches!(group.mode, MultiGroupMode::ConditionalPool)
            || group.dynamic_filter.is_some())
    {
        for n in nodes.iter().filter(|n| n.enabled) {
            if seen.insert(n.id.as_str()) {
                out.push(n.id.clone());
            }
        }
    }
    out
}

pub(super) fn resolve_node_compiled_proxy(st: &AppState, nodes: &[NodeSummary], node_id: &str) -> String {
    let fallback = nodes
        .iter()
        .find(|n| n.id == node_id)
        .map(|n| n.name.as_str())
        .unwrap_or(node_id);
    st.resolve_compiled_proxy_name(node_id, fallback)
}

/// Format a human-readable display name for `node_id` that disambiguates cross-subscription
/// duplicate raw node names (e.g. `台湾 07 | 2x` vs `台湾 07 | 2x (2)`) in decision logs,
/// candidate traces, and account-guard logs, while keeping unique names clean without noise.
pub(crate) fn disambiguate_node_display_name_with_map(
    node_id: &str,
    nodes: &[ProxyNode],
    compiled_name_map: Option<&HashMap<String, String>>,
) -> String {
    let Some(node) = nodes.iter().find(|n| n.id == node_id) else {
        return compiled_name_map
            .and_then(|m| m.get(node_id))
            .cloned()
            .unwrap_or_else(|| node_id.to_string());
    };
    let target_name = node.name.trim();
    let has_duplicate_raw_name = nodes
        .iter()
        .filter(|n| (n.enabled || n.id == node_id) && n.name.trim() == target_name)
        .nth(1)
        .is_some();
    if let Some(compiled) = compiled_name_map.and_then(|m| m.get(node_id)) {
        if has_duplicate_raw_name || compiled.trim() != target_name {
            return compiled.clone();
        }
    }
    if has_duplicate_raw_name {
        let short_id: String = node_id
            .trim_start_matches("node_")
            .chars()
            .take(6)
            .collect();
        if !short_id.is_empty() {
            return format!("{} (#{short_id})", node.name);
        }
    }
    node.name.clone()
}

pub(super) fn disambiguate_node_display_name(
    node_id: &str,
    nodes: &[ProxyNode],
    topology: Option<&CompiledRoutingTopology>,
) -> String {
    disambiguate_node_display_name_with_map(node_id, nodes, topology.map(|t| &t.node_names))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WatchdogTickDecision {
    HoldHealthy,
    HoldTransient { count: u32, threshold: u32 },
    HoldStormFirstStrike {
        burst_count: usize,
        window_secs: u64,
        strikes: u32,
    },
    HoldCooldown,
    Trigger(WatchdogFailoverTrigger),
}

/// Minimum elapsed time since switching into the current backup node before it is allowed to
/// trigger an emergency escape out of a longer group cooldown (e.g. 90s) when it immediately
/// suffers confirmed outage or severe session storms.
pub(super) const WATCHDOG_BAD_BACKUP_ESCAPE_MIN_SECS: u64 = 25;
/// Sliding window bounding consecutive emergency bad-backup escapes to prevent cascade sweeps.
pub(super) const WATCHDOG_BAD_BACKUP_ESCAPE_WINDOW: Duration = Duration::from_secs(180);
/// Newly switched-in probation window during which a severe 1st-strike silent drop (`>= 80%`
/// established flows dropped or 100% bound chain-front tunnel wipe) may skip the 15-minute
/// 2-strike observation window when a fresh verified clean high-speed standby is already ready.
pub(super) const WATCHDOG_FIRST_SILENT_DROP_PROBATION_WINDOW: Duration = Duration::from_secs(300);
/// Maximum number of emergency bad-backup escapes permitted within `WATCHDOG_BAD_BACKUP_ESCAPE_WINDOW`.
pub(super) const WATCHDOG_BAD_BACKUP_MAX_ESCAPES_PER_WINDOW: usize = 2;

/// Count recent emergency bad-backup escapes still inside `WATCHDOG_BAD_BACKUP_ESCAPE_WINDOW`.
pub(super) fn count_recent_bad_backup_escapes(
    recent_escapes: Option<&VecDeque<Instant>>,
    now: Instant,
) -> usize {
    recent_escapes.map_or(0, |deque| {
        deque
            .iter()
            .filter(|&&ts| now.saturating_duration_since(ts) <= WATCHDOG_BAD_BACKUP_ESCAPE_WINDOW)
            .count()
    })
}

/// Return whether `group` permits bypassing its `cooldown_sec` window on confirmed severe
/// disconnect / storm / silent-drop / bad-backup emergency signals:
/// - Empty `trigger_rules` preserves legacy default (`true`);
/// - Non-empty `trigger_rules` honors the user's explicit `bypass_cooldown_on_disconnect` flags
///   (returning `false` when all rules disable disconnect cooldown bypass).
pub(super) fn group_allows_disconnect_cooldown_bypass(group: &MultiGroup) -> bool {
    if group.trigger_rules.is_empty() {
        return true;
    }
    group
        .trigger_rules
        .iter()
        .any(|r| r.bypass_cooldown_on_disconnect)
}

/// Resolve the consecutive failure threshold required for `group`:
/// - Non-empty `trigger_rules`: `min(r.consecutive_failures.max(1))`, honoring explicit user
///   thresholds (including `1` or `>= 3`);
/// - Empty `trigger_rules`: falls back to `fallback.max(1)` (legacy default `2`).
pub(super) fn group_required_consecutive_failures(group: &MultiGroup, fallback: u32) -> u32 {
    if group.trigger_rules.is_empty() {
        return fallback.max(1);
    }
    group
        .trigger_rules
        .iter()
        .map(|r| r.consecutive_failures.max(1))
        .min()
        .unwrap_or_else(|| fallback.max(1))
}

/// Determine effective cooldown satisfaction for an active-node watchdog tick.
///
/// Normally honors the full group cooldown (`normal_cooldown_elapsed`). When `allow_disconnect_bypass`
/// is true, `!in_group_backoff`, and the current active node was genuinely switched into recently
/// (`switched_into_active_elapsed` is `Some(elapsed)` with `25s <= elapsed <= 180s`), allows a
/// bounded emergency escape (at most 2 escapes per 180s) ONLY on confirmed severe signals
/// (`TotalFailure`, `Degraded + storm`, repeated `>=2` storm strikes in window, or repeated
/// `failed to create session` handshake blackholes). When `allow_disconnect_bypass == false`,
/// cooldown is strictly enforced without emergency bypasses.
#[allow(clippy::too_many_arguments)]
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn resolve_effective_watchdog_cooldown_elapsed(
    normal_cooldown_elapsed: bool,
    in_group_backoff: bool,
    switched_into_active_elapsed: Option<Duration>,
    health: DualProbeHealth,
    has_storm_alert: bool,
    prior_valid_strikes: usize,
    recent_escapes: Option<&VecDeque<Instant>>,
    now: Instant,
) -> (bool, bool) {
    resolve_effective_watchdog_cooldown_elapsed_with_signal(
        normal_cooldown_elapsed,
        in_group_backoff,
        switched_into_active_elapsed,
        health,
        has_storm_alert,
        false,
        prior_valid_strikes,
        recent_escapes,
        now,
    )
}

#[allow(clippy::too_many_arguments)]
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn resolve_effective_watchdog_cooldown_elapsed_with_signal(
    normal_cooldown_elapsed: bool,
    in_group_backoff: bool,
    switched_into_active_elapsed: Option<Duration>,
    health: DualProbeHealth,
    has_storm_alert: bool,
    severe_session_create: bool,
    prior_valid_strikes: usize,
    recent_escapes: Option<&VecDeque<Instant>>,
    now: Instant,
) -> (bool, bool) {
    resolve_effective_watchdog_cooldown_elapsed_with_policy(
        normal_cooldown_elapsed,
        in_group_backoff,
        switched_into_active_elapsed,
        health,
        has_storm_alert,
        severe_session_create,
        prior_valid_strikes,
        recent_escapes,
        now,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn resolve_effective_watchdog_cooldown_elapsed_with_policy(
    normal_cooldown_elapsed: bool,
    in_group_backoff: bool,
    switched_into_active_elapsed: Option<Duration>,
    health: DualProbeHealth,
    has_storm_alert: bool,
    severe_session_create: bool,
    prior_valid_strikes: usize,
    recent_escapes: Option<&VecDeque<Instant>>,
    now: Instant,
    allow_disconnect_bypass: bool,
) -> (bool, bool) {
    if normal_cooldown_elapsed {
        return (true, false);
    }
    if !allow_disconnect_bypass || in_group_backoff {
        return (false, false);
    }
    let Some(elapsed) = switched_into_active_elapsed else {
        return (false, false);
    };
    if elapsed < Duration::from_secs(WATCHDOG_BAD_BACKUP_ESCAPE_MIN_SECS)
        || elapsed > WATCHDOG_BAD_BACKUP_ESCAPE_WINDOW
    {
        return (false, false);
    }
    let recent_count = count_recent_bad_backup_escapes(recent_escapes, now);
    if recent_count >= WATCHDOG_BAD_BACKUP_MAX_ESCAPES_PER_WINDOW {
        return (false, false);
    }
    let severe_dud_signal = matches!(health, DualProbeHealth::TotalFailure)
        || (has_storm_alert && matches!(health, DualProbeHealth::Degraded { .. }))
        || (has_storm_alert && severe_session_create)
        || (has_storm_alert
            && prior_valid_strikes.saturating_add(1) >= WATCHDOG_STORM_STRIKE_THRESHOLD as usize);
    if severe_dud_signal {
        (true, true)
    } else {
        (false, false)
    }
}

/// Pure watchdog state-transition evaluator for one active-node dual-probe tick:
/// - `FullHealthy`: clears both failure/degraded counters and holds sticky.
/// - `TotalFailure`: increments `consecutive_failures`, clears `consecutive_degraded`; triggers
///   only when `count >= required_failures` AND `cooldown_elapsed`.
/// - `Degraded`: increments `consecutive_degraded`, clears `consecutive_failures`; triggers
///   only when `count >= WATCHDOG_DEGRADED_THRESHOLD_ROUNDS` AND `cooldown_elapsed`.
pub(super) fn evaluate_watchdog_active_health_tick(
    health: DualProbeHealth,
    consecutive_failures: &mut u32,
    consecutive_degraded: &mut u32,
    required_failures: u32,
    cooldown_elapsed: bool,
) -> WatchdogTickDecision {
    let min_failures = required_failures.max(1);
    match health {
        DualProbeHealth::FullHealthy(_) => {
            *consecutive_failures = 0;
            *consecutive_degraded = 0;
            WatchdogTickDecision::HoldHealthy
        }
        DualProbeHealth::TotalFailure => {
            *consecutive_degraded = 0;
            *consecutive_failures = consecutive_failures.saturating_add(1);
            let fail_count = *consecutive_failures;
            if fail_count < min_failures {
                WatchdogTickDecision::HoldTransient {
                    count: fail_count,
                    threshold: min_failures,
                }
            } else if !cooldown_elapsed {
                WatchdogTickDecision::HoldCooldown
            } else {
                WatchdogTickDecision::Trigger(WatchdogFailoverTrigger::TotalOutage { fail_count })
            }
        }
        DualProbeHealth::Degraded { failed_source, .. } => {
            *consecutive_failures = 0;
            *consecutive_degraded = consecutive_degraded.saturating_add(1);
            let degraded_rounds = *consecutive_degraded;
            if degraded_rounds < WATCHDOG_DEGRADED_THRESHOLD_ROUNDS {
                WatchdogTickDecision::HoldTransient {
                    count: degraded_rounds,
                    threshold: WATCHDOG_DEGRADED_THRESHOLD_ROUNDS,
                }
            } else if !cooldown_elapsed {
                WatchdogTickDecision::HoldCooldown
            } else {
                WatchdogTickDecision::Trigger(WatchdogFailoverTrigger::SustainedDegraded {
                    degraded_rounds,
                    failed_source,
                })
            }
        }
    }
}

/// Combine a dual-origin active-node probe result with an optional live session-storm alert:
/// - Without a storm alert, delegates identically to `evaluate_watchdog_active_health_tick`.
/// - With a storm alert + `TotalFailure`, escalates immediately once cooldown has elapsed.
/// - With a storm alert + `Degraded`, records a strike and triggers graceful storm migration once
///   cooldown has elapsed.
/// - With a storm alert + `FullHealthy` (brief storm that self-healed), records a 15-minute
///   strike: the first strike observes silently without flapping; the second strike within 15
///   minutes triggers `RepeatedSessionStorm` graceful migration.
#[allow(clippy::too_many_arguments)]
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn evaluate_storm_assisted_tick(
    health: DualProbeHealth,
    storm_alert: Option<&SessionStormAlert>,
    consecutive_failures: &mut u32,
    consecutive_degraded: &mut u32,
    required_failures: u32,
    cooldown_elapsed: bool,
    storm_strikes: &mut VecDeque<Instant>,
    now: Instant,
) -> WatchdogTickDecision {
    evaluate_storm_assisted_tick_with_context(
        health,
        storm_alert,
        consecutive_failures,
        consecutive_degraded,
        required_failures,
        cooldown_elapsed,
        false,
        storm_strikes,
        now,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn evaluate_storm_assisted_tick_with_context(
    health: DualProbeHealth,
    storm_alert: Option<&SessionStormAlert>,
    consecutive_failures: &mut u32,
    consecutive_degraded: &mut u32,
    required_failures: u32,
    cooldown_elapsed: bool,
    recently_switched_in_dud_window: bool,
    storm_strikes: &mut VecDeque<Instant>,
    now: Instant,
) -> WatchdogTickDecision {
    let Some(alert) = storm_alert else {
        return evaluate_watchdog_active_health_tick(
            health,
            consecutive_failures,
            consecutive_degraded,
            required_failures,
            cooldown_elapsed,
        );
    };

    while let Some(&front) = storm_strikes.front() {
        if now.saturating_duration_since(front) > WATCHDOG_STORM_LONG_STRIKE_WINDOW {
            storm_strikes.pop_front();
        } else {
            break;
        }
    }

    let min_failures = required_failures.max(1);
    match health {
        DualProbeHealth::TotalFailure => {
            *consecutive_degraded = 0;
            *consecutive_failures = consecutive_failures.saturating_add(1).max(min_failures);
            let fail_count = *consecutive_failures;
            if !cooldown_elapsed {
                WatchdogTickDecision::HoldCooldown
            } else {
                WatchdogTickDecision::Trigger(WatchdogFailoverTrigger::TotalOutage { fail_count })
            }
        }
        DualProbeHealth::Degraded { .. } => {
            *consecutive_failures = 0;
            *consecutive_degraded = consecutive_degraded.saturating_add(1);
            if storm_strikes.len() >= 16 {
                storm_strikes.pop_front();
            }
            storm_strikes.push_back(now);
            let strikes_15m = storm_strikes
                .iter()
                .filter(|&&ts| now.saturating_duration_since(ts) <= WATCHDOG_STORM_STRIKE_WINDOW)
                .count() as u32;
            let strikes_75m = storm_strikes.len() as u32;
            let strikes_in_window = if strikes_15m >= WATCHDOG_STORM_STRIKE_THRESHOLD {
                strikes_15m
            } else if strikes_75m >= WATCHDOG_STORM_LONG_STRIKE_THRESHOLD {
                strikes_75m
            } else {
                strikes_15m
            };
            if !cooldown_elapsed {
                WatchdogTickDecision::HoldCooldown
            } else {
                WatchdogTickDecision::Trigger(WatchdogFailoverTrigger::RepeatedSessionStorm {
                    burst_count: alert.burst_count,
                    window_secs: alert.window_secs,
                    strikes_in_window,
                })
            }
        }
        DualProbeHealth::FullHealthy(_) => {
            *consecutive_failures = 0;
            *consecutive_degraded = 0;
            if storm_strikes.len() >= 16 {
                storm_strikes.pop_front();
            }
            storm_strikes.push_back(now);
            let strikes_15m = storm_strikes
                .iter()
                .filter(|&&ts| now.saturating_duration_since(ts) <= WATCHDOG_STORM_STRIKE_WINDOW)
                .count() as u32;
            let strikes_75m = storm_strikes.len() as u32;
            let short_reached = strikes_15m >= WATCHDOG_STORM_STRIKE_THRESHOLD;
            let long_reached = strikes_75m >= WATCHDOG_STORM_LONG_STRIKE_THRESHOLD;
            // A freshly switched-in backup node that immediately suffers a storm dominated by
            // `failed to create session` handshake errors (>= 4 in 180s) is a classic concurrency
            // half-dead dud whose single-stream 204 may still flash green; escape immediately once
            // cooldown / emergency-escape window is satisfied instead of waiting for a 2nd strike.
            let immediate_dud_escape =
                recently_switched_in_dud_window && alert.severe_session_create;
            if !immediate_dud_escape && !short_reached && !long_reached {
                WatchdogTickDecision::HoldStormFirstStrike {
                    burst_count: alert.burst_count,
                    window_secs: alert.window_secs,
                    strikes: strikes_15m,
                }
            } else if !cooldown_elapsed {
                WatchdogTickDecision::HoldCooldown
            } else {
                let strikes_in_window = if short_reached {
                    strikes_15m
                } else if long_reached {
                    strikes_75m
                } else {
                    strikes_15m
                };
                WatchdogTickDecision::Trigger(WatchdogFailoverTrigger::RepeatedSessionStorm {
                    burst_count: alert.burst_count,
                    window_secs: alert.window_secs,
                    strikes_in_window,
                })
            }
        }
    }
}

pub(super) fn format_dual_probe_summary(health: DualProbeHealth) -> String {
    match health {
        DualProbeHealth::FullHealthy(ms) => format!("双源全绿（均 {ms} ms）"),
        DualProbeHealth::Degraded {
            passed_delay_ms,
            failed_source,
        } => format!("单源超时（{failed_source} 失败，另一侧通过 {passed_delay_ms} ms）"),
        DualProbeHealth::TotalFailure => "双源全挂（Google 与 Cloudflare 均失败）".to_string(),
    }
}

pub(super) fn format_storm_window_desc(window_secs: u64, burst_count: usize) -> String {
    if window_secs <= 15 {
        format!("{window_secs} 秒内突发 {burst_count} 次失败")
    } else if window_secs % 60 == 0 {
        format!("{} 分钟内持续 {burst_count} 次失败", window_secs / 60)
    } else {
        format!("{window_secs} 秒内持续 {burst_count} 次失败")
    }
}

pub(super) fn format_trigger_reason(trigger: WatchdogFailoverTrigger) -> String {
    match trigger {
        WatchdogFailoverTrigger::TotalOutage { fail_count } => {
            format!("当前节点连续 {fail_count} 次双源健康探活全挂")
        }
        WatchdogFailoverTrigger::SustainedDegraded {
            degraded_rounds,
            failed_source,
        } => {
            format!("当前节点连续 {degraded_rounds} 轮对 {failed_source} 单源超时（持续半残）")
        }
        WatchdogFailoverTrigger::RepeatedSessionStorm {
            burst_count,
            window_secs,
            strikes_in_window,
        } => {
            let win_desc = format_storm_window_desc(window_secs, burst_count);
            format!("当前节点在 15 分钟内第 {strikes_in_window} 次触发连接断流风暴（{win_desc}）")
        }
        WatchdogFailoverTrigger::SilentDropStorm {
            dropped_count,
            prev_established,
            distinct_procs,
            strikes_in_window,
        } => {
            if distinct_procs > 0 {
                format!(
                    "当前节点在 15 分钟内第 {strikes_in_window} 次触发活跃长连接静默骤降（单周期 {prev_established} 条跌去 {dropped_count} 条，波及 {distinct_procs} 类进程）"
                )
            } else {
                format!(
                    "当前节点在 15 分钟内第 {strikes_in_window} 次触发活跃长连接静默骤降（单周期 {prev_established} 条跌去 {dropped_count} 条，波及多个目标域）"
                )
            }
        }
        WatchdogFailoverTrigger::L1StallBlackhole => {
            "连续多轮保号慢握手超时（L1黑洞），已平滑切向验净热备".to_string()
        }
        WatchdogFailoverTrigger::ChronicDegradedHysteresis {
            active_delay_ms,
            degraded_rounds,
            score_gain_pct_x10,
        } => {
            let gain_pct = (score_gain_pct_x10 as f64) / 10.0;
            format!(
                "当前节点在低上行静默态下连续 {degraded_rounds} 轮双源高延迟（{active_delay_ms} ms）且综合分显著落后验净热备（+{gain_pct:.1}%），准备平滑切优"
            )
        }
        WatchdogFailoverTrigger::ChronicDialDrip {
            error_count,
            distinct_minutes,
            window_secs,
        } => {
            let mins = (window_secs / 60).max(1);
            format!(
                "当前节点在 {mins} 分钟内跨 {distinct_minutes} 个独立分钟累计 {error_count} 次真实拨号/会话失败（慢性持续掉线）"
            )
        }
    }
}

/// Resolve `(close_old_override, keep_existing_connections)` for multi-group watchdog failover:
/// - `SustainedDegraded` (partial single-origin degradation), `L1StallBlackhole`,
///   `ChronicDegradedHysteresis`, and `ChronicDialDrip` preserve live streams smoothly by default
///   (`Some(false)`, `true`).
/// - `TotalOutage` and `RepeatedSessionStorm` strictly honor the group's
///   `SwitchMode::{ForceCloseOld, GracefulNewOnly}` policy so dead/storm-looping connections
///   (e.g. pinned HTTP/2 or AI RPC pools) are actively drained when `ForceCloseOld` is configured.
pub(super) fn resolve_watchdog_switch_close_policy(
    trigger: WatchdogFailoverTrigger,
    switch_mode: &SwitchMode,
) -> (Option<bool>, bool) {
    let close_old_override = match trigger {
        WatchdogFailoverTrigger::SustainedDegraded { .. }
        | WatchdogFailoverTrigger::L1StallBlackhole
        | WatchdogFailoverTrigger::ChronicDegradedHysteresis { .. }
        | WatchdogFailoverTrigger::ChronicDialDrip { .. } => Some(false),
        WatchdogFailoverTrigger::TotalOutage { .. }
        | WatchdogFailoverTrigger::RepeatedSessionStorm { .. }
        | WatchdogFailoverTrigger::SilentDropStorm { .. } => None,
    };
    let keep_existing_connections = match close_old_override {
        Some(close_old) => !close_old,
        None => matches!(switch_mode, SwitchMode::GracefulNewOnly),
    };
    (close_old_override, keep_existing_connections)
}

/// Apply the high-throughput live-stream guard on top of `resolve_watchdog_switch_close_policy`:
/// - High-throughput keep-alive applies ONLY to `SustainedDegraded` (partial degradation).
/// - `TotalOutage` and `RepeatedSessionStorm` NEVER override `ForceCloseOld` to `Some(false)`,
///   even during active high-throughput traffic/retries, so broken connections cannot stay pinned
///   to a dead or storm-failing exit node.
pub(super) fn resolve_effective_watchdog_switch_close_policy(
    trigger: WatchdogFailoverTrigger,
    switch_mode: &SwitchMode,
    high_throughput_active: bool,
) -> (Option<bool>, bool) {
    let (close_old_override, keep_existing_connections) =
        resolve_watchdog_switch_close_policy(trigger, switch_mode);
    if high_throughput_active && matches!(trigger, WatchdogFailoverTrigger::SustainedDegraded { .. })
    {
        (Some(false), true)
    } else {
        (close_old_override, keep_existing_connections)
    }
}

/// Re-order full ranked failover candidates while strictly preserving all outer safety strata:
/// 1. Outer health & hard-gate stratum (`0..=1: reachable gate-passed` < `2: gate_passed_other` <
///    `3: gate_rejected_ok` < `4: gate_rejected_other` < `5: enabled_fallback`) — NEVER violated.
/// 2. Google/AI purity tier (`Tier 0 > Tier 1 > Tier 2`) — NEVER violated.
/// 3. Non-UDP-only transport priority (`false > true`) — NEVER violated.
/// 4. Persisted 24-hour / 2-hour runtime instability tier (`Tier 0 stable` > `Tier 1 recent storm
///    or >= 2 confirmed instability events in 24h`) — NEVER violated.
/// 5. Runtime soft-observation tier (`false: healthy full-strength` > `true: probation / residual
///    penalty / Degraded / recovery_pending`), preventing freshly recovered nodes from overtaking
///    healthy full-strength peers inside the same safety stratum.
/// 6. Sustained upload verification tier (`0: fresh >= 5 Mbps` < `1: untested or stale` <
///    `2: fresh failed / < 5 Mbps`).
/// 7. Exact rank bucket within the stratum (`0: healthy_ok < 1: gate_passed_ok`).
/// 8. When domestic 443 pre-acceleration is active (`preaccel_active == true`), prefer nodes that
///    use global pre-acceleration, per-host effective affinity relays, or true domestic IEPL entry
///    ahead of forced bare-direct nodes (`entry_direct_verified == true` without explicit
///    force-preaccel override and without any effective enabled affinity relay), keeping bare-direct
///    as fallback when all accelerated candidates fail.
/// 9. On `TotalOutage` / `RepeatedSessionStorm` / `SilentDropStorm` / `L1StallBlackhole`,
///    diversify away from the failing node's subscription and resolved first-route fault domain
///    (`0: different sub & verified independent physical entry domain < 1: same sub or unverified
///    entry domain < 2: overlapping physical entry hosts / shared front group / same business host
///    < 3: diversify-demoted low-score / under-provisioned chain / recently unstable peer kept as
///    last-resort escape fallback`). Before truncating to `max_candidates` (`>= 3`), up to 2
///    top-score healthy full-strength anchors from the highest available stratum (without crossing
///    upload tier or persisted instability) are preserved in the tail seats, and if every
///    shortlisted candidate still shares the failing fault domain or lacks a verified independent
///    entry domain, the trailing seat is reserved for the best truncated verified-independent
///    candidate.
/// Minimum sustained upload throughput (Mbps) required for a backup candidate to be treated as
/// a verified fast standby during failover prioritization and first-strike storm escalation.
pub(super) const WATCHDOG_FAST_STANDBY_MIN_UP_MBPS: f64 = 5.0;
/// Maximum age (seconds) of a verified `builtin_upload` snapshot to qualify a standby for
/// immediate first-strike storm failover without waiting through the 15-minute observation window.
const WATCHDOG_FAST_STANDBY_L2_FRESH_SECS: i64 = 2 * 60 * 60;
/// Maximum age (seconds) for throughput probes (`builtin_upload` / `builtin_download` and
/// `up_mbps` / `down_mbps`) to remain authoritative for failover upload-tier ranking, stratum
/// healthy-peer benchmarks, and chain diversification gates. Stale passes degrade to untested
/// rather than boosting a node to verified Tier 0, and stale failures degrade to untested rather
/// than hard-demoting chained standbys.
pub(super) const WATCHDOG_UPLOAD_THROUGHPUT_MAX_AGE_SECS: i64 = 6 * 60 * 60;
/// Maximum allowed future clock skew (seconds) before a throughput timestamp is treated as stale.
const WATCHDOG_THROUGHPUT_FUTURE_SKEW_SECS: i64 = 5 * 60;

fn is_fresh_throughput_timestamp(raw: &str, now_utc: DateTime<Utc>) -> bool {
    let Ok(parsed) = DateTime::parse_from_rfc3339(raw.trim()) else {
        return false;
    };
    let age_secs = now_utc
        .signed_duration_since(parsed.with_timezone(&Utc))
        .num_seconds();
    age_secs <= WATCHDOG_UPLOAD_THROUGHPUT_MAX_AGE_SECS
        && age_secs >= -WATCHDOG_THROUGHPUT_FUTURE_SKEW_SECS
}

fn is_throughput_probe_fresh_at(
    snap: &ProbeSnapshot,
    primary_probe_id: &str,
    fallback_rate_map: &HashMap<String, f64>,
    now_utc: DateTime<Utc>,
) -> bool {
    if let Some(raw) = snap
        .per_probe_tested_at
        .get(primary_probe_id)
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        return is_fresh_throughput_timestamp(raw, now_utc);
    }
    let mut matched_custom = false;
    for pid in fallback_rate_map.keys() {
        if let Some(raw) = snap
            .per_probe_tested_at
            .get(pid)
            .map(String::as_str)
            .filter(|s| !s.trim().is_empty())
        {
            matched_custom = true;
            if is_fresh_throughput_timestamp(raw, now_utc) {
                return true;
            }
        }
    }
    if matched_custom {
        return false;
    }
    let fallback_ts = snap.tested_at.trim();
    if fallback_ts.is_empty() {
        // Synthetic / legacy snapshot without timestamp metadata: preserve existing behavior.
        true
    } else {
        is_fresh_throughput_timestamp(fallback_ts, now_utc)
    }
}

fn fresh_upload_observation_at(
    snap: Option<&ProbeSnapshot>,
    now_utc: DateTime<Utc>,
) -> (Option<bool>, Option<f64>) {
    let Some(s) = snap else {
        return (None, None);
    };
    if !is_throughput_probe_fresh_at(s, "builtin_upload", &s.per_probe_up_mbps, now_utc) {
        return (None, None);
    }
    let ok = s.per_probe_ok.get("builtin_upload").copied();
    let up = s.up_mbps.filter(|v| v.is_finite());
    (ok, up)
}

fn fresh_download_observation_at(
    snap: Option<&ProbeSnapshot>,
    now_utc: DateTime<Utc>,
) -> (Option<bool>, Option<f64>) {
    let Some(s) = snap else {
        return (None, None);
    };
    if !is_throughput_probe_fresh_at(s, "builtin_download", &s.per_probe_down_mbps, now_utc) {
        return (None, None);
    }
    let ok = s.per_probe_ok.get("builtin_download").copied();
    let down = s.down_mbps.filter(|v| v.is_finite());
    (ok, down)
}

/// Classify a candidate's recent sustained upload verification (`builtin_upload`) so failover
/// strictly prefers proven fresh high-upload standbys (`0`), over untested or stale-throughput
/// nodes (`1`), over nodes whose fresh sustained upload explicitly failed or stalled below 5 Mbps
/// (`2`).
pub(super) fn sustained_upload_tier_at(
    snap: Option<&ProbeSnapshot>,
    now_utc: DateTime<Utc>,
) -> u8 {
    let (builtin_upload_ok, up_mbps) = fresh_upload_observation_at(snap, now_utc);
    match builtin_upload_ok {
        Some(true) => {
            if up_mbps.is_some_and(|v| v >= WATCHDOG_FAST_STANDBY_MIN_UP_MBPS) {
                0
            } else {
                2
            }
        }
        Some(false) => 2,
        None => 1,
    }
}

#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn sustained_upload_tier(snap: Option<&ProbeSnapshot>) -> u8 {
    sustained_upload_tier_at(snap, Utc::now())
}

/// Returns true when `group` already holds at least one enabled, non-cooled backup candidate
/// outside the active node's physical fault domain (different host / entry host / front group)
/// and outside recent 10m failover departure soft-avoidance, passing hard gates with fresh clean
/// L1 verdict (0 dirty hits in 24h), non-UDP-only transport, 0 instability events in 24h, and a
/// fresh (`<= 2h`) verified `builtin_upload >= 5.0 Mbps`.
#[allow(clippy::too_many_arguments)]
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn has_verified_fast_clean_standby(
    group: &MultiGroup,
    active_node_id: &str,
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    protected_services: &[String],
    stale_snapshot_min: u32,
    recently_switched_out: &HashSet<String>,
    health_pool: &NodeHealthPool,
    now_inst: Instant,
    now_utc: DateTime<Utc>,
) -> bool {
    let empty_topology = CompiledRoutingTopology::default();
    has_verified_fast_clean_standby_with_topology(
        group,
        active_node_id,
        nodes,
        nodes,
        snaps,
        protected_services,
        stale_snapshot_min,
        recently_switched_out,
        None,
        health_pool,
        &empty_topology,
        &[],
        now_inst,
        now_utc,
    )
}

#[cfg_attr(not(test), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
pub(super) fn has_verified_fast_clean_standby_with_topology(
    group: &MultiGroup,
    active_node_id: &str,
    nodes: &[ProxyNode],
    all_nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    protected_services: &[String],
    stale_snapshot_min: u32,
    recently_switched_out: &HashSet<String>,
    recent_failover_departures: Option<&HashSet<String>>,
    health_pool: &NodeHealthPool,
    topology: &CompiledRoutingTopology,
    groups: &[MultiGroup],
    now_inst: Instant,
    now_utc: DateTime<Utc>,
) -> bool {
    has_verified_fast_clean_standby_with_topology_and_subs(
        group,
        active_node_id,
        nodes,
        all_nodes,
        snaps,
        protected_services,
        stale_snapshot_min,
        recently_switched_out,
        recent_failover_departures,
        health_pool,
        topology,
        groups,
        now_inst,
        now_utc,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn has_verified_fast_clean_standby_with_topology_and_subs(
    group: &MultiGroup,
    active_node_id: &str,
    nodes: &[ProxyNode],
    all_nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    protected_services: &[String],
    stale_snapshot_min: u32,
    recently_switched_out: &HashSet<String>,
    recent_failover_departures: Option<&HashSet<String>>,
    health_pool: &NodeHealthPool,
    topology: &CompiledRoutingTopology,
    groups: &[MultiGroup],
    now_inst: Instant,
    now_utc: DateTime<Utc>,
    subs: Option<&[SubscriptionRecord]>,
) -> bool {
    let required_services =
        AccountGuardService::collect_from_tokens_and_gates(protected_services, &group.hard_gates);
    let ranked_bucketed = commands::pick_group_candidates_with_buckets_and_runtime_and_subs_and_groups(
        group,
        nodes,
        snaps,
        Some(active_node_id),
        recently_switched_out,
        Some(health_pool),
        now_inst,
        nodes.len(),
        subs,
        Some(all_nodes),
        Some(groups),
        now_utc,
    );
    let node_by_id: HashMap<&str, &ProxyNode> =
        nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let mut all_node_by_id: HashMap<&str, &ProxyNode> =
        all_nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    for n in nodes {
        all_node_by_id.entry(n.id.as_str()).or_insert(n);
    }
    let chain_resilience = ChainFrontResilienceIndex::build_with_compiled_group_members(
        all_nodes,
        groups,
        subs,
        now_utc,
        Some(&topology.group_members),
    );
    let is_demoted_chain = |n: &ProxyNode| {
        is_chain_candidate(n, topology) && chain_resilience.is_single_front_demoted(n)
    };
    let effective_fallback_split = {
        let pool_ids: HashSet<&str> = nodes
            .iter()
            .filter(|n| n.enabled && commands::is_valid_group_member(group, &n.id, nodes))
            .map(|n| n.id.as_str())
            .collect();
        group.has_effective_fallback_split(&pool_ids)
    };
    let active_is_fallback = effective_fallback_split && group.is_fallback_member(active_node_id);
    let Some(active_id) = all_node_by_id
        .get(active_node_id)
        .copied()
        .map(|active| ActiveEntryIdentity::from_node(active, &all_node_by_id, topology, groups))
    else {
        return false;
    };
    if !active_id.entry_domain.domain_known {
        return false;
    }
    let active_potential_domain = all_node_by_id
        .get(active_node_id)
        .copied()
        .map(|active| resolve_all_possible_route_entry_domain(active, &all_node_by_id, topology, groups));
    let has_non_demoted_member = nodes.iter().any(|n| {
        n.enabled
            && commands::is_valid_group_member(group, &n.id, nodes)
            && !is_demoted_chain(n)
    });
    for (cid, rank_bucket) in ranked_bucketed {
        if rank_bucket != 0 {
            continue;
        }
        if recently_switched_out.contains(&cid)
            || recent_failover_departures.is_some_and(|set| set.contains(&cid))
            || health_pool
                .get(&cid)
                .is_some_and(|h| h.is_in_cooldown(now_inst) || h.is_in_l1_stall_cooldown(now_inst))
        {
            continue;
        }
        // When the active node is a primary seat, an in-group fallback seat MUST NOT qualify as a
        // fast clean hot-standby that triggers early skipping of the observation window.
        if !active_is_fallback && effective_fallback_split && group.is_fallback_member(&cid) {
            continue;
        }
        let Some(cand) = node_by_id.get(cid.as_str()).copied() else {
            continue;
        };
        if !cand.enabled || cand.is_udp_only_transport() {
            continue;
        }
        // In mixed groups, single-front demoted chains serve only as fallbacks and must not
        // trigger early switches; healthy multi-front pooled chains qualify alongside single-hop primaries.
        if has_non_demoted_member && is_demoted_chain(cand) {
            continue;
        }
        let (_, cand_entry_domain) =
            resolve_route_entry_identity(cand, &all_node_by_id, topology, groups);
        if !cand_entry_domain.domain_known
            || evaluate_same_fault_domain(&active_id, cand, &cand_entry_domain).0
        {
            continue;
        }
        // Conservative union overlap check across all potential chain-group front hosts so two
        // select-front pools whose standby members share an entry host are not treated as fully
        // independent fast standbys.
        if let Some(ref active_union) = active_potential_domain {
            let cand_union =
                resolve_all_possible_route_entry_domain(cand, &all_node_by_id, topology, groups);
            if !active_union.entry_hosts.is_disjoint(&cand_union.entry_hosts)
                || !active_union
                    .front_group_ids
                    .is_disjoint(&cand_union.front_group_ids)
            {
                continue;
            }
        }
        let Some(snap) = snaps.get(&cid) else {
            continue;
        };
        if !snap.ok
            || commands::google_purity_tier(Some(snap)) != 0
            || snap.recent_instability_count > 0
            || node_instability_tier(Some(snap)) != 0
            || health_pool.runtime_instability_tier(&cid, now_inst) != 0
            || sustained_upload_tier_at(Some(snap), now_utc) != 0
        {
            continue;
        }
        let l2_fresh = snap
            .per_probe_tested_at
            .get("builtin_upload")
            .and_then(|ts| DateTime::parse_from_rfc3339(ts).ok())
            .map(|dt| {
                now_utc
                    .signed_duration_since(dt.with_timezone(&Utc))
                    .num_seconds()
            })
            .is_some_and(|age| age <= WATCHDOG_FAST_STANDBY_L2_FRESH_SECS);
        if !l2_fresh {
            continue;
        }
        if !required_services.is_empty()
            && evaluate_pre_switch_fresh_snapshot(
                Some(snap),
                &required_services,
                stale_snapshot_min,
                now_utc,
            ) != Some(PreSwitchVerifyOutcome::Clean)
        {
            continue;
        }
        return true;
    }
    false
}

#[cfg_attr(not(test), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
pub(super) fn prioritize_watchdog_failover_candidates_with_relays(
    ranked_bucketed_ids: Vec<(String, u8)>,
    active_node: &ProxyNode,
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    enabled_relays: &[PreAccelRelay],
    trigger: WatchdogFailoverTrigger,
    preaccel_active: bool,
    max_candidates: usize,
) -> Vec<String> {
    prioritize_with_topology(
        ranked_bucketed_ids, active_node, nodes, snaps, enabled_relays, trigger, preaccel_active,
        max_candidates, &CompiledRoutingTopology::default(), &[],
    )
}

pub(crate) fn first_route_entry<'a>(
    candidate: &'a ProxyNode,
    nodes: &HashMap<&str, &'a ProxyNode>,
    topology: &CompiledRoutingTopology,
    groups: &[MultiGroup],
) -> Option<&'a ProxyNode> {
    let mut current = candidate;
    for _ in 0..=catcloud_core::models::MAX_EXPLICIT_CHAIN_DIALER_HOPS {
        match topology.bindings.get(&current.id) {
            Some(CompiledDialerBinding::ChainNode { node_id, .. }) => {
                current = *nodes.get(node_id.as_str())?;
            }
            Some(CompiledDialerBinding::ChainGroup { group_id, is_select_group: true, .. }) => {
                let members = topology.group_members.get(group_id)?;
                let entry = groups.iter().find(|group| &group.id == group_id)
                    .and_then(|group| group.active_node_id.as_ref())
                    .filter(|active| members.contains(active))
                    .or_else(|| members.first())?;
                current = *nodes.get(entry.as_str())?;
            }
            Some(CompiledDialerBinding::ChainGroup { .. } | CompiledDialerBinding::Unresolved { .. }) => return None,
            _ => return Some(current),
        }
    }
    None
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct RouteEntryFaultDomain {
    /// All possible normalized ASCII lowercase physical entry hosts reachable at the first-route
    /// entry of this node/chain (a single resolved entry host, an active `select` member's host,
    /// or the union across all enabled static members of a non-select / unresolved-active group).
    entry_hosts: HashSet<String>,
    /// All possible effective provider subscription IDs of those entry nodes (excluding empty
    /// strings and `LOCAL_CHAIN_CLONES_SUB_ID`).
    entry_subs: HashSet<String>,
    /// Front group IDs encountered while resolving this route's entry fault domain.
    front_group_ids: HashSet<String>,
    /// True ONLY when every possible physical entry path conclusively resolved to a non-empty
    /// physical host (no empty/dynamic group without static members, no unresolved/missing member,
    /// and no hop cycle or hop-limit overflow).
    domain_known: bool,
}

fn effective_provider_sub_id(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == catcloud_core::models::LOCAL_CHAIN_CLONES_SUB_ID {
        ""
    } else {
        trimmed
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_route_entry_domain<'a>(
    node: &'a ProxyNode,
    nodes: &HashMap<&str, &'a ProxyNode>,
    topology: &CompiledRoutingTopology,
    groups: &[MultiGroup],
    depth: usize,
    visiting_nodes: &mut HashSet<&'a str>,
    visiting_groups: &mut HashSet<String>,
    domain: &mut RouteEntryFaultDomain,
) -> (Option<&'a ProxyNode>, bool) {
    if depth > catcloud_core::models::MAX_EXPLICIT_CHAIN_DIALER_HOPS {
        return (None, false);
    }
    if !visiting_nodes.insert(node.id.as_str()) {
        return (None, false);
    }

    let record_leaf = |leaf: &'a ProxyNode, dom: &mut RouteEntryFaultDomain| {
        let sub = effective_provider_sub_id(&leaf.sub_id);
        if !sub.is_empty() {
            dom.entry_subs.insert(sub.to_string());
        }
        let host = normalize_relay_host_key(&leaf.server);
        if host.is_empty() {
            (Some(leaf), false)
        } else {
            dom.entry_hosts.insert(host);
            (Some(leaf), true)
        }
    };

    let result = match topology.bindings.get(&node.id) {
        Some(CompiledDialerBinding::ChainNode { node_id, .. }) => {
            if let Some(next) = nodes.get(node_id.as_str()).copied().filter(|n| n.enabled) {
                collect_route_entry_domain(
                    next,
                    nodes,
                    topology,
                    groups,
                    depth + 1,
                    visiting_nodes,
                    visiting_groups,
                    domain,
                )
            } else {
                (None, false)
            }
        }
        Some(CompiledDialerBinding::ChainGroup {
            group_id,
            is_select_group,
            ..
        }) => {
            let gid = group_id.trim();
            if gid.is_empty() {
                (None, false)
            } else {
                domain.front_group_ids.insert(gid.to_string());
                if !visiting_groups.insert(gid.to_string()) {
                    (None, false)
                } else {
                    let group_opt = groups.iter().find(|g| g.id == *group_id);
                    let static_members: Option<&[String]> = topology
                        .group_members
                        .get(group_id)
                        .map(Vec::as_slice)
                        .or_else(|| {
                            group_opt
                                .filter(|g| !g.member_node_ids.is_empty())
                                .map(|g| g.member_node_ids.as_slice())
                        });

                    let active_member = if *is_select_group {
                        static_members.and_then(|members| {
                            let active_id = group_opt
                                .and_then(|g| g.active_node_id.as_deref())
                                .map(str::trim)
                                .filter(|id| !id.is_empty())?;
                            if !members.iter().any(|m| m.as_str() == active_id) {
                                return None;
                            }
                            nodes.get(active_id).copied().filter(|n| n.enabled)
                        })
                    } else {
                        None
                    };

                    let group_result = if let Some(active) = active_member {
                        collect_route_entry_domain(
                            active,
                            nodes,
                            topology,
                            groups,
                            depth + 1,
                            visiting_nodes,
                            visiting_groups,
                            domain,
                        )
                    } else if let Some(members) = static_members.filter(|m| !m.is_empty()) {
                        let mut enabled_member_count = 0usize;
                        let mut all_members_known = true;
                        for mid in members {
                            match nodes.get(mid.as_str()).copied() {
                                Some(member) if !member.enabled => {}
                                Some(member) => {
                                    enabled_member_count += 1;
                                    let (_, member_known) = collect_route_entry_domain(
                                        member,
                                        nodes,
                                        topology,
                                        groups,
                                        depth + 1,
                                        visiting_nodes,
                                        visiting_groups,
                                        domain,
                                    );
                                    if !member_known {
                                        all_members_known = false;
                                    }
                                }
                                None => {
                                    all_members_known = false;
                                }
                            }
                        }
                        let ok = enabled_member_count > 0
                            && all_members_known
                            && !domain.entry_hosts.is_empty();
                        (None, ok)
                    } else {
                        (None, false)
                    };

                    visiting_groups.remove(gid);
                    group_result
                }
            }
        }
        Some(CompiledDialerBinding::Unresolved { .. }) => (None, false),
        Some(
            CompiledDialerBinding::Direct
            | CompiledDialerBinding::GlobalPreAccel
            | CompiledDialerBinding::AffinityPreAccel(_),
        ) => record_leaf(node, domain),
        None => {
            if node.has_effective_chain_dialer() {
                (None, false)
            } else {
                record_leaf(node, domain)
            }
        }
    };

    visiting_nodes.remove(node.id.as_str());
    result
}

fn resolve_route_entry_identity<'a>(
    candidate: &'a ProxyNode,
    nodes: &HashMap<&str, &'a ProxyNode>,
    topology: &CompiledRoutingTopology,
    groups: &[MultiGroup],
) -> (Option<&'a ProxyNode>, RouteEntryFaultDomain) {
    let mut domain = RouteEntryFaultDomain::default();
    let mut visiting_nodes: HashSet<&'a str> = HashSet::new();
    let mut visiting_groups: HashSet<String> = HashSet::new();
    let (single_entry, resolved_ok) = collect_route_entry_domain(
        candidate,
        nodes,
        topology,
        groups,
        0,
        &mut visiting_nodes,
        &mut visiting_groups,
        &mut domain,
    );
    domain.domain_known = resolved_ok && !domain.entry_hosts.is_empty();
    (single_entry, domain)
}

/// Conservative union of ALL potential physical entry hosts and front groups reachable through
/// `candidate` (traversing every enabled static/compiled member of any `ChainGroup`, even for
/// `select` front groups) without altering the current-path diagnostics of
/// [`resolve_route_entry_identity`].
fn resolve_all_possible_route_entry_domain<'a>(
    candidate: &'a ProxyNode,
    nodes: &HashMap<&str, &'a ProxyNode>,
    topology: &CompiledRoutingTopology,
    groups: &[MultiGroup],
) -> RouteEntryFaultDomain {
    fn walk<'a>(
        node: &'a ProxyNode,
        nodes: &HashMap<&str, &'a ProxyNode>,
        topology: &CompiledRoutingTopology,
        groups: &[MultiGroup],
        depth: usize,
        visiting_nodes: &mut HashSet<&'a str>,
        visiting_groups: &mut HashSet<String>,
        domain: &mut RouteEntryFaultDomain,
    ) {
        if depth > catcloud_core::models::MAX_EXPLICIT_CHAIN_DIALER_HOPS
            || !visiting_nodes.insert(node.id.as_str())
        {
            return;
        }
        match topology.bindings.get(&node.id) {
            Some(CompiledDialerBinding::ChainNode { node_id, .. }) => {
                if let Some(next) = nodes.get(node_id.as_str()).copied().filter(|n| n.enabled) {
                    walk(
                        next,
                        nodes,
                        topology,
                        groups,
                        depth + 1,
                        visiting_nodes,
                        visiting_groups,
                        domain,
                    );
                }
            }
            Some(CompiledDialerBinding::ChainGroup { group_id, .. }) => {
                let gid = group_id.trim();
                if !gid.is_empty() && visiting_groups.insert(gid.to_string()) {
                    domain.front_group_ids.insert(gid.to_string());
                    let group_opt = groups.iter().find(|g| g.id == *group_id);
                    let members: Option<&[String]> = topology
                        .group_members
                        .get(group_id)
                        .map(Vec::as_slice)
                        .or_else(|| {
                            group_opt
                                .filter(|g| !g.member_node_ids.is_empty())
                                .map(|g| g.member_node_ids.as_slice())
                        });
                    if let Some(list) = members {
                        for mid in list {
                            if let Some(member) =
                                nodes.get(mid.as_str()).copied().filter(|n| n.enabled)
                            {
                                walk(
                                    member,
                                    nodes,
                                    topology,
                                    groups,
                                    depth + 1,
                                    visiting_nodes,
                                    visiting_groups,
                                    domain,
                                );
                            }
                        }
                    }
                    visiting_groups.remove(gid);
                }
            }
            _ => {
                let host = normalize_relay_host_key(&node.server);
                if !host.is_empty() {
                    domain.entry_hosts.insert(host);
                }
            }
        }
        visiting_nodes.remove(node.id.as_str());
    }

    let mut domain = RouteEntryFaultDomain::default();
    let mut visiting_nodes = HashSet::new();
    let mut visiting_groups = HashSet::new();
    walk(
        candidate,
        nodes,
        topology,
        groups,
        0,
        &mut visiting_nodes,
        &mut visiting_groups,
        &mut domain,
    );
    domain.domain_known = !domain.entry_hosts.is_empty();
    domain
}

/// Topology-aware attribution path for the silent-drop detector on a given active business node.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct NodeSilentDropPathInfo {
    pub route_fingerprint: String,
    pub uses_domestic_preaccel: bool,
    pub preaccel_is_multi_member: bool,
    pub chain_front_is_multi_member: bool,
    /// True ONLY when the explicit chain-front path contains at least one switchable multi-member
    /// `ChainGroup` (`>= 2` compiled members). Fixed single-node fronts (`ChainNode`) or
    /// single-member front groups cannot be switched independently, so a mass silent drop through
    /// them MUST NOT be indefinitely exempted as `SuspectChainFront`.
    pub chain_front_has_switchable_group: bool,
    /// True when the node uses non-LB domestic pre-acceleration yet neither live runtime guidance
    /// nor configured single-relay state can confirm which concrete relay currently carries it.
    pub preaccel_identity_uncertain: bool,
    pub preaccel_inner_tokens: Vec<String>,
    pub chain_front_inner_tokens: Vec<String>,
}

/// Resolve per-target domestic pre-acceleration and chain-front `Inner` tunnel correlation tokens
/// directly from `CompiledRoutingTopology::bindings` (covering `GlobalPreAccel`, LB mode,
/// `AffinityPreAccel`, `ChainNode`, and BOTH select and non-select `ChainGroup` fronts).
///
/// The resulting `route_fingerprint` encodes `core_session_id`, live/configured concrete domestic
/// relay identity & endpoint fingerprint, affinity/LB member endpoint set, and ordered chain-front
/// IDs + proxy names so strikes NEVER bridge across relay swaps, endpoint edits, or front changes.
/// Live domestic pre-acceleration controller observation used for silent-drop route
/// fingerprinting. Strictly separates confirmed single relays, explicit non-single control states
/// (`DIRECT` / `REJECT` / `LB`), and controller RPC failure (`Unavailable`) so explicit transitions
/// to `DIRECT` or `LB` are never collapsed into stale cached relay names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LivePreAccelCtrlState {
    Disabled,
    Concrete(String),
    NonSingle(String),
    Unavailable,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn resolve_node_silent_drop_path_info(
    active_node: &ProxyNode,
    nodes: &HashMap<&str, &ProxyNode>,
    topology: &CompiledRoutingTopology,
    groups: &[MultiGroup],
    preaccel_cfg: &catcloud_core::models::PreAccelConfig,
    enabled_relays: &[PreAccelRelay],
    core_session_id: u64,
    live_preaccel_state: &LivePreAccelCtrlState,
) -> NodeSilentDropPathInfo {
    let fallback_names: HashMap<&str, &str> = nodes
        .iter()
        .map(|(&id, node)| (id, node.name.as_str()))
        .collect();
    resolve_node_silent_drop_path_info_by_id(
        &active_node.id,
        &fallback_names,
        topology,
        groups,
        preaccel_cfg,
        enabled_relays,
        core_session_id,
        live_preaccel_state,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn resolve_node_silent_drop_path_info_by_id(
    active_node_id: &str,
    fallback_node_names: &HashMap<&str, &str>,
    topology: &CompiledRoutingTopology,
    groups: &[MultiGroup],
    preaccel_cfg: &catcloud_core::models::PreAccelConfig,
    enabled_relays: &[PreAccelRelay],
    core_session_id: u64,
    live_preaccel_state: &LivePreAccelCtrlState,
) -> NodeSilentDropPathInfo {
    use catcloud_core::core_adapter::{
        PREACCEL_FALLBACK_GROUP_NAME, PREACCEL_SELECT_GROUP_NAME,
    };
    use catcloud_core::preaccel::PREACCEL_LB_GROUP_NAME;

    if topology.bindings.is_empty() {
        return NodeSilentDropPathInfo {
            route_fingerprint: format!("sess:{core_session_id}:unbound:{active_node_id}"),
            ..Default::default()
        };
    }

    let mut preaccel_tokens: Vec<String> = Vec::new();
    let mut front_tokens: Vec<String> = Vec::new();
    let mut ordered_front_identities: Vec<String> = Vec::new();
    let mut uses_preaccel = false;
    let mut uses_global_preaccel = false;
    let mut uses_affinity_preaccel = false;
    let mut preaccel_is_multi_member = false;
    let mut chain_front_is_multi_member = false;
    let mut chain_front_has_switchable_group = false;

    let push_unique = |vec: &mut Vec<String>, val: String| {
        let trimmed = val.trim();
        if !trimmed.is_empty() && !vec.iter().any(|x| x == trimmed) {
            vec.push(trimmed.to_string());
        }
    };

    let global_lb_effective = if preaccel_cfg.enabled {
        let host_sel = catcloud_core::preaccel::schema::select_physical_host_relays(enabled_relays);
        crate::commands::is_preaccel_pool_lb_effective(
            preaccel_cfg.dispatch_strategy,
            preaccel_cfg.active_relay_id.as_deref(),
            enabled_relays,
            host_sel.distinct_host_count,
        )
    } else {
        false
    };

    // Breadth-first traversal bounded by `MAX_EXPLICIT_CHAIN_DIALER_HOPS` so both single-select
    // and load-balanced/non-select `ChainGroup` fronts contribute all active upstream tokens while
    // preserving ordered front identities (`id=proxy_name`) in `route_fingerprint`.
    let mut visited_ids: HashSet<String> = HashSet::new();
    let mut frontier: Vec<(String, usize)> = vec![(active_node_id.to_string(), 0)];

    while let Some((node_id, depth)) = frontier.pop() {
        if !visited_ids.insert(node_id.clone())
            || depth > catcloud_core::models::MAX_EXPLICIT_CHAIN_DIALER_HOPS
        {
            continue;
        }
        match topology.bindings.get(&node_id) {
            Some(CompiledDialerBinding::GlobalPreAccel) if preaccel_cfg.enabled => {
                uses_preaccel = true;
                uses_global_preaccel = true;
                if global_lb_effective {
                    preaccel_is_multi_member = true;
                }
                push_unique(&mut preaccel_tokens, PREACCEL_SELECT_GROUP_NAME.to_string());
                push_unique(&mut preaccel_tokens, PREACCEL_FALLBACK_GROUP_NAME.to_string());
                if global_lb_effective {
                    push_unique(&mut preaccel_tokens, PREACCEL_LB_GROUP_NAME.to_string());
                }
            }
            Some(CompiledDialerBinding::AffinityPreAccel(group_name)) if preaccel_cfg.enabled => {
                uses_preaccel = true;
                uses_affinity_preaccel = true;
                if enabled_relays.len() >= 2 {
                    preaccel_is_multi_member = true;
                }
                push_unique(&mut preaccel_tokens, group_name.clone());
            }
            Some(CompiledDialerBinding::ChainNode {
                node_id: front_id,
                proxy_name,
            }) => {
                push_unique(&mut front_tokens, proxy_name.clone());
                ordered_front_identities.push(format!("n:{front_id}={proxy_name}"));
                frontier.push((front_id.clone(), depth + 1));
            }
            Some(CompiledDialerBinding::ChainGroup {
                group_id,
                group_name,
                is_select_group,
            }) => {
                push_unique(&mut front_tokens, group_name.clone());
                if let Some(members) = topology.group_members.get(group_id) {
                    // Only a top-level (`depth == 0`) multi-member `select` ChainGroup can be
                    // hot-switched independently by `route_guard` / `chain_attribution`. Single-
                    // member groups, non-select LB/url-test groups, and nested multi-hop fronts
                    // must NOT be marked switchable so `silent_drop.rs` treats them as fixed
                    // fronts and avoids deadlocking on `SuspectChainFront`.
                    if depth == 0 && *is_select_group && members.len() >= 2 {
                        chain_front_has_switchable_group = true;
                    }
                    if *is_select_group {
                        let chosen_id = groups
                            .iter()
                            .find(|g| g.id == *group_id)
                            .and_then(|g| g.active_node_id.as_ref())
                            .filter(|active| members.contains(active))
                            .or_else(|| members.first());
                        if let Some(mid) = chosen_id {
                            let mproxy = topology
                                .node_names
                                .get(mid)
                                .cloned()
                                .or_else(|| {
                                    fallback_node_names.get(mid.as_str()).map(|s| (*s).to_string())
                                })
                                .unwrap_or_else(|| mid.clone());
                            push_unique(&mut front_tokens, mproxy.clone());
                            ordered_front_identities.push(format!("gs:{group_id}:{mid}={mproxy}"));
                            frontier.push((mid.clone(), depth + 1));
                        }
                    } else {
                        // Non-select (e.g. LB/url-test) ChainGroup: mark `chain_front_is_multi_member`
                        // independently of domestic pre-acceleration so partial member drops never
                        // get diluted into blaming the innocent overseas landing node.
                        if members.len() >= 2 {
                            chain_front_is_multi_member = true;
                        }
                        let mut member_identities: Vec<String> = Vec::with_capacity(members.len());
                        for mid in members {
                            let mproxy = topology
                                .node_names
                                .get(mid)
                                .cloned()
                                .or_else(|| {
                                    fallback_node_names.get(mid.as_str()).map(|s| (*s).to_string())
                                })
                                .unwrap_or_else(|| mid.clone());
                            push_unique(&mut front_tokens, mproxy.clone());
                            member_identities.push(format!("{mid}={mproxy}"));
                            frontier.push((mid.clone(), depth + 1));
                        }
                        ordered_front_identities.push(format!(
                            "gm:{group_id}:[{}]",
                            member_identities.join(",")
                        ));
                    }
                }
            }
            _ => {}
        }
    }

    let id_to_proxy_name = crate::commands::build_compiled_preaccel_relay_id_to_name(enabled_relays);
    let mut preaccel_identity_uncertain = false;
    let relay_identity_fp = if !uses_preaccel {
        "none".to_string()
    } else if uses_global_preaccel {
        match live_preaccel_state {
            LivePreAccelCtrlState::Disabled => "none".to_string(),
            LivePreAccelCtrlState::NonSingle(kind) => {
                // Explicit `DIRECT` / `REJECT` / `LB` controller state is ALWAYS encoded verbatim
                // (even for single-relay pools where Fallback still has a trailing `DIRECT` safety
                // net) so a drop into `DIRECT` or `LB` never collides with a concrete relay strike.
                if kind == PREACCEL_LB_GROUP_NAME {
                    preaccel_is_multi_member = true;
                }
                format!("non_single:{kind}")
            }
            LivePreAccelCtrlState::Concrete(live_name) => {
                let live_trimmed = live_name.trim();
                if let Some(matched) = enabled_relays.iter().find(|r| {
                    id_to_proxy_name
                        .get(&r.id)
                        .map(String::as_str)
                        .unwrap_or(r.name.trim())
                        == live_trimmed
                }) {
                    let fp = crate::commands::preaccel_relay_endpoint_fingerprint(matched);
                    format!(
                        "live:{}@{}#{}={live_trimmed}",
                        matched.id,
                        fp,
                        live_trimmed.len()
                    )
                } else {
                    format!("live_raw#{}={live_trimmed}", live_trimmed.len())
                }
            }
            LivePreAccelCtrlState::Unavailable => {
                // Controller readback failed or timed out on a compiled GlobalPreAccel path:
                // unconditionally fail closed (`preaccel_identity_uncertain = true`) even when
                // `enabled_relays` is empty (e.g. DB read error or transient removal), never
                // bridging strikes across an unverified carrier or stale cached relay name.
                preaccel_identity_uncertain = true;
                let pool_sig: Vec<String> = enabled_relays
                    .iter()
                    .map(|r| {
                        format!(
                            "{}:{}@{}",
                            r.priority,
                            r.id,
                            crate::commands::preaccel_relay_endpoint_fingerprint(r)
                        )
                    })
                    .collect();
                if global_lb_effective {
                    format!("unverified_pool:[{}]", pool_sig.join(","))
                } else {
                    format!("unverified:[{}]", pool_sig.join(","))
                }
            }
        }
    } else if uses_affinity_preaccel {
        let pool_sig: Vec<String> = enabled_relays
            .iter()
            .map(|r| {
                format!(
                    "{}:{}@{}",
                    r.priority,
                    r.id,
                    crate::commands::preaccel_relay_endpoint_fingerprint(r)
                )
            })
            .collect();
        format!("pool:[{}]", pool_sig.join(","))
    } else {
        "none".to_string()
    };

    preaccel_tokens.sort();
    front_tokens.sort();
    let route_fingerprint = format!(
        "sess:{core_session_id}:pa:{}:ri:{relay_identity_fp}:palb:{}:cflb:{}:cf:{}",
        preaccel_tokens.join("|"),
        if preaccel_is_multi_member { "1" } else { "0" },
        if chain_front_is_multi_member { "1" } else { "0" },
        ordered_front_identities.join("->")
    );
    NodeSilentDropPathInfo {
        route_fingerprint,
        uses_domestic_preaccel: uses_preaccel,
        preaccel_is_multi_member,
        chain_front_is_multi_member,
        chain_front_has_switchable_group,
        preaccel_identity_uncertain,
        preaccel_inner_tokens: preaccel_tokens,
        chain_front_inner_tokens: front_tokens,
    }
}

/// Structured carrier identity parsed from the `:ri:...` segment of a compiled silent-drop
/// `route_fingerprint`. Length-prefixed encoding (`#len=name`) guarantees lossless bijective
/// round-trip even if a relay display name literally contains `:palb:`, `:`, or `=`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RouteFingerprintRelayIdentity<'a> {
    Live {
        relay_id: &'a str,
        endpoint_fp: &'a str,
        proxy_name: &'a str,
    },
    LiveRaw {
        proxy_name: &'a str,
    },
    NonSingle(&'a str),
    Other(&'a str),
}

fn take_length_prefixed_ri_name(rest: &str) -> Option<&str> {
    let (len_str, after_eq) = rest.split_once('=')?;
    let byte_len: usize = len_str.parse().ok()?;
    if byte_len > after_eq.len() || !after_eq.is_char_boundary(byte_len) {
        return None;
    }
    let name = &after_eq[..byte_len];
    let tail = &after_eq[byte_len..];
    if tail.is_empty() || tail.starts_with(":palb:") {
        Some(name)
    } else {
        None
    }
}

fn slice_unprefixed_ri_segment(after_ri: &str) -> &str {
    if let Some(idx) = after_ri
        .find(":palb:0:cflb:")
        .or_else(|| after_ri.find(":palb:1:cflb:"))
        .or_else(|| after_ri.find(":palb:"))
    {
        &after_ri[..idx]
    } else {
        after_ri
    }
}

/// Extract the exact `:ri:...` carrier identity. Malformed length-prefixed segments return `None`
/// (fail-closed) instead of falling back to a truncated name.
pub(super) fn extract_route_fingerprint_relay_identity(
    route_fingerprint: &str,
) -> Option<RouteFingerprintRelayIdentity<'_>> {
    let (_, after_ri) = route_fingerprint.split_once(":ri:")?;
    if let Some(rest) = after_ri.strip_prefix("live:") {
        // Production bijective format: `live:{id}@{ep_fp}#{byte_len}={name}:palb:...`
        let (lhs, after_eq) = rest.split_once('=')?;
        let (relay_id, ep_and_maybe_len) = lhs.split_once('@')?;
        if let Some((endpoint_fp, len_str)) = ep_and_maybe_len.rsplit_once('#') {
            let byte_len: usize = len_str.parse().ok()?;
            if byte_len > after_eq.len() || !after_eq.is_char_boundary(byte_len) {
                return None;
            }
            let proxy_name = &after_eq[..byte_len];
            let tail = &after_eq[byte_len..];
            if !tail.is_empty() && !tail.starts_with(":palb:") {
                return None;
            }
            return Some(RouteFingerprintRelayIdentity::Live {
                relay_id,
                endpoint_fp,
                proxy_name,
            });
        }
        // Legacy/compact test format without `#len`: slice to `:palb:`.
        let ri_val = slice_unprefixed_ri_segment(after_ri);
        let rest_legacy = ri_val.strip_prefix("live:")?;
        let (lhs_legacy, proxy_name) = rest_legacy.split_once('=')?;
        let (rid, ep) = lhs_legacy.split_once('@')?;
        return Some(RouteFingerprintRelayIdentity::Live {
            relay_id: rid,
            endpoint_fp: ep,
            proxy_name,
        });
    }
    if let Some(rest) = after_ri.strip_prefix("live_raw#") {
        let proxy_name = take_length_prefixed_ri_name(rest)?;
        return Some(RouteFingerprintRelayIdentity::LiveRaw { proxy_name });
    }
    let ri_val = slice_unprefixed_ri_segment(after_ri);
    if let Some(proxy_name) = ri_val.strip_prefix("live_raw:") {
        Some(RouteFingerprintRelayIdentity::LiveRaw { proxy_name })
    } else if let Some(kind) = ri_val.strip_prefix("non_single:") {
        Some(RouteFingerprintRelayIdentity::NonSingle(kind))
    } else {
        Some(RouteFingerprintRelayIdentity::Other(ri_val))
    }
}

/// Exact structural match verifying whether `route_fingerprint` rides on concrete domestic relay
/// `relay_name` (and exact `(relay_id, endpoint_fp)` when supplied).
/// When `relay_id_and_ep.is_some()` (strict endpoint binding required), `LiveRaw` is rejected
/// because it carries no endpoint/ID proof.
pub(super) fn route_fingerprint_uses_concrete_relay(
    route_fingerprint: &str,
    relay_name: &str,
    relay_id_and_ep: Option<(&str, &str)>,
) -> bool {
    match extract_route_fingerprint_relay_identity(route_fingerprint) {
        Some(RouteFingerprintRelayIdentity::Live {
            relay_id,
            endpoint_fp,
            proxy_name,
        }) => {
            proxy_name == relay_name
                && relay_id_and_ep.is_none_or(|(id, ep)| relay_id == id && endpoint_fp == ep)
        }
        Some(RouteFingerprintRelayIdentity::LiveRaw { proxy_name }) => {
            relay_id_and_ep.is_none() && proxy_name == relay_name
        }
        Some(RouteFingerprintRelayIdentity::NonSingle(_))
        | Some(RouteFingerprintRelayIdentity::Other(_))
        | None => false,
    }
}

/// Returns `true` when `route_fingerprint` traverses `GlobalPreAccel` (as opposed to independent
/// `AffinityPreAccel` `pool:[...]` or bare direct `none`), allowing global relay mitigations to
/// scope cleanup without erasing strikes belonging to independent affinity carriers.
pub(super) fn route_fingerprint_is_global_preaccel(route_fingerprint: &str) -> bool {
    match extract_route_fingerprint_relay_identity(route_fingerprint) {
        Some(RouteFingerprintRelayIdentity::Live { .. })
        | Some(RouteFingerprintRelayIdentity::LiveRaw { .. })
        | Some(RouteFingerprintRelayIdentity::NonSingle(_)) => true,
        Some(RouteFingerprintRelayIdentity::Other(raw)) => {
            raw.starts_with("unverified:") || raw.starts_with("unverified_pool:")
        }
        None => {
            // Backward compatibility for compact synthetic test fingerprints without `:ri:`.
            !route_fingerprint.contains(":ri:")
                && ((route_fingerprint.contains(":pa:") && !route_fingerprint.contains(":pa::"))
                    || (route_fingerprint.starts_with("pa:")
                        && !route_fingerprint.starts_with("pa::")))
        }
    }
}

/// Returns `true` when `candidate` (or its resolved chain-entry front node) is actively bound to
/// domestic pre-acceleration (`GlobalPreAccel` or `AffinityPreAccel`) in the compiled routing
/// topology. Returns `false` fail-closed when `topology.bindings` is empty or the entry resolves
/// to `Direct` / `Unresolved`.
pub(crate) fn node_uses_domestic_preaccel(
    candidate: &ProxyNode,
    nodes: &HashMap<&str, &ProxyNode>,
    topology: &CompiledRoutingTopology,
    groups: &[MultiGroup],
) -> bool {
    if topology.bindings.is_empty() {
        return false;
    }
    let Some(entry) = first_route_entry(candidate, nodes, topology, groups) else {
        return false;
    };
    matches!(
        topology.bindings.get(&entry.id),
        Some(CompiledDialerBinding::GlobalPreAccel | CompiledDialerBinding::AffinityPreAccel(_))
    )
}

/// Returns `true` strictly when `candidate` (or its resolved chain-entry front node) is actively
/// bound to the **global** domestic pre-acceleration control domain (`GlobalPreAccel`) in the
/// compiled routing topology. Returns `false` for `AffinityPreAccel`, `Direct`, `Unresolved`, or
/// empty topology so affinity/direct signals never bleed into the global `preaccel_guard`.
pub(crate) fn node_uses_global_domestic_preaccel(
    candidate: &ProxyNode,
    nodes: &HashMap<&str, &ProxyNode>,
    topology: &CompiledRoutingTopology,
    groups: &[MultiGroup],
) -> bool {
    if topology.bindings.is_empty() {
        return false;
    }
    let Some(entry) = first_route_entry(candidate, nodes, topology, groups) else {
        return false;
    };
    matches!(
        topology.bindings.get(&entry.id),
        Some(CompiledDialerBinding::GlobalPreAccel)
    )
}

/// Returns `true` when domestic pre-acceleration is live & healthy, `topology` is populated, and
/// `active_node` currently bypasses pre-acceleration as an unaccelerated fallback (e.g.
/// `entry_direct_verified` bare-direct `[A]` node or UDP-only fallback), while strictly:
/// - failing closed (`false`) on empty topology, missing binding, or `Unresolved` binding;
/// - respecting explicit user opt-out (`preaccel_override == Some(false)`) on EITHER `active_node`
///   or its resolved entry node;
/// - protecting true domestic `:443` IEPL/IPLC entries (`is_443_native && entry_is_cn == Some(true)
///   && !entry_direct_verified && !is_udp_only_transport()`), which intentionally skip domestic
///   pre-acceleration and share first-tier priority with pre-accelerated primaries.
pub(crate) fn is_unaccelerated_fallback_active(
    active_node: &ProxyNode,
    nodes: &HashMap<&str, &ProxyNode>,
    topology: &CompiledRoutingTopology,
    groups: &[MultiGroup],
    preaccel_live_healthy: bool,
) -> bool {
    if !preaccel_live_healthy || topology.bindings.is_empty() {
        return false;
    }
    if active_node.preaccel_override == Some(false) {
        return false;
    }
    let Some(entry) = first_route_entry(active_node, nodes, topology, groups) else {
        return false;
    };
    if entry.preaccel_override == Some(false) {
        return false;
    }
    if !matches!(
        topology.bindings.get(&entry.id),
        Some(CompiledDialerBinding::Direct)
    ) {
        return false;
    }
    let is_native_cn_443_iepl = entry.is_443_native
        && entry.entry_is_cn == Some(true)
        && !entry.entry_direct_verified
        && !entry.is_udp_only_transport();
    !is_native_cn_443_iepl
}

/// Minimum sustained upload throughput (Mbps) required for a chained candidate to jump ahead of
/// healthy same-host nodes via storm/outage provider diversification.
const WATCHDOG_DIVERSIFY_CHAIN_MIN_UP_MBPS: f64 = 10.0;
/// Minimum download throughput (Mbps) required when a download sample is present on a chained
/// candidate attempting storm/outage provider diversification.
const WATCHDOG_DIVERSIFY_CHAIN_MIN_DOWN_MBPS: f64 = 10.0;
/// Minimum score ratio relative to the best positive score in the same outer safety stratum
/// required for a chained candidate to diversify ahead of healthy same-host peers.
const WATCHDOG_DIVERSIFY_CHAIN_MIN_SCORE_RATIO: f64 = 0.70;
/// Minimum score ratio relative to the best positive score in the same outer safety stratum
/// required for a non-chained cross-subscription candidate to diversify ahead of healthy
/// same-host peers.
const WATCHDOG_DIVERSIFY_NON_CHAIN_MIN_SCORE_RATIO: f64 = 0.55;
/// Number of top-score healthy full-strength anchor seats preserved inside the probe shortlist
/// when `ordered.len() > max_candidates` and `max_candidates >= 3`.
const WATCHDOG_TOP_SCORE_ANCHOR_SLOTS: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct OuterSafetyStratum {
    gate_stratum: u8,
    hard_dirty: bool,
    is_fallback_member: bool,
    purity_tier: u8,
    web_captcha: bool,
    udp_only: bool,
    instability_tier: u8,
}

#[derive(Debug, Clone, Copy, Default)]
struct StratumBenchmark {
    best_healthy_score: Option<f64>,
    best_score: Option<f64>,
    best_healthy_ping_ms: Option<f64>,
    has_tested_healthy_non_chain: bool,
}

impl StratumBenchmark {
    fn effective_best_score(self) -> Option<f64> {
        self.best_healthy_score.or(self.best_score)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiversifyDemotionReason {
    RecentInstabilityOrObservation,
    NonFiniteScore,
    ChainThroughputInsufficient,
    ChainScoreTooLow,
    CrossSubScoreTooLow,
}

struct ActiveEntryIdentity {
    node_sub: String,
    node_host: String,
    entry_domain: RouteEntryFaultDomain,
}

impl ActiveEntryIdentity {
    fn from_node(
        active_node: &ProxyNode,
        node_by_id: &HashMap<&str, &ProxyNode>,
        topology: &CompiledRoutingTopology,
        groups: &[MultiGroup],
    ) -> Self {
        let (_, entry_domain) =
            resolve_route_entry_identity(active_node, node_by_id, topology, groups);
        Self {
            node_sub: effective_provider_sub_id(&active_node.sub_id).to_string(),
            node_host: normalize_relay_host_key(&active_node.server),
            entry_domain,
        }
    }
}

/// Shared physical fault-domain classifier returning `(same_fault_domain, same_front_group)`:
/// two routes share a physical fault domain whenever their node host, any resolved entry host,
/// or any bound chain-front group ID intersects (even across different subscriptions).
fn evaluate_same_fault_domain(
    active_identity: &ActiveEntryIdentity,
    cand: &ProxyNode,
    cand_entry_domain: &RouteEntryFaultDomain,
) -> (bool, bool) {
    let cand_host = normalize_relay_host_key(&cand.server);
    let same_node_host = !active_identity.node_host.is_empty()
        && !cand_host.is_empty()
        && cand_host == active_identity.node_host.as_str();
    let same_entry_host = (!active_identity.entry_domain.entry_hosts.is_empty()
        && !active_identity
            .entry_domain
            .entry_hosts
            .is_disjoint(&cand_entry_domain.entry_hosts))
        || (!active_identity.node_host.is_empty()
            && cand_entry_domain
                .entry_hosts
                .contains(active_identity.node_host.as_str()))
        || (!cand_host.is_empty()
            && active_identity
                .entry_domain
                .entry_hosts
                .contains(cand_host.as_str()));
    let same_front_group = !active_identity.entry_domain.front_group_ids.is_empty()
        && !active_identity
            .entry_domain
            .front_group_ids
            .is_disjoint(&cand_entry_domain.front_group_ids);
    (
        same_node_host || same_entry_host || same_front_group,
        same_front_group,
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct CandidatePriorityKey {
    gate_stratum: u8,
    /// Hard Google/AI risk (`purity_tier >= 2`) placed strictly ahead of `is_fallback_member` so
    /// compliant in-group fallback seats immediately take over if every primary is hard-dirty.
    hard_dirty: bool,
    /// In-group fallback seat stratification (`false` primary < `true` fallback) placed strictly
    /// ahead of soft purity/captcha/instability/score tiers so compliant primaries always take
    /// precedence during normal operation (and degrades cleanly when `effective_fallback_split == false`).
    is_fallback_member: bool,
    purity_tier: u8,
    web_captcha: bool,
    udp_only: bool,
    instability_tier: u8,
    soft_observation: bool,
    /// Group-scoped 10m recent failover departure soft-avoidance: placed strictly after outer
    /// safety strata + runtime soft observation and strictly BEFORE `upload_tier` / `rank_bucket`
    /// so an 8m-ago failed node with historical `upload_tier = 0` NEVER jumps ahead of a healthy
    /// un-departed standby (even with `upload_tier = 1`), while still falling back gracefully
    /// whenever every candidate in the stratum was recently departed.
    recently_departed_soft: bool,
    upload_tier: u8,
    rank_bucket: u8,
    forced_bare_direct: bool,
    provider_and_departure_tier: u8,
    provider_penalty: u8,
    /// Single-front demoted chain flag (false for direct nodes AND proven multi-front pooled chains).
    is_chained: bool,
}

fn compute_provider_and_departure_tier(provider_penalty: u8, recently_departed_soft: bool) -> u8 {
    match provider_penalty {
        4.. => 6,
        3 => if recently_departed_soft { 5 } else { 4 },
        _ if recently_departed_soft => 3,
        2 => 2,
        1 => 1,
        _ => 0,
    }
}

impl CandidatePriorityKey {
    fn outer_stratum(self) -> OuterSafetyStratum {
        OuterSafetyStratum {
            gate_stratum: self.gate_stratum,
            hard_dirty: self.hard_dirty,
            is_fallback_member: self.is_fallback_member,
            purity_tier: self.purity_tier,
            web_captcha: self.web_captcha,
            udp_only: self.udp_only,
            instability_tier: self.instability_tier,
        }
    }
}

fn trigger_diversifies_provider(trigger: WatchdogFailoverTrigger) -> bool {
    matches!(
        trigger,
        WatchdogFailoverTrigger::TotalOutage { .. }
            | WatchdogFailoverTrigger::RepeatedSessionStorm { .. }
            | WatchdogFailoverTrigger::SilentDropStorm { .. }
            | WatchdogFailoverTrigger::L1StallBlackhole
            | WatchdogFailoverTrigger::ChronicDialDrip { .. }
    )
}

/// Returns `true` when `cid` is currently in runtime soft-observation / recovery / degraded state
/// (e.g. freshly recovered probation, residual penalty score, active backoff stage, or latest
/// dual-probe health Degraded/Failed) so freshly recovered nodes yield to fully healthy peers in
/// the same outer safety stratum.
fn is_runtime_soft_observation(
    health_pool: Option<&NodeHealthPool>,
    cid: &str,
    now: Instant,
) -> bool {
    let Some(entry) = health_pool.and_then(|pool| pool.get(cid)) else {
        return false;
    };
    entry.probation_remaining > 0
        || entry.backoff_stage > 0
        || entry.effective_penalty_score(now) > 1e-6
        || matches!(
            entry.last_health,
            Some(RuntimeDualHealth::Degraded | RuntimeDualHealth::Failed)
        )
}

fn candidate_runtime_ranking_tier(
    health_pool: Option<&NodeHealthPool>,
    cid: &str,
    now: Instant,
) -> u8 {
    let Some(h) = health_pool.and_then(|pool| pool.get(cid)) else {
        return 0;
    };
    if h.is_in_cooldown(now) {
        3
    } else if h.is_in_l1_stall_cooldown(now) {
        2
    } else if h.backoff_stage > 0 || h.last_health == Some(RuntimeDualHealth::Failed) {
        1
    } else {
        0
    }
}

/// Mirror `strategy_rank::l1_freshness_tier_for_group` for Tier-0 purity candidates so watchdog
/// re-sorting never inverts upstream L1 verification freshness (`0` = fresh <=24h positive L1
/// evidence, `1` = stale >24h positive L1 evidence, `2` = no positive L1 evidence).
fn candidate_l1_freshness_tier(snap: Option<&ProbeSnapshot>, purity_tier: u8) -> u8 {
    if purity_tier != 0 {
        return 0;
    }
    let Some(s) = snap else {
        return 2;
    };
    let has_positive_l1 = s.google_clean == Some(true)
        || s.unlocked_sites.get("gemini") == Some(&true)
        || s.is_gemini_web_sorry_captcha_only()
        || s.unlocked_sites.get("claude") == Some(&true)
        || s.unlocked_sites.get("chatgpt") == Some(&true);
    if !has_positive_l1 {
        return 2;
    }
    if commands::is_l1_green_stale_24h(Some(s)) {
        1
    } else {
        0
    }
}

/// Strictly monotone scalar mapping for the secondary 5% cross-subscription tie-breaker so
/// `ordered.sort_by` obeys a total order (100% strict weak ordering by construction):
/// - `same_sub == true`: `s`
/// - `same_sub == false`:
///   - `s > 0.95` => `s / 0.95`
///   - `-1.0 <= s <= 0.95` => `s + 0.05`
///   - `s < -1.0` => `s * 0.95`
pub(super) fn effective_tiebreak_score(s: f64, same_sub: bool) -> f64 {
    if same_sub {
        s
    } else if s > 0.95 {
        s / 0.95
    } else if s >= -1.0 {
        s + 0.05
    } else {
        s * 0.95
    }
}

fn has_recent_4h_runtime_storm(
    health_pool: Option<&NodeHealthPool>,
    cid: &str,
    now: Instant,
) -> bool {
    health_pool.and_then(|pool| pool.get(cid)).is_some_and(|entry| {
        entry.recent_storm_count(
            now,
            Duration::from_secs(SESSION_STORM_ESCALATION_WINDOW_SECS),
        ) > 0
    })
}

fn is_chain_candidate(cand: &ProxyNode, topology: &CompiledRoutingTopology) -> bool {
    cand.has_effective_chain_dialer()
        || matches!(
            topology.bindings.get(&cand.id),
            Some(
                CompiledDialerBinding::ChainNode { .. }
                    | CompiledDialerBinding::ChainGroup { .. }
            )
        )
}

fn is_demoted_chain_candidate(
    cand: &ProxyNode,
    topology: &CompiledRoutingTopology,
    chain_resilience: Option<&ChainFrontResilienceIndex>,
) -> bool {
    if !is_chain_candidate(cand, topology) {
        return false;
    }
    chain_resilience.map_or(true, |idx| idx.is_single_front_demoted(cand))
}

fn compute_outer_safety_stratum(
    cid: &str,
    rank_bucket: u8,
    cand: Option<&ProxyNode>,
    snap: Option<&ProbeSnapshot>,
    health_pool: Option<&NodeHealthPool>,
    now: Instant,
    is_fallback_member: bool,
) -> OuterSafetyStratum {
    let gate_stratum = if rank_bucket <= 1 { 0u8 } else { rank_bucket };
    let purity_tier = commands::google_purity_tier(snap);
    let hard_dirty = purity_tier >= 2;
    let web_captcha =
        purity_tier == 0 && snap.is_some_and(ProbeSnapshot::is_gemini_web_sorry_captcha_any);
    let udp_only = cand.is_some_and(ProxyNode::is_udp_only_transport);
    let runtime_instability =
        health_pool.map_or(0, |pool| pool.runtime_instability_tier(cid, now));
    let instability_tier = node_instability_tier(snap).max(runtime_instability);
    OuterSafetyStratum {
        gate_stratum,
        hard_dirty,
        is_fallback_member,
        purity_tier,
        web_captcha,
        udp_only,
        instability_tier,
    }
}

fn has_persisted_recent_instability(snap: Option<&ProbeSnapshot>) -> bool {
    snap.is_some_and(|s| {
        s.recent_instability_count > 0
            || s.recent_storm_count > 0
            || s.recent_6h_storm_count > 0
    })
}

fn has_recent_instability_or_observation(
    health_pool: Option<&NodeHealthPool>,
    cid: &str,
    snap: Option<&ProbeSnapshot>,
    now: Instant,
) -> bool {
    is_runtime_soft_observation(health_pool, cid, now)
        || has_recent_4h_runtime_storm(health_pool, cid, now)
        || has_persisted_recent_instability(snap)
}

#[allow(clippy::too_many_arguments)]
fn build_stratum_benchmarks<'a>(
    candidates: impl IntoIterator<Item = (&'a str, u8)>,
    active_identity: &ActiveEntryIdentity,
    diversify_provider: bool,
    node_by_id: &HashMap<&str, &ProxyNode>,
    snaps: &HashMap<String, ProbeSnapshot>,
    topology: &CompiledRoutingTopology,
    groups: &[MultiGroup],
    health_pool: Option<&NodeHealthPool>,
    now: Instant,
    now_utc: DateTime<Utc>,
    score_map: Option<&HashMap<String, f64>>,
    recent_failover_departures: Option<&HashSet<String>>,
    current_group: Option<&MultiGroup>,
    effective_fallback_split: bool,
    chain_resilience: Option<&ChainFrontResilienceIndex>,
) -> HashMap<OuterSafetyStratum, StratumBenchmark> {
    let mut benchmarks: HashMap<OuterSafetyStratum, StratumBenchmark> = HashMap::new();
    for (cid, rank_bucket) in candidates {
        let cand = node_by_id.get(cid).copied();
        if diversify_provider {
            if recent_failover_departures.is_some_and(|set| set.contains(cid)) {
                continue;
            }
            if let Some(node) = cand {
                let (_, cand_entry_domain) =
                    resolve_route_entry_identity(node, node_by_id, topology, groups);
                if evaluate_same_fault_domain(active_identity, node, &cand_entry_domain).0 {
                    continue;
                }
            }
        }
        let snap = snaps.get(cid);
        let is_fb = effective_fallback_split
            && current_group.is_some_and(|g| g.is_fallback_member(cid));
        let stratum =
            compute_outer_safety_stratum(cid, rank_bucket, cand, snap, health_pool, now, is_fb);
        let entry = benchmarks.entry(stratum).or_default();
        let recent_instability =
            has_recent_instability_or_observation(health_pool, cid, snap, now);
        let upload_tier = sustained_upload_tier_at(snap, now_utc);
        let healthy_benchmark_peer = !recent_instability && upload_tier < 2;
        if let Some(score) = score_map
            .and_then(|m| m.get(cid).copied())
            .filter(|v| v.is_finite() && *v > 0.0)
        {
            entry.best_score = Some(entry.best_score.map_or(score, |prev| prev.max(score)));
            if healthy_benchmark_peer {
                entry.best_healthy_score =
                    Some(entry.best_healthy_score.map_or(score, |prev| prev.max(score)));
            }
        }
        if healthy_benchmark_peer {
            if let Some(ping) = snap
                .filter(|s| s.ok)
                .and_then(|s| s.latency_ms)
                .filter(|v| v.is_finite() && *v > 0.0)
            {
                entry.best_healthy_ping_ms = Some(
                    entry
                        .best_healthy_ping_ms
                        .map_or(ping, |prev| prev.min(ping)),
                );
            }
        }
        let is_demoted_chain =
            cand.is_some_and(|n| is_demoted_chain_candidate(n, topology, chain_resilience));
        if !is_demoted_chain && !recent_instability && upload_tier == 0 {
            entry.has_tested_healthy_non_chain = true;
        }
    }
    benchmarks
}

#[allow(clippy::too_many_arguments)]
fn evaluate_diversify_demotion(
    cid: &str,
    cand: Option<&ProxyNode>,
    snap: Option<&ProbeSnapshot>,
    topology: &CompiledRoutingTopology,
    chain_resilience: Option<&ChainFrontResilienceIndex>,
    health_pool: Option<&NodeHealthPool>,
    now: Instant,
    now_utc: DateTime<Utc>,
    has_score_map: bool,
    cand_score: Option<f64>,
    stratum_bench: StratumBenchmark,
) -> Option<DiversifyDemotionReason> {
    if has_recent_instability_or_observation(health_pool, cid, snap, now) {
        return Some(DiversifyDemotionReason::RecentInstabilityOrObservation);
    }

    let is_chain =
        cand.is_some_and(|n| is_demoted_chain_candidate(n, topology, chain_resilience));
    let finite_score = cand_score.filter(|v| v.is_finite());
    let best_pos_score = stratum_bench
        .effective_best_score()
        .filter(|v| v.is_finite() && *v > 0.0);
    let latency_severely_worse = || -> bool {
        let Some(best_ping) = stratum_bench
            .best_healthy_ping_ms
            .filter(|v| v.is_finite() && *v > 0.0)
        else {
            return false;
        };
        let Some(cand_ping) = snap
            .and_then(|s| s.latency_ms)
            .filter(|v| v.is_finite() && *v > 0.0)
        else {
            return false;
        };
        cand_ping > best_ping * 2.5 + 80.0
    };

    if is_chain {
        let (builtin_upload_ok, up_mbps) = fresh_upload_observation_at(snap, now_utc);
        let (builtin_download_ok, down_mbps) = fresh_download_observation_at(snap, now_utc);
        let down_ok = match builtin_download_ok {
            Some(false) => false,
            _ => down_mbps.is_none_or(|d| d >= WATCHDOG_DIVERSIFY_CHAIN_MIN_DOWN_MBPS),
        };
        let throughput_ok = match builtin_upload_ok {
            Some(true) => {
                up_mbps.is_some_and(|u| u >= WATCHDOG_DIVERSIFY_CHAIN_MIN_UP_MBPS) && down_ok
            }
            Some(false) => false,
            None => {
                let sample_too_slow = up_mbps
                    .is_some_and(|u| u < WATCHDOG_DIVERSIFY_CHAIN_MIN_UP_MBPS)
                    || !down_ok;
                !sample_too_slow && !stratum_bench.has_tested_healthy_non_chain
            }
        };
        if !throughput_ok {
            return Some(DiversifyDemotionReason::ChainThroughputInsufficient);
        }
        if has_score_map && finite_score.is_none() {
            // Fail-closed across both positive and all-negative score strata: if a candidate's
            // formula yielded NaN/non-finite (or was omitted from score_map), never grant it a
            // diversify fast-pass over healthy finite-scored standbys.
            return Some(DiversifyDemotionReason::NonFiniteScore);
        }
        if let Some(best) = best_pos_score {
            if finite_score
                .is_some_and(|score| score + 1e-9 < best * WATCHDOG_DIVERSIFY_CHAIN_MIN_SCORE_RATIO)
            {
                return Some(DiversifyDemotionReason::ChainScoreTooLow);
            }
        } else if latency_severely_worse() {
            return Some(DiversifyDemotionReason::ChainScoreTooLow);
        }
    } else {
        if has_score_map && finite_score.is_none() {
            return Some(DiversifyDemotionReason::NonFiniteScore);
        }
        if let Some(best) = best_pos_score {
            if finite_score.is_some_and(|score| {
                score + 1e-9 < best * WATCHDOG_DIVERSIFY_NON_CHAIN_MIN_SCORE_RATIO
            }) {
                return Some(DiversifyDemotionReason::CrossSubScoreTooLow);
            }
        } else if latency_severely_worse() {
            return Some(DiversifyDemotionReason::CrossSubScoreTooLow);
        }
    }

    None
}

struct CandidatePriorityEvaluation {
    key: CandidatePriorityKey,
    base_provider_penalty: u8,
    entry_domain_known: bool,
    same_sub: bool,
    same_front_group: bool,
    entry_unknown: bool,
    demotion_reason: Option<DiversifyDemotionReason>,
}

#[allow(clippy::too_many_arguments)]
fn compute_candidate_priority_key_with_detail(
    cid: &str,
    rank_bucket: u8,
    active_identity: &ActiveEntryIdentity,
    node_by_id: &HashMap<&str, &ProxyNode>,
    snaps: &HashMap<String, ProbeSnapshot>,
    enabled_relays: &[PreAccelRelay],
    diversify_provider: bool,
    preaccel_active: bool,
    topology: &CompiledRoutingTopology,
    groups: &[MultiGroup],
    health_pool: Option<&NodeHealthPool>,
    now: Instant,
    now_utc: DateTime<Utc>,
    score_map: Option<&HashMap<String, f64>>,
    stratum_benchmarks: &HashMap<OuterSafetyStratum, StratumBenchmark>,
    recent_failover_departures: Option<&HashSet<String>>,
    current_group: Option<&MultiGroup>,
    effective_fallback_split: bool,
    chain_resilience: Option<&ChainFrontResilienceIndex>,
) -> CandidatePriorityEvaluation {
    let cand = node_by_id.get(cid).copied();
    let snap = snaps.get(cid);
    let is_fb = effective_fallback_split
        && current_group.is_some_and(|g| g.is_fallback_member(cid));
    let stratum =
        compute_outer_safety_stratum(cid, rank_bucket, cand, snap, health_pool, now, is_fb);
    let soft_observation = is_runtime_soft_observation(health_pool, cid, now);
    let recently_departed_soft = recent_failover_departures.is_some_and(|set| set.contains(cid));
    let upload_tier = sustained_upload_tier_at(snap, now_utc);
    let (cand_entry, cand_entry_domain) = cand
        .map(|node| resolve_route_entry_identity(node, node_by_id, topology, groups))
        .unwrap_or_else(|| (None, RouteEntryFaultDomain::default()));
    let both_domains_known =
        active_identity.entry_domain.domain_known && cand_entry_domain.domain_known;
    let entry_domain_known = both_domains_known;
    let has_effective_affinity = preaccel_active
        && cand_entry.is_some_and(|n| {
            n.preaccel_override != Some(false)
                && n.preaccel_eligible
                && !n.is_udp_only_transport()
                && !resolve_effective_affinity_relays(n, enabled_relays, None).is_empty()
        });
    let forced_bare_direct = preaccel_active
        && !has_effective_affinity
        && cand_entry.is_some_and(|node| {
            node.entry_direct_verified
                && node.preaccel_override != Some(true)
                && !matches!(
                    topology.bindings.get(&node.id),
                    Some(
                        CompiledDialerBinding::AffinityPreAccel(_)
                            | CompiledDialerBinding::GlobalPreAccel
                    )
                )
        });
    let mut same_front_group = false;
    let mut entry_unknown = false;
    let mut same_sub_flag = false;
    let base_provider_penalty: u8 = if !diversify_provider {
        0
    } else if let Some(n) = cand {
        let cand_sub = effective_provider_sub_id(&n.sub_id);
        let same_sub = (!active_identity.node_sub.is_empty()
            && ((!cand_sub.is_empty() && cand_sub == active_identity.node_sub.as_str())
                || cand_entry_domain
                    .entry_subs
                    .contains(active_identity.node_sub.as_str())))
            || (!cand_sub.is_empty()
                && active_identity.entry_domain.entry_subs.contains(cand_sub))
            || (!active_identity.entry_domain.entry_subs.is_empty()
                && !active_identity
                    .entry_domain
                    .entry_subs
                    .is_disjoint(&cand_entry_domain.entry_subs));
        same_sub_flag = same_sub;
        let (same_fault_domain, front_overlap) =
            evaluate_same_fault_domain(active_identity, n, &cand_entry_domain);
        same_front_group = front_overlap;
        entry_unknown = !both_domains_known;
        if same_fault_domain {
            2
        } else if entry_unknown {
            1
        } else {
            0
        }
    } else {
        entry_unknown = true;
        1
    };

    let mut demotion_reason = None;
    let provider_penalty = if !diversify_provider {
        0
    } else if base_provider_penalty == 2 {
        // Confirmed same physical fault domain (ranks AFTER healthy verified-independent
        // soft-demoted peers and AFTER 10m recently-departed independent peers, but BEFORE
        // genuinely unstable / NaN hard-demoted candidates).
        3
    } else {
        let cand_score = score_map.and_then(|m| m.get(cid).copied());
        let stratum_bench = stratum_benchmarks.get(&stratum).copied().unwrap_or_default();
        if let Some(reason) = evaluate_diversify_demotion(
            cid,
            cand,
            snap,
            topology,
            chain_resilience,
            health_pool,
            now,
            now_utc,
            score_map.is_some(),
            cand_score,
            stratum_bench,
        ) {
            demotion_reason = Some(reason);
            let hard_demotion = matches!(
                reason,
                DiversifyDemotionReason::RecentInstabilityOrObservation
                    | DiversifyDemotionReason::NonFiniteScore
            ) || !entry_domain_known;
            if hard_demotion { 4 } else { 2 }
        } else {
            base_provider_penalty
        }
    };
    let is_chained =
        cand.is_some_and(|n| is_demoted_chain_candidate(n, topology, chain_resilience));

    let provider_and_departure_tier =
        compute_provider_and_departure_tier(provider_penalty, recently_departed_soft);

    CandidatePriorityEvaluation {
        key: CandidatePriorityKey {
            gate_stratum: stratum.gate_stratum,
            hard_dirty: stratum.hard_dirty,
            is_fallback_member: stratum.is_fallback_member,
            purity_tier: stratum.purity_tier,
            web_captcha: stratum.web_captcha,
            udp_only: stratum.udp_only,
            instability_tier: stratum.instability_tier,
            soft_observation,
            recently_departed_soft,
            upload_tier,
            rank_bucket,
            forced_bare_direct,
            provider_and_departure_tier,
            provider_penalty,
            is_chained,
        },
        base_provider_penalty,
        entry_domain_known,
        same_sub: same_sub_flag,
        same_front_group,
        entry_unknown,
        demotion_reason,
    }
}

#[cfg_attr(not(test), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
pub(super) fn prioritize_with_topology(
    ranked_bucketed_ids: Vec<(String, u8)>,
    active_node: &ProxyNode,
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    enabled_relays: &[PreAccelRelay],
    trigger: WatchdogFailoverTrigger,
    preaccel_active: bool,
    max_candidates: usize,
    topology: &CompiledRoutingTopology,
    groups: &[MultiGroup],
) -> Vec<String> {
    prioritize_with_topology_and_pool(
        ranked_bucketed_ids,
        active_node,
        nodes,
        snaps,
        enabled_relays,
        trigger,
        preaccel_active,
        max_candidates,
        topology,
        groups,
        None,
        Instant::now(),
    )
}

#[cfg_attr(not(test), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
pub(super) fn prioritize_with_topology_and_pool(
    ranked_bucketed_ids: Vec<(String, u8)>,
    active_node: &ProxyNode,
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    enabled_relays: &[PreAccelRelay],
    trigger: WatchdogFailoverTrigger,
    preaccel_active: bool,
    max_candidates: usize,
    topology: &CompiledRoutingTopology,
    groups: &[MultiGroup],
    health_pool: Option<&NodeHealthPool>,
    now: Instant,
) -> Vec<String> {
    prioritize_with_topology_and_pool_and_scores(
        ranked_bucketed_ids,
        active_node,
        nodes,
        snaps,
        enabled_relays,
        trigger,
        preaccel_active,
        max_candidates,
        topology,
        groups,
        health_pool,
        now,
        None,
    )
}

#[cfg_attr(not(test), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
pub(super) fn prioritize_with_topology_and_pool_and_scores(
    ranked_bucketed_ids: Vec<(String, u8)>,
    active_node: &ProxyNode,
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    enabled_relays: &[PreAccelRelay],
    trigger: WatchdogFailoverTrigger,
    preaccel_active: bool,
    max_candidates: usize,
    topology: &CompiledRoutingTopology,
    groups: &[MultiGroup],
    health_pool: Option<&NodeHealthPool>,
    now: Instant,
    score_map: Option<&HashMap<String, f64>>,
) -> Vec<String> {
    prioritize_with_topology_and_pool_and_scores_and_departures(
        ranked_bucketed_ids,
        active_node,
        nodes,
        snaps,
        enabled_relays,
        trigger,
        preaccel_active,
        max_candidates,
        topology,
        groups,
        health_pool,
        now,
        score_map,
        None,
    )
}

#[cfg_attr(not(test), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
pub(super) fn prioritize_with_topology_and_pool_and_scores_and_departures(
    ranked_bucketed_ids: Vec<(String, u8)>,
    active_node: &ProxyNode,
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    enabled_relays: &[PreAccelRelay],
    trigger: WatchdogFailoverTrigger,
    preaccel_active: bool,
    max_candidates: usize,
    topology: &CompiledRoutingTopology,
    groups: &[MultiGroup],
    health_pool: Option<&NodeHealthPool>,
    now: Instant,
    score_map: Option<&HashMap<String, f64>>,
    recent_failover_departures: Option<&HashSet<String>>,
) -> Vec<String> {
    prioritize_with_topology_and_pool_and_scores_and_departures_and_group(
        ranked_bucketed_ids,
        active_node,
        nodes,
        snaps,
        enabled_relays,
        trigger,
        preaccel_active,
        max_candidates,
        topology,
        groups,
        health_pool,
        now,
        score_map,
        recent_failover_departures,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn prioritize_with_topology_and_pool_and_scores_and_departures_and_group(
    ranked_bucketed_ids: Vec<(String, u8)>,
    active_node: &ProxyNode,
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    enabled_relays: &[PreAccelRelay],
    trigger: WatchdogFailoverTrigger,
    preaccel_active: bool,
    max_candidates: usize,
    topology: &CompiledRoutingTopology,
    groups: &[MultiGroup],
    health_pool: Option<&NodeHealthPool>,
    now: Instant,
    score_map: Option<&HashMap<String, f64>>,
    recent_failover_departures: Option<&HashSet<String>>,
    current_group: Option<&MultiGroup>,
    subs: Option<&[SubscriptionRecord]>,
) -> Vec<String> {
    if max_candidates == 0 || ranked_bucketed_ids.is_empty() {
        return Vec::new();
    }
    let now_utc = Utc::now();
    let node_by_id: HashMap<&str, &ProxyNode> = nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let active_identity =
        ActiveEntryIdentity::from_node(active_node, &node_by_id, topology, groups);
    let diversify_provider = trigger_diversifies_provider(trigger);
    let chain_resilience = (!groups.is_empty()).then(|| {
        ChainFrontResilienceIndex::build_with_compiled_group_members(
            nodes,
            groups,
            subs,
            now_utc,
            Some(&topology.group_members),
        )
    });
    let effective_fallback_split = current_group.is_some_and(|g| {
        if g.fallback_member_node_ids.is_empty() {
            return false;
        }
        let mut pool_ids: HashSet<&str> = ranked_bucketed_ids
            .iter()
            .map(|(cid, _)| cid.as_str())
            .collect();
        pool_ids.insert(active_node.id.as_str());
        g.has_effective_fallback_split(&pool_ids)
    });
    let stratum_benchmarks = build_stratum_benchmarks(
        ranked_bucketed_ids
            .iter()
            .map(|(cid, bucket)| (cid.as_str(), *bucket)),
        &active_identity,
        diversify_provider,
        &node_by_id,
        snaps,
        topology,
        groups,
        health_pool,
        now,
        now_utc,
        score_map,
        recent_failover_departures,
        current_group,
        effective_fallback_split,
        chain_resilience.as_ref(),
    );

    struct RankedCandidate {
        id: String,
        orig_idx: usize,
        key: CandidatePriorityKey,
        runtime_tier: u8,
        l1_freshness_tier: u8,
        base_provider_penalty: u8,
        entry_domain_known: bool,
        same_sub: bool,
        demotion_reason: Option<DiversifyDemotionReason>,
        score: Option<f64>,
    }

    let mut ordered: Vec<RankedCandidate> = ranked_bucketed_ids
        .into_iter()
        .enumerate()
        .map(|(orig_idx, (cid, rank_bucket))| {
            let eval = compute_candidate_priority_key_with_detail(
                &cid,
                rank_bucket,
                &active_identity,
                &node_by_id,
                snaps,
                enabled_relays,
                diversify_provider,
                preaccel_active,
                topology,
                groups,
                health_pool,
                now,
                now_utc,
                score_map,
                &stratum_benchmarks,
                recent_failover_departures,
                current_group,
                effective_fallback_split,
                chain_resilience.as_ref(),
            );
            let runtime_tier = candidate_runtime_ranking_tier(health_pool, &cid, now);
            let l1_freshness_tier =
                candidate_l1_freshness_tier(snaps.get(&cid), eval.key.purity_tier);
            let score = score_map
                .and_then(|m| m.get(&cid).copied())
                .filter(|v| v.is_finite());
            RankedCandidate {
                id: cid,
                orig_idx,
                key: eval.key,
                runtime_tier,
                l1_freshness_tier,
                base_provider_penalty: eval.base_provider_penalty,
                entry_domain_known: eval.entry_domain_known,
                same_sub: eval.same_sub,
                demotion_reason: eval.demotion_reason,
                score,
            }
        })
        .collect();

    ordered.sort_by(|a, b| {
        a.key
            .cmp(&b.key)
            .then_with(|| a.runtime_tier.cmp(&b.runtime_tier))
            .then_with(|| a.l1_freshness_tier.cmp(&b.l1_freshness_tier))
            .then_with(|| {
                if !diversify_provider {
                    return a.orig_idx.cmp(&b.orig_idx);
                }
                if score_map.is_some() {
                    match (a.score, b.score) {
                        (Some(sa), Some(sb)) => {
                            return effective_tiebreak_score(sb, b.same_sub)
                                .total_cmp(&effective_tiebreak_score(sa, a.same_sub))
                                .then_with(|| a.same_sub.cmp(&b.same_sub))
                                .then_with(|| a.orig_idx.cmp(&b.orig_idx));
                        }
                        (Some(_), None) => return std::cmp::Ordering::Less,
                        (None, Some(_)) => return std::cmp::Ordering::Greater,
                        (None, None) => {}
                    }
                }
                a.same_sub
                    .cmp(&b.same_sub)
                    .then_with(|| a.orig_idx.cmp(&b.orig_idx))
            })
    });

    if ordered.len() > max_candidates && max_candidates >= 3 {
        let top_key = ordered[0].key;
        let top_runtime_tier = ordered[0].runtime_tier;
        let top_l1_freshness_tier = ordered[0].l1_freshness_tier;
        let top_stratum = top_key.outer_stratum();
        let anchor_slots = WATCHDOG_TOP_SCORE_ANCHOR_SLOTS.min(max_candidates - 1);

        let mut selected_indices: Vec<usize> = if score_map.is_some() {
            let mut stratum_top_indices: Vec<usize> = ordered
                .iter()
                .enumerate()
                .filter(|(_, item)| {
                    item.score.is_some()
                        && item.key.outer_stratum() == top_stratum
                        && !item.key.soft_observation
                        && !item.key.recently_departed_soft
                        && item.demotion_reason.is_none()
                        && item.key.provider_penalty < 4
                        && item.key.rank_bucket <= top_key.rank_bucket
                        && item.key.upload_tier <= top_key.upload_tier
                        && (!item.key.forced_bare_direct || top_key.forced_bare_direct)
                        && (!item.key.is_chained || top_key.is_chained)
                        && item.runtime_tier <= top_runtime_tier
                        && item.l1_freshness_tier <= top_l1_freshness_tier
                        && !has_recent_4h_runtime_storm(health_pool, &item.id, now)
                        && !has_persisted_recent_instability(snaps.get(&item.id))
                })
                .map(|(idx, _)| idx)
                .collect();

            stratum_top_indices.sort_by(|&a, &b| {
                let sa = ordered[a].score;
                let sb = ordered[b].score;
                match (sa, sb) {
                    (Some(va), Some(vb)) => vb.total_cmp(&va),
                    (Some(_), None) => std::cmp::Ordering::Less,
                    (None, Some(_)) => std::cmp::Ordering::Greater,
                    (None, None) => std::cmp::Ordering::Equal,
                }
                .then_with(|| ordered[a].key.cmp(&ordered[b].key))
                .then_with(|| ordered[a].orig_idx.cmp(&ordered[b].orig_idx))
            });
            stratum_top_indices.truncate(anchor_slots);

            let top_set: HashSet<usize> = stratum_top_indices.iter().copied().collect();
            let evicted_anchors: Vec<usize> = stratum_top_indices
                .into_iter()
                .filter(|&idx| idx >= max_candidates)
                .collect();

            if !evicted_anchors.is_empty() {
                let protected_prefix = max_candidates - anchor_slots;
                let replaceable_tail: Vec<usize> = (protected_prefix..max_candidates)
                    .rev()
                    .filter(|idx| !top_set.contains(idx))
                    .collect();
                let mut drop_indices: Vec<usize> = Vec::new();
                let mut promoted_anchors: Vec<usize> = Vec::new();
                for (&anchor_idx, &victim_idx) in
                    evicted_anchors.iter().zip(replaceable_tail.iter())
                {
                    let anchor_strictly_higher = match (
                        ordered[anchor_idx].score,
                        ordered[victim_idx].score,
                    ) {
                        (Some(va), Some(vb)) => va > vb + 1e-9,
                        (Some(_), None) => true,
                        _ => false,
                    };
                    if anchor_strictly_higher {
                        drop_indices.push(victim_idx);
                        promoted_anchors.push(anchor_idx);
                    }
                }
                if !promoted_anchors.is_empty() {
                    let drop_set: HashSet<usize> = drop_indices.into_iter().collect();

                    let mut kept: Vec<usize> = Vec::with_capacity(max_candidates);
                    for idx in 0..max_candidates {
                        if !drop_set.contains(&idx) {
                            kept.push(idx);
                        }
                    }
                    kept.extend(promoted_anchors);
                    kept
                } else {
                    (0..max_candidates).collect()
                }
            } else {
                (0..max_candidates).collect()
            }
        } else {
            (0..max_candidates).collect()
        };

        // Emergency independent-fault-domain floor seat: if all `max_candidates` shortlisted
        // entries still share the failing node's physical entry host / fault domain or lack a
        // verified independent entry domain, replace ONLY the trailing seat (leaving the first
        // `max_candidates - 1` seats untouched) with the best truncated candidate from a verified
        // independent fault domain in `top_stratum`.
        if diversify_provider
            && selected_indices.iter().all(|&idx| {
                ordered[idx].base_provider_penalty >= 2 || !ordered[idx].entry_domain_known
            })
        {
            let selected_set: HashSet<usize> = selected_indices.iter().copied().collect();
            let best_independent_idx = ordered
                .iter()
                .enumerate()
                .filter(|(idx, item)| {
                    !selected_set.contains(idx)
                        && item.key.outer_stratum() == top_stratum
                        && !item.key.soft_observation
                        && item.key.upload_tier < 2
                        && item.base_provider_penalty < 2
                        && item.entry_domain_known
                })
                .min_by(|&(a, item_a), &(b, item_b)| {
                    let instab_a = has_recent_4h_runtime_storm(health_pool, &item_a.id, now)
                        || has_persisted_recent_instability(snaps.get(&item_a.id));
                    let instab_b = has_recent_4h_runtime_storm(health_pool, &item_b.id, now)
                        || has_persisted_recent_instability(snaps.get(&item_b.id));
                    (
                        item_a.key.recently_departed_soft,
                        item_a.key.upload_tier,
                        item_a.key.rank_bucket,
                        item_a.key.forced_bare_direct,
                        instab_a,
                        item_a.base_provider_penalty,
                        item_a.key.provider_penalty,
                    )
                        .cmp(&(
                            item_b.key.recently_departed_soft,
                            item_b.key.upload_tier,
                            item_b.key.rank_bucket,
                            item_b.key.forced_bare_direct,
                            instab_b,
                            item_b.base_provider_penalty,
                            item_b.key.provider_penalty,
                        ))
                        .then_with(|| match (item_a.score, item_b.score) {
                            (Some(va), Some(vb)) => vb.total_cmp(&va),
                            (Some(_), None) => std::cmp::Ordering::Less,
                            (None, Some(_)) => std::cmp::Ordering::Greater,
                            (None, None) => std::cmp::Ordering::Equal,
                        })
                        .then_with(|| item_a.orig_idx.cmp(&item_b.orig_idx))
                        .then_with(|| a.cmp(&b))
                })
                .map(|(idx, _)| idx);

            if let Some(indep_idx) = best_independent_idx {
                if let Some(last) = selected_indices.last_mut() {
                    *last = indep_idx;
                }
            }
        }

        // In-group fallback lifeline anchor seat: when every shortlisted candidate is a primary
        // seat yet a compliant healthy fallback seat was truncated beyond `max_candidates`, reserve
        // one trailing seat for the best fallback candidate so a simultaneous primary outage never
        // starves fallback rescue. Protect any sole verified independent-fault-domain primary
        // (whether it ranked naturally at the tail OR was just promoted) by evicting a redundant
        // non-protected primary and appending the fallback seat at the tail so primaries always
        // precede fallback seats in probe order.
        if effective_fallback_split
            && selected_indices.len() >= 2
            && selected_indices
                .iter()
                .all(|&idx| !ordered[idx].key.is_fallback_member)
        {
            let selected_set: HashSet<usize> = selected_indices.iter().copied().collect();
            let best_fallback_idx = ordered
                .iter()
                .enumerate()
                .filter(|(idx, item)| {
                    !selected_set.contains(idx)
                        && item.key.is_fallback_member
                        && item.key.gate_stratum == 0
                        && !item.key.hard_dirty
                        && !item.key.soft_observation
                        && item.key.upload_tier < 2
                })
                .min_by(|&(a, item_a), &(b, item_b)| {
                    let indep_a = !(diversify_provider
                        && item_a.base_provider_penalty < 2
                        && item_a.entry_domain_known);
                    let indep_b = !(diversify_provider
                        && item_b.base_provider_penalty < 2
                        && item_b.entry_domain_known);
                    (
                        indep_a,
                        item_a.key.recently_departed_soft,
                        item_a.key.purity_tier,
                        item_a.key.udp_only,
                        item_a.key.instability_tier,
                        item_a.key.upload_tier,
                        item_a.key.rank_bucket,
                    )
                        .cmp(&(
                            indep_b,
                            item_b.key.recently_departed_soft,
                            item_b.key.purity_tier,
                            item_b.key.udp_only,
                            item_b.key.instability_tier,
                            item_b.key.upload_tier,
                            item_b.key.rank_bucket,
                        ))
                        .then_with(|| match (item_a.score, item_b.score) {
                            (Some(va), Some(vb)) => vb.total_cmp(&va),
                            (Some(_), None) => std::cmp::Ordering::Less,
                            (None, Some(_)) => std::cmp::Ordering::Greater,
                            (None, None) => std::cmp::Ordering::Equal,
                        })
                        .then_with(|| item_a.orig_idx.cmp(&item_b.orig_idx))
                        .then_with(|| a.cmp(&b))
                })
                .map(|(idx, _)| idx);

            if let Some(fb_idx) = best_fallback_idx {
                let indep_positions: Vec<usize> = selected_indices
                    .iter()
                    .enumerate()
                    .filter(|&(_, &idx)| {
                        diversify_provider
                            && ordered[idx].base_provider_penalty < 2
                            && ordered[idx].entry_domain_known
                    })
                    .map(|(pos, _)| pos)
                    .collect();
                let protected_indep_pos = if indep_positions.len() == 1 {
                    Some(indep_positions[0])
                } else {
                    None
                };
                // Prefer evicting the trailing non-protected primary after slot #0 (first prefer
                // same-fault-domain duplicates, then any non-protected non-#0 primary), and append
                // `fb_idx` at the tail so all kept primaries precede the fallback lifeline seat.
                let evict_pos = (1..selected_indices.len())
                    .rev()
                    .find(|&pos| {
                        Some(pos) != protected_indep_pos
                            && (ordered[selected_indices[pos]].base_provider_penalty >= 2
                                || !ordered[selected_indices[pos]].entry_domain_known)
                    })
                    .or_else(|| {
                        (1..selected_indices.len())
                            .rev()
                            .find(|&pos| Some(pos) != protected_indep_pos)
                    });
                if let Some(pos) = evict_pos {
                    selected_indices.remove(pos);
                    selected_indices.push(fb_idx);
                }
            }
        }

        return selected_indices
            .into_iter()
            .map(|idx| ordered[idx].id.clone())
            .collect();
    }

    // For `max_candidates == 2` with truncation: keep the #1 primary intact and reserve slot #2
    // for the best compliant truncated fallback seat when both slots would otherwise be primaries.
    if ordered.len() > max_candidates && max_candidates == 2 && effective_fallback_split {
        let mut selected_indices: Vec<usize> = vec![0, 1];
        if selected_indices
            .iter()
            .all(|&idx| !ordered[idx].key.is_fallback_member)
        {
            if let Some((fb_idx, _)) = ordered.iter().enumerate().skip(2).find(|(_, item)| {
                item.key.is_fallback_member
                    && item.key.gate_stratum == 0
                    && !item.key.hard_dirty
                    && !item.key.soft_observation
                    && item.key.upload_tier < 2
            }) {
                selected_indices[1] = fb_idx;
            }
        }
        return selected_indices
            .into_iter()
            .map(|idx| ordered[idx].id.clone())
            .collect();
    }

    ordered
        .into_iter()
        .take(max_candidates)
        .map(|item| item.id)
        .collect()
}

/// Backward-compatible wrapper delegating to [`prioritize_watchdog_failover_candidates_with_relays`]
/// with an empty relay slice when no per-host affinity relays are active.
#[cfg_attr(not(test), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
pub(super) fn prioritize_watchdog_failover_candidates(
    ranked_bucketed_ids: Vec<(String, u8)>,
    active_node: &ProxyNode,
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    trigger: WatchdogFailoverTrigger,
    preaccel_active: bool,
    max_candidates: usize,
) -> Vec<String> {
    prioritize_watchdog_failover_candidates_with_relays(
        ranked_bucketed_ids,
        active_node,
        nodes,
        snaps,
        &[],
        trigger,
        preaccel_active,
        max_candidates,
    )
}

/// Optional prioritization context passed by the watchdog runner so `skipped_unprobed`
/// candidate traces explain the exact primary ordering dimension from `prioritize_with_topology`
/// without misattributing `SustainedDegraded`, `forced_bare_direct`, `rank_bucket`, or
/// unavailable/out-of-top-N members.
pub(super) struct WatchdogTraceContext<'a> {
    pub trigger: WatchdogFailoverTrigger,
    pub preaccel_active: bool,
    pub enabled_relays: &'a [PreAccelRelay],
    pub topology: &'a CompiledRoutingTopology,
    pub groups: &'a [MultiGroup],
    pub effective_node_ids: &'a HashSet<String>,
    pub ranked_buckets: &'a HashMap<String, u8>,
    pub shortlisted_candidate_ids: &'a HashSet<String>,
    pub recent_failover_departures: Option<&'a HashSet<String>>,
}

/// Build per-candidate decision traces across every enabled member in `group`, recording why each
/// candidate was selected, passed/degraded/failed live probing, or skipped due to cooldown,
/// recent switch-out anti-ping-pong protection, hard gates, or lower rank.
#[cfg_attr(not(test), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
pub(super) fn build_watchdog_candidate_traces(
    group: &MultiGroup,
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    health_pool: &NodeHealthPool,
    now: Instant,
    active_node_id: &str,
    recently_switched_out: &HashSet<String>,
    probed_results: &[((String, String), DualProbeHealth)],
    rejected_dirty_ids: Option<&HashSet<String>>,
    selected_node_id: Option<&str>,
) -> Vec<WatchdogCandidateTrace> {
    build_watchdog_candidate_traces_with_context(
        group,
        nodes,
        snaps,
        health_pool,
        now,
        active_node_id,
        recently_switched_out,
        probed_results,
        rejected_dirty_ids,
        selected_node_id,
        None,
    )
}

#[cfg_attr(not(test), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
pub(super) fn build_watchdog_candidate_traces_with_context(
    group: &MultiGroup,
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    health_pool: &NodeHealthPool,
    now: Instant,
    active_node_id: &str,
    recently_switched_out: &HashSet<String>,
    probed_results: &[((String, String), DualProbeHealth)],
    rejected_dirty_ids: Option<&HashSet<String>>,
    selected_node_id: Option<&str>,
    ctx: Option<&WatchdogTraceContext<'_>>,
) -> Vec<WatchdogCandidateTrace> {
    build_watchdog_candidate_traces_with_context_and_subs(
        group,
        nodes,
        snaps,
        health_pool,
        now,
        active_node_id,
        recently_switched_out,
        probed_results,
        rejected_dirty_ids,
        selected_node_id,
        ctx,
        None,
        None,
        Utc::now(),
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_watchdog_candidate_traces_with_context_and_subs(
    group: &MultiGroup,
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    health_pool: &NodeHealthPool,
    now: Instant,
    active_node_id: &str,
    recently_switched_out: &HashSet<String>,
    probed_results: &[((String, String), DualProbeHealth)],
    rejected_dirty_ids: Option<&HashSet<String>>,
    selected_node_id: Option<&str>,
    ctx: Option<&WatchdogTraceContext<'_>>,
    subs: Option<&[SubscriptionRecord]>,
    all_nodes: Option<&[ProxyNode]>,
    now_utc: DateTime<Utc>,
) -> Vec<WatchdogCandidateTrace> {
    let member_ids = collect_enabled_group_member_ids(group, nodes);
    let eval_report = evaluate_group_candidates_with_runtime_and_subs_and_groups(
        group,
        nodes,
        snaps,
        Some(health_pool),
        now,
        subs,
        all_nodes,
        ctx.map(|c| c.groups),
        now_utc,
    )
    .ok();

    let mut score_map: HashMap<&str, (Option<f64>, bool, Vec<String>)> = HashMap::new();
    let mut numeric_scores: HashMap<String, f64> = HashMap::new();
    if let Some(ref rep) = eval_report {
        for c in rep.gate_passed.iter().chain(rep.gate_rejected.iter()) {
            if c.score.is_finite() {
                numeric_scores.insert(c.node_id.clone(), c.score);
            }
            score_map.insert(
                c.node_id.as_str(),
                (
                    c.score.is_finite().then_some(c.score),
                    c.passed_hard_gates,
                    c.failed_hard_gates.clone(),
                ),
            );
        }
    }

    let probed_map: HashMap<&str, DualProbeHealth> = probed_results
        .iter()
        .map(|((id, _), h)| (id.as_str(), *h))
        .collect();

    let topology_for_names = ctx.map(|c| c.topology);
    let mut traces = Vec::with_capacity(member_ids.len());
    for mid in member_ids {
        let node_name = disambiguate_node_display_name(&mid, nodes, topology_for_names);
        let (score, passed_gates, failed_gates) = score_map
            .get(mid.as_str())
            .cloned()
            .unwrap_or((None, true, Vec::new()));

        if mid == active_node_id {
            traces.push(WatchdogCandidateTrace {
                node_id: mid,
                node_name,
                status: "active_current".to_string(),
                score,
                latency_ms: health_pool.live_latency_ms(active_node_id),
                reason: "触发切换的原当前节点".to_string(),
            });
            continue;
        }

        if rejected_dirty_ids.is_some_and(|set| set.contains(&mid)) {
            traces.push(WatchdogCandidateTrace {
                node_id: mid.clone(),
                node_name,
                status: "rejected_account_risk".to_string(),
                score,
                latency_ms: health_pool.live_latency_ms(&mid),
                reason: "切入前 AI 保号验净检出送中/风控风险，已拦截并跳过该候选".to_string(),
            });
            continue;
        }

        if let Some(&cand_health) = probed_map.get(mid.as_str()) {
            let is_selected = selected_node_id == Some(mid.as_str());
            let (status, latency_ms, reason) = match cand_health {
                DualProbeHealth::FullHealthy(ms) => (
                    if is_selected { "selected" } else { "probed_passed" },
                    Some(ms as f64),
                    if is_selected {
                        format!("双源实测通过（{ms} ms），已选为切换目标")
                    } else {
                        format!("双源实测通过（{ms} ms）")
                    },
                ),
                DualProbeHealth::Degraded {
                    passed_delay_ms,
                    failed_source,
                } => (
                    if is_selected {
                        "selected_degraded_fallback"
                    } else {
                        "probed_degraded"
                    },
                    Some(passed_delay_ms as f64),
                    if is_selected {
                        format!(
                            "无双源全绿备用，仅 {failed_source} 单侧超时（{passed_delay_ms} ms），作为全挂兜底切换目标"
                        )
                    } else {
                        format!("单源半残（{failed_source} 超时，另一侧 {passed_delay_ms} ms），未达到双源全绿标准")
                    },
                ),
                DualProbeHealth::TotalFailure => (
                    "probed_failed",
                    None,
                    if health_pool
                        .get(&mid)
                        .is_some_and(|entry| entry.is_in_cooldown(now))
                    {
                        "实测双源探测均失败，已记入退避冷却".to_string()
                    } else {
                        "实测双源探测均失败（暂未归责冷却）".to_string()
                    },
                ),
            };
            traces.push(WatchdogCandidateTrace {
                node_id: mid,
                node_name,
                status: status.to_string(),
                score,
                latency_ms,
                reason,
            });
            continue;
        }

        let live_latency = health_pool.live_latency_ms(&mid);

        if recently_switched_out.contains(&mid) {
            traces.push(WatchdogCandidateTrace {
                node_id: mid,
                node_name,
                status: "skipped_recently_switched_out".to_string(),
                score,
                latency_ms: live_latency,
                reason: "刚切出的旧节点处于冷却防乒乓保护窗内，本次跳过切回".to_string(),
            });
            continue;
        }

        if let Some(entry) = health_pool.get(&mid) {
            if entry.is_in_cooldown(now) || entry.is_in_l1_stall_cooldown(now) {
                traces.push(WatchdogCandidateTrace {
                    node_id: mid,
                    node_name,
                    status: "skipped_cooldown".to_string(),
                    score,
                    latency_ms: None,
                    reason: entry.reason_zh(now),
                });
                continue;
            }
        }

        if let Some(trace_ctx) = ctx {
            if !trace_ctx.effective_node_ids.contains(&mid) {
                traces.push(WatchdogCandidateTrace {
                    node_id: mid,
                    node_name,
                    status: "skipped_unavailable".to_string(),
                    score,
                    latency_ms: live_latency,
                    reason: "所属订阅已耗尽/到期或链式前置不可用，本轮自动避让".to_string(),
                });
                continue;
            }
            if !super::route_guard::usable(trace_ctx.topology, &mid) {
                traces.push(WatchdogCandidateTrace {
                    node_id: mid,
                    node_name,
                    status: "skipped_unavailable".to_string(),
                    score,
                    latency_ms: live_latency,
                    reason: "节点未在当前编译拓扑中生效或链式上游未解析，本轮跳过".to_string(),
                });
                continue;
            }
        }

        if !passed_gates {
            let gate_desc = if failed_gates.is_empty() {
                "未通过硬门槛约束".to_string()
            } else {
                format!("未通过硬门槛：{}", failed_gates.join("；"))
            };
            traces.push(WatchdogCandidateTrace {
                node_id: mid,
                node_name,
                status: "skipped_hard_gate".to_string(),
                score,
                latency_ms: live_latency,
                reason: gate_desc,
            });
            continue;
        }

        let unprobed_reason = if let Some(trace_ctx) = ctx {
            if !trace_ctx.shortlisted_candidate_ids.contains(&mid) {
                format!("顺位超出本轮探活上限（前 {} 名）", WATCHDOG_MAX_FAILOVER_CANDIDATES)
            } else if let Some(sel_id) = selected_node_id {
                explain_skipped_unprobed_reason(
                    group,
                    &mid,
                    sel_id,
                    active_node_id,
                    nodes,
                    snaps,
                    health_pool,
                    now,
                    trace_ctx,
                    (!numeric_scores.is_empty()).then_some(&numeric_scores),
                    subs,
                )
            } else {
                format!("顺位超出本轮探活上限（前 {} 名）", WATCHDOG_MAX_FAILOVER_CANDIDATES)
            }
        } else if selected_node_id.is_some() {
            "顺位靠后，更高顺位备用已实测通过".to_string()
        } else {
            format!("顺位超出本轮探活上限（前 {} 名）", WATCHDOG_MAX_FAILOVER_CANDIDATES)
        };

        traces.push(WatchdogCandidateTrace {
            node_id: mid,
            node_name,
            status: "skipped_unprobed".to_string(),
            score,
            latency_ms: live_latency,
            reason: unprobed_reason,
        });
    }

    traces
}

#[allow(clippy::too_many_arguments)]
fn explain_skipped_unprobed_reason(
    group: &MultiGroup,
    cand_id: &str,
    selected_id: &str,
    active_node_id: &str,
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    health_pool: &NodeHealthPool,
    now: Instant,
    ctx: &WatchdogTraceContext<'_>,
    score_map: Option<&HashMap<String, f64>>,
    subs: Option<&[SubscriptionRecord]>,
) -> String {
    let node_by_id: HashMap<&str, &ProxyNode> = nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let Some(active_node) = node_by_id.get(active_node_id).copied() else {
        return "顺位靠后，更高顺位备用已实测通过".to_string();
    };
    let Some(&cand_bucket) = ctx.ranked_buckets.get(cand_id) else {
        return "顺位靠后，更高顺位备用已实测通过".to_string();
    };
    let Some(&sel_bucket) = ctx.ranked_buckets.get(selected_id) else {
        return "顺位靠后，更高顺位备用已实测通过".to_string();
    };
    let now_utc = Utc::now();
    let active_identity =
        ActiveEntryIdentity::from_node(active_node, &node_by_id, ctx.topology, ctx.groups);
    let diversify = trigger_diversifies_provider(ctx.trigger);
    let chain_resilience = (!ctx.groups.is_empty()).then(|| {
        ChainFrontResilienceIndex::build_with_compiled_group_members(
            nodes,
            ctx.groups,
            subs,
            now_utc,
            Some(&ctx.topology.group_members),
        )
    });
    let effective_fallback_split = {
        let mut pool_ids: HashSet<&str> = ctx.ranked_buckets.keys().map(String::as_str).collect();
        pool_ids.insert(active_node_id);
        group.has_effective_fallback_split(&pool_ids)
    };
    let stratum_benchmarks = build_stratum_benchmarks(
        ctx.ranked_buckets
            .iter()
            .filter(|(id, _)| {
                id.as_str() != active_node_id
                    && ctx.effective_node_ids.contains(id.as_str())
                    && super::route_guard::usable(ctx.topology, id.as_str())
            })
            .map(|(id, &bucket)| (id.as_str(), bucket)),
        &active_identity,
        diversify,
        &node_by_id,
        snaps,
        ctx.topology,
        ctx.groups,
        Some(health_pool),
        now,
        now_utc,
        score_map,
        ctx.recent_failover_departures,
        Some(group),
        effective_fallback_split,
        chain_resilience.as_ref(),
    );
    let cand_eval = compute_candidate_priority_key_with_detail(
        cand_id,
        cand_bucket,
        &active_identity,
        &node_by_id,
        snaps,
        ctx.enabled_relays,
        diversify,
        ctx.preaccel_active,
        ctx.topology,
        ctx.groups,
        Some(health_pool),
        now,
        now_utc,
        score_map,
        &stratum_benchmarks,
        ctx.recent_failover_departures,
        Some(group),
        effective_fallback_split,
        chain_resilience.as_ref(),
    );
    let sel_eval = compute_candidate_priority_key_with_detail(
        selected_id,
        sel_bucket,
        &active_identity,
        &node_by_id,
        snaps,
        ctx.enabled_relays,
        diversify,
        ctx.preaccel_active,
        ctx.topology,
        ctx.groups,
        Some(health_pool),
        now,
        now_utc,
        score_map,
        &stratum_benchmarks,
        ctx.recent_failover_departures,
        Some(group),
        effective_fallback_split,
        chain_resilience.as_ref(),
    );
    let cand_key = cand_eval.key;
    let cand_demotion = cand_eval.demotion_reason;
    let sel_key = sel_eval.key;

    if cand_key.gate_stratum != sel_key.gate_stratum {
        return if cand_key.gate_stratum > sel_key.gate_stratum {
            "顺位靠后（健康/门槛层级低于已选目标），更高顺位备用已实测通过".to_string()
        } else {
            "顺位靠后，更高顺位备用已实测通过".to_string()
        };
    }
    if cand_key.hard_dirty != sel_key.hard_dirty {
        return if cand_key.hard_dirty {
            "顺位靠后（当前存在硬风控/送中风险），更高顺位备用已实测通过".to_string()
        } else {
            "顺位靠后，更高顺位备用已实测通过".to_string()
        };
    }
    if cand_key.is_fallback_member != sel_key.is_fallback_member {
        return if cand_key.is_fallback_member {
            "属于组内保底席（仅主力席均不可用时兜底），主力席已实测通过".to_string()
        } else {
            "顺位靠后，更高顺位备用已实测通过".to_string()
        };
    }
    if cand_key.purity_tier != sel_key.purity_tier {
        return if cand_key.purity_tier > sel_key.purity_tier {
            "顺位靠后（AI/Google 纯净度档位低于已选目标），更高顺位备用已实测通过".to_string()
        } else {
            "顺位靠后，更高顺位备用已实测通过".to_string()
        };
    }
    if cand_key.web_captcha != sel_key.web_captcha {
        return if cand_key.web_captcha {
            "顺位靠后（Gemini 网页端存在风控验证码提示，纯净度细档低于已选目标），更高顺位备用已实测通过"
                .to_string()
        } else {
            "顺位靠后，更高顺位备用已实测通过".to_string()
        };
    }
    if cand_key.udp_only != sel_key.udp_only {
        return if cand_key.udp_only {
            "顺位靠后（纯 UDP 协议优先级低于已选目标），更高顺位备用已实测通过".to_string()
        } else {
            "顺位靠后，更高顺位备用已实测通过".to_string()
        };
    }
    if cand_key.instability_tier != sel_key.instability_tier {
        return if cand_key.instability_tier > sel_key.instability_tier {
            if health_pool.runtime_instability_tier(cand_id, now) > 0
                && node_instability_tier(snaps.get(cand_id)) == 0
            {
                "顺位靠后（近 2h 内存在运行期断流风暴降档，稳定档位低于已选目标），更高顺位备用已实测通过"
                    .to_string()
            } else {
                "顺位靠后（24h 内存在断流或失稳记录，稳定档位低于已选目标），更高顺位备用已实测通过"
                    .to_string()
            }
        } else {
            "顺位靠后，更高顺位备用已实测通过".to_string()
        };
    }
    if cand_key.soft_observation != sel_key.soft_observation {
        return if cand_key.soft_observation {
            if let Some(entry) = health_pool.get(cand_id) {
                if entry.probation_remaining > 0 {
                    "顺位靠后（刚复绿处于恢复观察期，暂排在健康满血节点之后），更高顺位备用已实测通过"
                        .to_string()
                } else if matches!(entry.last_health, Some(RuntimeDualHealth::Degraded)) {
                    "顺位靠后（运行期处于双源半残降权态，暂排在健康满血节点之后），更高顺位备用已实测通过"
                        .to_string()
                } else {
                    "顺位靠后（运行期尚有恢复观察/残余降权罚分，暂排在健康满血节点之后），更高顺位备用已实测通过"
                        .to_string()
                }
            } else {
                "顺位靠后（运行期处于软观察降权态，暂排在健康满血节点之后），更高顺位备用已实测通过"
                    .to_string()
            }
        } else {
            "顺位靠后，更高顺位备用已实测通过".to_string()
        };
    }
    if cand_key.recently_departed_soft != sel_key.recently_departed_soft {
        return if cand_key.recently_departed_soft {
            "顺位靠后（10 分钟内刚因故障/断流切离，暂软避让排在稳定备用之后），更高顺位备用已实测通过"
                .to_string()
        } else {
            "顺位靠后，更高顺位备用已实测通过".to_string()
        };
    }
    if cand_key.upload_tier != sel_key.upload_tier {
        return if cand_key.upload_tier > sel_key.upload_tier {
            "顺位靠后（持续上传测速档位低于已选目标），更高顺位备用已实测通过".to_string()
        } else {
            "顺位靠后，更高顺位备用已实测通过".to_string()
        };
    }
    if cand_key.rank_bucket != sel_key.rank_bucket {
        return if cand_key.rank_bucket > sel_key.rank_bucket {
            "顺位靠后（实时健康池优先档位低于已选目标），更高顺位备用已实测通过".to_string()
        } else {
            "顺位靠后，更高顺位备用已实测通过".to_string()
        };
    }
    if cand_key.forced_bare_direct != sel_key.forced_bare_direct {
        return if cand_key.forced_bare_direct {
            "顺位靠后（已开启国内提速，裸直连入口优先级低于加速/亲和目标），更高顺位备用已实测通过"
                .to_string()
        } else {
            "顺位靠后，更高顺位备用已实测通过".to_string()
        };
    }
    if cand_key.provider_and_departure_tier != sel_key.provider_and_departure_tier {
        if cand_key.provider_and_departure_tier < sel_key.provider_and_departure_tier {
            return "顺位靠后，更高顺位备用已实测通过".to_string();
        }
        if cand_key.recently_departed_soft
            && !sel_key.recently_departed_soft
            && (cand_key.provider_penalty <= 2 || cand_key.provider_penalty == sel_key.provider_penalty)
        {
            return "顺位靠后（10 分钟内刚因故障/断流切离，暂软避让排在稳定备用之后），更高顺位备用已实测通过"
                .to_string();
        }
    }
    let guard_label = match ctx.trigger {
        WatchdogFailoverTrigger::RepeatedSessionStorm { .. } => "风暴避险",
        WatchdogFailoverTrigger::SilentDropStorm { .. } => "静默断流避险",
        WatchdogFailoverTrigger::L1StallBlackhole => "黑洞避险",
        WatchdogFailoverTrigger::ChronicDialDrip { .. } => "慢性掉线避险",
        _ => "故障避险",
    };
    if diversify && cand_key.provider_penalty != sel_key.provider_penalty {
        if cand_key.provider_penalty > sel_key.provider_penalty {
            if cand_key.provider_penalty == 2 || cand_key.provider_penalty >= 4 {
                return match cand_demotion {
                    Some(DiversifyDemotionReason::ChainScoreTooLow) => format!(
                        "顺位靠后（链式节点综合分显著低于同安全层最高分，{guard_label}降权不插队），更高顺位备用已实测通过"
                    ),
                    Some(DiversifyDemotionReason::ChainThroughputInsufficient) => format!(
                        "顺位靠后（链式节点未满足高吞吐上传/下载实测门槛，{guard_label}降权不插队），更高顺位备用已实测通过"
                    ),
                    Some(DiversifyDemotionReason::CrossSubScoreTooLow) => format!(
                        "顺位靠后（非同主机备选综合分显著低于同安全层最高分，{guard_label}降权不插队），更高顺位备用已实测通过"
                    ),
                    Some(DiversifyDemotionReason::NonFiniteScore) => format!(
                        "顺位靠后（非同主机备选综合分无效或缺失，{guard_label}降权不插队），更高顺位备用已实测通过"
                    ),
                    Some(DiversifyDemotionReason::RecentInstabilityOrObservation) => format!(
                        "顺位靠后（近期存在失稳/断流或观察态记录，{guard_label}降权不插队），更高顺位备用已实测通过"
                    ),
                    None => format!(
                        "顺位靠后（未满足{guard_label}优先插队门槛，已降权保兜底），更高顺位备用已实测通过"
                    ),
                };
            }
            if cand_key.provider_penalty == 3 {
                if cand_eval.same_front_group {
                    return format!(
                        "顺位靠后（与故障原节点同前置组故障域，{guard_label}优先实测了异域备用且已通过）"
                    );
                }
                return format!(
                    "顺位靠后（与故障原节点同入口主机，{guard_label}优先实测了异域备用且已通过）"
                );
            }
            if cand_eval.entry_unknown {
                return format!(
                    "顺位靠后（前置入口未知未获异源优先奖励，{guard_label}优先实测了确认异域备用且已通过）"
                );
            }
            return format!(
                "顺位靠后（同故障域/未获异域快通，{guard_label}优先实测了异域备用且已通过）"
            );
        } else {
            return "顺位靠后，更高顺位备用已实测通过".to_string();
        }
    }
    if cand_key.is_chained != sel_key.is_chained {
        return if cand_key.is_chained {
            "顺位靠后（链式落地节点仅作末位兜底，优先实测了同层直连/单跳备用且已通过）".to_string()
        } else {
            "顺位靠后，更高顺位备用已实测通过".to_string()
        };
    }
    let cand_runtime_tier = candidate_runtime_ranking_tier(Some(health_pool), cand_id, now);
    let sel_runtime_tier = candidate_runtime_ranking_tier(Some(health_pool), selected_id, now);
    if cand_runtime_tier != sel_runtime_tier {
        return if cand_runtime_tier > sel_runtime_tier {
            "顺位靠后（运行期处于冷却/退避分层，低于已选目标），更高顺位备用已实测通过"
                .to_string()
        } else {
            "顺位靠后，更高顺位备用已实测通过".to_string()
        };
    }
    let cand_l1_freshness = candidate_l1_freshness_tier(snaps.get(cand_id), cand_key.purity_tier);
    let sel_l1_freshness = candidate_l1_freshness_tier(snaps.get(selected_id), sel_key.purity_tier);
    if cand_l1_freshness != sel_l1_freshness {
        return if cand_l1_freshness > sel_l1_freshness {
            "顺位靠后（AI/Google 验净 L1 证据新鲜度低于已选目标），更高顺位备用已实测通过"
                .to_string()
        } else {
            "顺位靠后，更高顺位备用已实测通过".to_string()
        };
    }
    if diversify && cand_eval.same_sub && !sel_eval.same_sub {
        let cand_score = score_map
            .and_then(|m| m.get(cand_id).copied())
            .filter(|v| v.is_finite());
        let sel_score = score_map
            .and_then(|m| m.get(selected_id).copied())
            .filter(|v| v.is_finite());
        match (cand_score, sel_score) {
            (Some(sc), Some(ss)) => {
                if sc >= ss
                    && effective_tiebreak_score(ss, false) >= effective_tiebreak_score(sc, true)
                {
                    return format!(
                        "顺位靠后（与故障原节点同订阅且分差在 5% 内，{guard_label}次级优先实测了跨订阅备用且已通过）"
                    );
                }
            }
            (None, None) => {
                return format!(
                    "顺位靠后（与故障原节点同订阅且无策略分区分，{guard_label}次级优先实测了跨订阅备用且已通过）"
                );
            }
            _ => {}
        }
    }
    "顺位靠后，更高顺位备用已实测通过".to_string()
}

#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn build_watchdog_cooldown_entries(
    health_pool: &NodeHealthPool,
    nodes: &[ProxyNode],
    now: Instant,
) -> Vec<WatchdogCooldownNodeEntry> {
    build_watchdog_cooldown_entries_with_topology(health_pool, nodes, None, now)
}

pub(super) fn build_watchdog_cooldown_entries_with_topology(
    health_pool: &NodeHealthPool,
    nodes: &[ProxyNode],
    topology: Option<&CompiledRoutingTopology>,
    now: Instant,
) -> Vec<WatchdogCooldownNodeEntry> {
    let hints = health_pool.build_hints_snapshot(now);
    let mut entries: Vec<WatchdogCooldownNodeEntry> = hints
        .into_iter()
        .filter(|(_, h)| h.status != "healthy" || h.cooldown_remaining_sec > 0)
        .map(|(node_id, h)| {
            let node_name = disambiguate_node_display_name(&node_id, nodes, topology);
            WatchdogCooldownNodeEntry {
                node_id,
                node_name,
                stage: h.stage,
                cooldown_remaining_sec: h.cooldown_remaining_sec,
                reason: h.reason,
            }
        })
        .collect();
    entries.sort_by(|a, b| {
        b.cooldown_remaining_sec
            .cmp(&a.cooldown_remaining_sec)
            .then_with(|| a.node_id.cmp(&b.node_id))
    });
    entries
}

pub(super) fn build_watchdog_backoff_entries(
    failed_group_backoff_until: &HashMap<String, Instant>,
    groups: &[MultiGroup],
    consecutive_fail_counts: &HashMap<String, u32>,
    now: Instant,
    now_utc: chrono::DateTime<chrono::Utc>,
) -> Vec<WatchdogGroupBackoffEntry> {
    let mut out = Vec::new();
    for (gid, until) in failed_group_backoff_until {
        if let Some(rem) = until.checked_duration_since(now) {
            if rem.is_zero() {
                continue;
            }
            let gname = groups
                .iter()
                .find(|g| &g.id == gid)
                .map(|g| g.name.clone())
                .unwrap_or_else(|| gid.clone());
            let backoff_at = now_utc
                + chrono::Duration::seconds(rem.as_secs().min(i64::MAX as u64) as i64);
            out.push(WatchdogGroupBackoffEntry {
                group_id: gid.clone(),
                group_name: gname,
                consecutive_failures: consecutive_fail_counts.get(gid).copied().unwrap_or(0),
                backoff_until: Some(backoff_at.to_rfc3339()),
                reason: "全组顺位候选实测未通过，进入 180 秒退避保护".to_string(),
            });
        }
    }
    out.sort_by(|a, b| a.group_id.cmp(&b.group_id));
    out
}

pub(super) fn format_watchdog_decision_log_line(event: &WatchdogDecisionEvent) -> String {
    let target_desc = match (&event.from_node_name, &event.to_node_name) {
        (Some(from), Some(to)) => format!("{from} -> {to}"),
        (Some(from), None) => format!("保持 {from}（进入退避）"),
        _ => event.action.clone(),
    };
    let cand_briefs: Vec<String> = event
        .candidates
        .iter()
        .filter(|c| c.status != "active_current")
        .take(8)
        .map(|c| {
            let score_txt = c
                .score
                .map(|s| format!(" score={s:.1}"))
                .unwrap_or_default();
            let lat_txt = c
                .latency_ms
                .map(|ms| format!(" {ms:.0}ms"))
                .unwrap_or_default();
            format!("{}[{}]{score_txt}{lat_txt}:{}", c.node_name, c.status, c.reason)
        })
        .collect();
    let cand_section = if cand_briefs.is_empty() {
        "无备选".to_string()
    } else {
        cand_briefs.join(" | ")
    };
    let next_check = event.next_recheck_at.as_deref().unwrap_or("下轮周期");
    let conn_policy = if event.keep_existing_connections {
        "保留存量连接"
    } else {
        "断开旧节点存量连接"
    };
    format!(
        "分组「{}」调度决策[{}]：{} ｜ 触发：{} ｜ 当前探测：{} ｜ 存量连接：{} ｜ 下次复检：{} ｜ 备选轨迹：[{}]",
        event.group_name,
        event.action,
        target_desc,
        event.trigger_reason,
        event.current_probe_summary,
        conn_policy,
        next_check,
        cand_section,
    )
}

#[cfg(test)]
pub(super) fn record_watchdog_decision_event_and_persist(
    data_dir: &std::path::Path,
    state_snapshot: &mut WatchdogStateSnapshot,
    event: WatchdogDecisionEvent,
    active_backoffs: Vec<WatchdogGroupBackoffEntry>,
    cooldown_nodes: Vec<WatchdogCooldownNodeEntry>,
) -> Result<(), String> {
    state_snapshot.updated_at = chrono::Utc::now().to_rfc3339();
    state_snapshot.active_backoffs = active_backoffs;
    state_snapshot.cooldown_nodes = cooldown_nodes;
    state_snapshot.push_event(event);
    write_watchdog_state_snapshot(data_dir, state_snapshot).map_err(|e| e.to_string())
}

/// Decide whether a probed backup candidate should be accepted for the given trigger.
/// - For `SustainedDegraded` and `RepeatedSessionStorm`, ONLY a `FullHealthy` (2/2) candidate may
///   replace the active node so we never migrate into a half-broken backup.
/// - For `TotalOutage`, a `FullHealthy` candidate always wins immediately; a `Degraded` (1/2)
///   candidate is only kept as last-resort fallback if no `FullHealthy` backup exists.
pub(super) fn choose_verified_candidate_from_probes<T: Clone>(
    trigger: WatchdogFailoverTrigger,
    probed: &[(T, DualProbeHealth)],
) -> Option<(T, u64, bool)> {
    let mut degraded_fallback: Option<(T, u64)> = None;
    for (cand, health) in probed {
        match *health {
            DualProbeHealth::FullHealthy(avg_ms) => {
                return Some((cand.clone(), avg_ms, true));
            }
            DualProbeHealth::Degraded { passed_delay_ms, .. } => {
                if matches!(trigger, WatchdogFailoverTrigger::TotalOutage { .. })
                    && degraded_fallback.is_none()
                {
                    degraded_fallback = Some((cand.clone(), passed_delay_ms));
                }
            }
            DualProbeHealth::TotalFailure => {}
        }
    }
    degraded_fallback.map(|(cand, ms)| (cand, ms, false))
}

const WATCHDOG_HIGH_THROUGHPUT_RECOVERY_REFRESH_COOLDOWN: Duration = Duration::from_secs(20);

/// Guard #1 policy: high-throughput traffic suppresses routine periodic probing and background
/// sweeps, but MUST NEVER silently swallow confirmed session-storm or L1-stall alerts.
pub(super) fn should_suppress_watchdog_for_high_throughput(
    high_throughput: bool,
    has_urgent_alerts: bool,
) -> bool {
    high_throughput && !has_urgent_alerts
}

/// Decide whether the watchdog tick should skip overseas probing right after draining alerts
/// (and running the domestic pre-acceleration guard):
/// - Never skip when ANY urgent alert (`has_pending_storms || has_pending_l1_stalls`) is pending,
///   unless `mitigated_faulty_relay` just switched/drained a domestic relay.
/// - Skip spurious signal wakeups when neither storm nor L1-stall alerts remain pending.
pub(super) fn should_skip_tick_after_wake(
    woken_by_signal: bool,
    has_pending_storms: bool,
    has_pending_l1_stalls: bool,
    mitigated_faulty_relay: bool,
) -> bool {
    let has_urgent_alerts = has_pending_storms || has_pending_l1_stalls;
    (woken_by_signal && !has_urgent_alerts) || mitigated_faulty_relay
}

/// Upgrade an otherwise-holding active-node evaluation to `L1StallBlackhole` when an active-node
/// L1 TLS-stall alert matches `current_active_node_id`, even if lightweight 204 probing returned
/// `FullHealthy`. If a more severe trigger (e.g. `TotalOutage` / storm) already fired, keep it.
pub(super) fn resolve_l1_stall_override_trigger(
    base_trigger: Option<WatchdogFailoverTrigger>,
    l1_stall_alert_node_id: Option<&str>,
    current_active_node_id: &str,
) -> Option<WatchdogFailoverTrigger> {
    if base_trigger.is_some() {
        return base_trigger;
    }
    if l1_stall_alert_node_id == Some(current_active_node_id) {
        Some(WatchdogFailoverTrigger::L1StallBlackhole)
    } else {
        None
    }
}

/// Minimum established flow baseline required before a 1st-strike silent drop may trigger a
/// fast-standby skip when live dual-204 probing still returns `FullHealthy` (prevents small
/// 8/8 cold-start or post-reload bursts from tripping 1st-strike failover).
pub(super) const WATCHDOG_FIRST_SILENT_DROP_FULL_HEALTHY_MIN_PREV_ESTABLISHED: usize = 12;
/// Minimum bound chain-front tunnel baseline required alongside `prev_established >= 12` before
/// a 1st-strike `FullHealthy` wipe qualifies as high-severity.
pub(super) const WATCHDOG_FIRST_SILENT_DROP_FULL_HEALTHY_MIN_CHAIN_FRONT_ESTABLISHED: usize = 4;

/// Tightened pure severity gate for `DualProbeHealth::FullHealthy` 1st-strike silent-drop fast
/// skips (F7): both `total_app_wipe && bound_chain_front_wiped` and `in_probation` branches
/// strictly require `hit.prev_established >= 12`, and `bound_chain_front_wiped` strictly requires
/// `hit.chain_front_prev_established >= 4` (with 100% front wipe). Without a genuine group
/// switch-in timestamp (`switched_into_active_elapsed == None`, e.g. pure L2 reload), probation
/// is NEVER entered.
pub(super) fn is_severe_first_silent_drop_for_full_healthy(
    hit: &SilentDropHit,
    switched_into_active_elapsed: Option<Duration>,
) -> bool {
    if hit.confirmed_for_failover
        || hit.strikes_in_window == 0
        || hit.relay_reviewed
        || hit.escalated_from_chain_front
        || hit.prev_established < WATCHDOG_FIRST_SILENT_DROP_FULL_HEALTHY_MIN_PREV_ESTABLISHED
    {
        return false;
    }
    let bound_chain_front_wiped = hit.chain_front_prev_established
        >= WATCHDOG_FIRST_SILENT_DROP_FULL_HEALTHY_MIN_CHAIN_FRONT_ESTABLISHED
        && hit.chain_front_dropped_count == hit.chain_front_prev_established;
    let total_app_wipe = hit.dropped_count >= hit.prev_established;
    if total_app_wipe && bound_chain_front_wiped {
        return true;
    }
    let in_probation = switched_into_active_elapsed.is_some_and(|elapsed| {
        elapsed >= Duration::from_secs(WATCHDOG_BAD_BACKUP_ESCAPE_MIN_SECS)
            && elapsed <= WATCHDOG_FIRST_SILENT_DROP_PROBATION_WINDOW
    });
    in_probation && (hit.dropped_count * 100 >= hit.prev_established * 80 || bound_chain_front_wiped)
}

/// Legacy v0.3.27 helper kept for existing unit tests in `watchdog/tests.rs`.
#[cfg(test)]
pub(super) fn is_severe_first_silent_drop(
    hit: &SilentDropHit,
    switched_into_active_elapsed: Option<Duration>,
) -> bool {
    if hit.confirmed_for_failover
        || hit.strikes_in_window == 0
        || hit.relay_reviewed
        || hit.escalated_from_chain_front
        || hit.prev_established == 0
    {
        return false;
    }
    let bound_chain_front_wiped = hit.chain_front_prev_established >= 2
        && hit.chain_front_dropped_count == hit.chain_front_prev_established;
    let total_app_wipe = hit.dropped_count >= hit.prev_established;
    if total_app_wipe && bound_chain_front_wiped {
        return true;
    }
    let in_probation = switched_into_active_elapsed.is_some_and(|elapsed| {
        elapsed >= Duration::from_secs(WATCHDOG_BAD_BACKUP_ESCAPE_MIN_SECS)
            && elapsed <= WATCHDOG_FIRST_SILENT_DROP_PROBATION_WINDOW
    });
    in_probation && (hit.dropped_count * 100 >= hit.prev_established * 80 || bound_chain_front_wiped)
}

/// Evaluate whether an immediate live dual-204 check following a 1st-strike cross-process silent
/// drop should accelerate recovery without waiting 15 minutes for a 2nd independent wave:
/// - Branch A: live dual-204 probe is ALREADY failing (`TotalFailure` or `Degraded`) right after
///   the mass drop -> fail over immediately (`is_fast_standby_skip = false`);
/// - Branch B: live dual-204 probe flickered `FullHealthy` -> gated strictly by
///   `is_severe_first_silent_drop_for_full_healthy` (`prev_established >= 12`, bound chain-front
///   `>= 4`, genuine switch-in probation), plus fresh fast clean standby and escape budget.
#[allow(clippy::too_many_arguments)]
pub(super) fn resolve_first_silent_drop_accelerated_trigger_strict(
    base_trigger: Option<WatchdogFailoverTrigger>,
    hit: Option<&SilentDropHit>,
    current_active_node_id: &str,
    expected_route_fingerprint: &str,
    health: DualProbeHealth,
    effective_cooldown_elapsed: bool,
    switched_into_active_elapsed: Option<Duration>,
    fast_standby_ready: bool,
    escape_budget_available: bool,
) -> Option<(WatchdogFailoverTrigger, bool)> {
    if base_trigger.is_some() || !effective_cooldown_elapsed {
        return None;
    }
    let hit = hit?;
    if hit.confirmed_for_failover
        || hit.node_id != current_active_node_id
        || hit.route_fingerprint != expected_route_fingerprint
    {
        return None;
    }
    let make_trigger = || WatchdogFailoverTrigger::SilentDropStorm {
        dropped_count: hit.dropped_count,
        prev_established: hit.prev_established,
        distinct_procs: hit.distinct_procs,
        strikes_in_window: hit.strikes_in_window,
    };
    match health {
        DualProbeHealth::TotalFailure | DualProbeHealth::Degraded { .. } => {
            Some((make_trigger(), false))
        }
        DualProbeHealth::FullHealthy(_) => {
            if escape_budget_available
                && fast_standby_ready
                && is_severe_first_silent_drop_for_full_healthy(hit, switched_into_active_elapsed)
            {
                Some((make_trigger(), true))
            } else {
                None
            }
        }
    }
}

/// Legacy v0.3.27 entry kept for existing unit tests in `watchdog/tests.rs`.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn resolve_first_silent_drop_accelerated_trigger(
    base_trigger: Option<WatchdogFailoverTrigger>,
    hit: Option<&SilentDropHit>,
    current_active_node_id: &str,
    expected_route_fingerprint: &str,
    health: DualProbeHealth,
    effective_cooldown_elapsed: bool,
    switched_into_active_elapsed: Option<Duration>,
    fast_standby_ready: bool,
    escape_budget_available: bool,
) -> Option<(WatchdogFailoverTrigger, bool)> {
    if base_trigger.is_some() || !effective_cooldown_elapsed {
        return None;
    }
    let hit = hit?;
    if hit.confirmed_for_failover
        || hit.node_id != current_active_node_id
        || hit.route_fingerprint != expected_route_fingerprint
    {
        return None;
    }
    let make_trigger = || WatchdogFailoverTrigger::SilentDropStorm {
        dropped_count: hit.dropped_count,
        prev_established: hit.prev_established,
        distinct_procs: hit.distinct_procs,
        strikes_in_window: hit.strikes_in_window,
    };
    match health {
        DualProbeHealth::TotalFailure | DualProbeHealth::Degraded { .. } => {
            Some((make_trigger(), false))
        }
        DualProbeHealth::FullHealthy(_) => {
            if escape_budget_available
                && fast_standby_ready
                && is_severe_first_silent_drop(hit, switched_into_active_elapsed)
            {
                Some((make_trigger(), true))
            } else {
                None
            }
        }
    }
}

/// Upgrade an otherwise-holding active-node evaluation to `SilentDropStorm` when a confirmed
/// 2nd-wave cross-process silent-drop hit matches BOTH `current_active_node_id` AND
/// `expected_route_fingerprint` and group cooldown has elapsed. Never overrides a more severe
/// trigger already produced by dual-204 / storm / L1-stall.
pub(super) fn resolve_silent_drop_override_trigger(
    base_trigger: Option<WatchdogFailoverTrigger>,
    hit: Option<&SilentDropHit>,
    current_active_node_id: &str,
    expected_route_fingerprint: &str,
    cooldown_elapsed: bool,
) -> Option<WatchdogFailoverTrigger> {
    if base_trigger.is_some() || !cooldown_elapsed {
        return base_trigger;
    }
    let hit = hit?;
    if hit.confirmed_for_failover
        && hit.node_id == current_active_node_id
        && hit.route_fingerprint == expected_route_fingerprint
    {
        let effective_strikes = if hit.strikes_in_window >= SILENT_DROP_STRIKE_THRESHOLD {
            hit.strikes_in_window
        } else if hit.long_window_strikes >= SILENT_DROP_LONG_STRIKE_THRESHOLD {
            hit.long_window_strikes
        } else {
            hit.strikes_in_window
        };
        Some(WatchdogFailoverTrigger::SilentDropStorm {
            dropped_count: hit.dropped_count,
            prev_established: hit.prev_established,
            distinct_procs: hit.distinct_procs,
            strikes_in_window: effective_strikes,
        })
    } else {
        None
    }
}

/// Hard safety filter for `L1StallBlackhole` failover candidates before dual-204 & live-L1 probing:
/// strictly excludes candidates inside `recently_switched_out`, standard backoff/storm cooldown,
/// or `l1_stall_cooldown`, and blocks pure-UDP downgrades when the active node is non-UDP.
pub(super) fn filter_l1_stall_failover_candidates(
    mut ranked_bucketed: Vec<(String, u8)>,
    active_node: &ProxyNode,
    nodes: &[ProxyNode],
    switch_out_cooldowns: &HashSet<String>,
    health_pool: &NodeHealthPool,
    now: Instant,
) -> Vec<(String, u8)> {
    let active_is_udp_only = active_node.is_udp_only_transport();
    let node_by_id: HashMap<&str, &ProxyNode> =
        nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    ranked_bucketed.retain(|(cid, _)| {
        if switch_out_cooldowns.contains(cid)
            || health_pool.is_in_cooldown(cid, now)
            || health_pool.is_in_l1_stall_cooldown(cid, now)
        {
            return false;
        }
        if !active_is_udp_only
            && node_by_id
                .get(cid.as_str())
                .is_some_and(|n| n.is_udp_only_transport())
        {
            return false;
        }
        true
    });
    ranked_bucketed
}

/// Hard physical fault-domain filter for `ChronicDialDrip` failover (B3): retains ONLY
/// candidates whose resolved physical entry fault domain is known AND provably independent of
/// `active_node` (dropping both same-fault-domain peers and unknown-domain candidates).
pub(super) fn filter_chronic_drip_independent_candidates(
    mut ranked_bucketed: Vec<(String, u8)>,
    active_node: &ProxyNode,
    all_nodes: &[ProxyNode],
    topology: &CompiledRoutingTopology,
    groups: &[MultiGroup],
) -> Vec<(String, u8)> {
    let all_node_by_id: HashMap<&str, &ProxyNode> =
        all_nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let active_identity =
        ActiveEntryIdentity::from_node(active_node, &all_node_by_id, topology, groups);
    if !active_identity.entry_domain.domain_known {
        ranked_bucketed.clear();
        return ranked_bucketed;
    }
    ranked_bucketed.retain(|(cid, _)| {
        let Some(cand) = all_node_by_id.get(cid.as_str()).copied() else {
            return false;
        };
        let (_, cand_entry_domain) =
            resolve_route_entry_identity(cand, &all_node_by_id, topology, groups);
        cand_entry_domain.domain_known
            && !evaluate_same_fault_domain(&active_identity, cand, &cand_entry_domain).0
    });
    ranked_bucketed
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PreSwitchGateAction {
    Accept,
    RejectRisk,
    RejectInconclusiveStrict,
    AllowInconclusiveEmergency,
}

/// Evaluate `PreSwitchVerifyOutcome` under `trigger`:
/// - `L1StallBlackhole` or any strict-clean recovery caller (such as relay-reviewed silent-drop
///   `RecoveryOnly` failover) strictly rejects `Inconclusive` (`RejectInconclusiveStrict`), never
///   failing open into an unverified candidate;
/// - Emergency outage/storm triggers retain existing clean-history fail-open semantics.
pub(super) fn evaluate_pre_switch_gate_for_trigger_with_strict(
    trigger: WatchdogFailoverTrigger,
    strict_clean_required: bool,
    outcome: &PreSwitchVerifyOutcome,
) -> PreSwitchGateAction {
    match outcome {
        PreSwitchVerifyOutcome::Clean => PreSwitchGateAction::Accept,
        PreSwitchVerifyOutcome::RiskDetected { .. } => PreSwitchGateAction::RejectRisk,
        PreSwitchVerifyOutcome::Inconclusive { .. } => {
            if strict_clean_required
                || matches!(
                    trigger,
                    WatchdogFailoverTrigger::L1StallBlackhole
                        | WatchdogFailoverTrigger::ChronicDegradedHysteresis { .. }
                        | WatchdogFailoverTrigger::ChronicDialDrip { .. }
                )
            {
                PreSwitchGateAction::RejectInconclusiveStrict
            } else {
                PreSwitchGateAction::AllowInconclusiveEmergency
            }
        }
    }
}

#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn evaluate_pre_switch_gate_for_trigger(
    trigger: WatchdogFailoverTrigger,
    outcome: &PreSwitchVerifyOutcome,
) -> PreSwitchGateAction {
    evaluate_pre_switch_gate_for_trigger_with_strict(trigger, false, outcome)
}

/// Guard whether `trigger` is ever permitted to engage `StrictCircuitBreak -> REJECT`.
/// `L1StallBlackhole`, `SilentDropStorm`, `ChronicDegradedHysteresis`, and `ChronicDialDrip`
/// NEVER enter `REJECT` regardless of candidate availability.
pub(super) fn trigger_allows_strict_circuit_break_reject(
    trigger: WatchdogFailoverTrigger,
    candidates_empty: bool,
) -> bool {
    match trigger {
        WatchdogFailoverTrigger::L1StallBlackhole
        | WatchdogFailoverTrigger::SilentDropStorm { .. }
        | WatchdogFailoverTrigger::ChronicDegradedHysteresis { .. }
        | WatchdogFailoverTrigger::ChronicDialDrip { .. } => false,
        WatchdogFailoverTrigger::TotalOutage { .. } => true,
        WatchdogFailoverTrigger::SustainedDegraded { .. }
        | WatchdogFailoverTrigger::RepeatedSessionStorm { .. } => candidates_empty,
    }
}

/// Guard #1 recovery exception: while high-throughput traffic is active (e.g. immediately after a
/// brief host internet blip self-heals), allow a throttled read-only probe for any active node
/// that still needs recovery attention (`cooldown`, `backoff_stage`, `penalty_score`, `probation`,
/// or `last_health == Failed/Degraded`) so both Mihomo Controller and CatCloud's `NodeHealthPool`
/// progress cleanly through the full recovery streak & probation back to `"healthy"` (~20-25s per
/// tick) without ever penalizing or switching live transfers.
pub(super) fn should_run_high_throughput_recovery_refresh(
    needs_recovery: bool,
    last_refresh_at: Option<Instant>,
    now: Instant,
) -> bool {
    if !needs_recovery {
        return false;
    }
    last_refresh_at.is_none_or(|prev| {
        now.saturating_duration_since(prev) >= WATCHDOG_HIGH_THROUGHPUT_RECOVERY_REFRESH_COOLDOWN
    })
}

pub(super) fn node_entry_needs_high_throughput_recovery(
    entry: &catcloud_core::strategy::RuntimeNodeHealth,
) -> bool {
    entry.needs_recovery_attention()
        || matches!(
            entry.last_health,
            Some(RuntimeDualHealth::Failed | RuntimeDualHealth::Degraded)
        )
}

pub(super) fn is_watchdog_high_throughput(st: &AppState) -> bool {
    let cached = st
        .cached_metrics
        .read()
        .map(|m| *m)
        .unwrap_or_default();
    let threshold = commands::WATCHDOG_HIGH_THROUGHPUT_THRESHOLD_BPS;
    if cached.up_bps.max(cached.down_bps) >= threshold {
        return true;
    }
    let now_ms = chrono::Utc::now().timestamp_millis();
    let cutoff_ms = now_ms.saturating_sub(commands::WATCHDOG_HIGH_THROUGHPUT_WINDOW_MS.max(0));
    let (peak_up, peak_down) = st.telemetry.traffic_peak_since(cutoff_ms);
    peak_up.max(peak_down) >= threshold
}

/// Returns `true` when a probe spanning `[probe_start_ms, now]` may be contaminated by either
/// active high-throughput traffic (10s window) OR a heavy uplink burst (`>= 512 KiB/s`) within
/// the 30s residual bufferbloat drain tail prior to `probe_start_ms`.
pub(super) fn is_watchdog_uplink_burst_or_tail_contaminated(
    st: &AppState,
    probe_start_ms: i64,
) -> bool {
    if is_watchdog_high_throughput(st) {
        return true;
    }
    let cached_up = st
        .cached_metrics
        .read()
        .map(|m| m.up_bps)
        .unwrap_or(0);
    if cached_up >= super::WATCHDOG_UPLINK_BURST_THRESHOLD_BPS {
        return true;
    }
    let now_ms = chrono::Utc::now().timestamp_millis();
    let anchor_ms = probe_start_ms.min(now_ms);
    let burst_cutoff_ms = anchor_ms.saturating_sub(super::WATCHDOG_UPLINK_BURST_TAIL_WINDOW_MS);
    st.telemetry.up_traffic_peak_since(burst_cutoff_ms)
        >= super::WATCHDOG_UPLINK_BURST_THRESHOLD_BPS
}

/// Stage A strict uplink quiescence guard for chronic exit-node degradation: requires both
/// instantaneous uplink and the 45-second uplink peak to stay strictly below `32 KiB/s` so
/// neither narrow-pipe uploads (`40..240 KiB/s`) nor post-upload WAN queue draining can ever
/// accumulate chronic high-latency strikes.
pub(super) fn is_watchdog_uplink_quiescent_for_chronic_eval(st: &AppState) -> bool {
    if is_watchdog_high_throughput(st) {
        return false;
    }
    let cached_up = st
        .cached_metrics
        .read()
        .map(|m| m.up_bps)
        .unwrap_or(u64::MAX);
    if cached_up >= super::WATCHDOG_CHRONIC_QUIESCENT_UP_BPS {
        return false;
    }
    let now_ms = chrono::Utc::now().timestamp_millis();
    let cutoff_ms = now_ms.saturating_sub(super::WATCHDOG_CHRONIC_QUIESCENT_WINDOW_MS);
    st.telemetry.up_traffic_peak_since(cutoff_ms) < super::WATCHDOG_CHRONIC_QUIESCENT_UP_BPS
}

/// Stage B per-origin slowness check for chronic exit-node degradation: requires `FullHealthy`
/// average `>= 700ms`, BOTH independent origins (Google & Cloudflare) individually `>= 600ms`
/// (rejecting single-origin skew such as `100ms + 1900ms`), and runtime EWMA `>= 600ms`.
pub(super) fn active_receipt_is_chronically_slow(
    receipt: super::probes::DualProbeReceipt,
    ewma_latency_ms: Option<f64>,
) -> bool {
    let DualProbeHealth::FullHealthy(avg_ms) = receipt.health else {
        return false;
    };
    let (Some(p_ms), Some(s_ms)) = (receipt.primary_ms, receipt.secondary_ms) else {
        return false;
    };
    avg_ms >= super::WATCHDOG_CHRONIC_HIGH_DELAY_MS
        && p_ms >= super::WATCHDOG_CHRONIC_PER_ORIGIN_HIGH_DELAY_MS
        && s_ms >= super::WATCHDOG_CHRONIC_PER_ORIGIN_HIGH_DELAY_MS
        && ewma_latency_ms.is_some_and(|ewma| {
            ewma.is_finite() && ewma >= super::WATCHDOG_CHRONIC_EWMA_DELAY_MS
        })
}

/// Stage B+C pure chronic-degradation override evaluator (only runs when all existing fault/storm
/// /L1/silent-drop triggers returned `None`). Requires:
/// - `StickyBest` or `ConditionalPool` mode;
/// - normal cooldown AND chronic cooldown (`>= max(cooldown_sec, 180s)`) elapsed, not in group backoff;
/// - strictly quiescent uplink before and after the active probe;
/// - `degraded_rounds >= required_rounds` (`2` with sub-storm drip or L2 upload corroboration, `3` otherwise);
/// - verified finite runtime strategy score hysteresis `>= max(group.hysteresis_pct, 30%)`.
#[allow(clippy::too_many_arguments)]
pub(super) fn resolve_chronic_degradation_override_trigger(
    base_trigger: Option<WatchdogFailoverTrigger>,
    group_mode: &MultiGroupMode,
    in_group_backoff: bool,
    normal_cooldown_elapsed: bool,
    chronic_cooldown_elapsed: bool,
    uplink_quiescent: bool,
    receipt: super::probes::DualProbeReceipt,
    ewma_latency_ms: Option<f64>,
    degraded_rounds: u32,
    corroborated: bool,
    active_score: Option<f64>,
    best_candidate_score: Option<f64>,
    group_hysteresis_pct: f64,
) -> Option<WatchdogFailoverTrigger> {
    if base_trigger.is_some()
        || in_group_backoff
        || !normal_cooldown_elapsed
        || !chronic_cooldown_elapsed
        || !uplink_quiescent
        || !matches!(
            group_mode,
            MultiGroupMode::StickyBest | MultiGroupMode::ConditionalPool
        )
    {
        return None;
    }
    if !active_receipt_is_chronically_slow(receipt, ewma_latency_ms) {
        return None;
    }
    let DualProbeHealth::FullHealthy(active_delay_ms) = receipt.health else {
        return None;
    };
    let required_rounds = if corroborated {
        super::WATCHDOG_CHRONIC_CORROBORATED_ROUNDS
    } else {
        super::WATCHDOG_CHRONIC_REQUIRED_ROUNDS
    };
    if degraded_rounds < required_rounds {
        return None;
    }
    let (Some(cur_s), Some(best_s)) = (active_score, best_candidate_score) else {
        return None;
    };
    if !cur_s.is_finite() || !best_s.is_finite() || best_s <= cur_s {
        return None;
    }
    let eff_hyst = group_hysteresis_pct
        .max(super::WATCHDOG_CHRONIC_MIN_HYSTERESIS_PCT);
    if !catcloud_core::strategy::arbiter::exceeds_hysteresis(best_s, cur_s, eff_hyst) {
        return None;
    }
    let denom = cur_s.abs().max(1.0);
    let gain_pct = ((best_s - cur_s) / denom * 100.0).clamp(0.0, 9999.0);
    let score_gain_pct_x10 = (gain_pct * 10.0).round() as u32;
    Some(WatchdogFailoverTrigger::ChronicDegradedHysteresis {
        active_delay_ms,
        degraded_rounds,
        score_gain_pct_x10,
    })
}

/// Stage D same-tick live dual-204 contrast gate for chronic exit-node degradation:
/// eliminates common-mode evening-peak congestion and LAN-hidden router bufferbloat by requiring
/// the candidate probed in the SAME tick to pass BOTH origins cleanly at `<= 380ms`, cut latency
/// at least in half (`cand_avg * 2 <= active_delay_ms`), and save at least `350ms`.
pub(super) fn candidate_passes_chronic_live_contrast(
    active_delay_ms: u64,
    cand_receipt: super::probes::DualProbeReceipt,
) -> Option<u64> {
    let DualProbeHealth::FullHealthy(cand_avg_ms) = cand_receipt.health else {
        return None;
    };
    let (Some(p_ms), Some(s_ms)) = (cand_receipt.primary_ms, cand_receipt.secondary_ms) else {
        return None;
    };
    if p_ms <= super::WATCHDOG_CHRONIC_STANDBY_MAX_DELAY_MS
        && s_ms <= super::WATCHDOG_CHRONIC_STANDBY_MAX_DELAY_MS
        && cand_avg_ms <= super::WATCHDOG_CHRONIC_STANDBY_MAX_DELAY_MS
        && cand_avg_ms.saturating_mul(2) <= active_delay_ms
        && active_delay_ms.saturating_sub(cand_avg_ms)
            >= super::WATCHDOG_CHRONIC_MIN_DELAY_REDUCTION_MS
    {
        Some(cand_avg_ms)
    } else {
        None
    }
}

pub(super) fn snapshot_node_needs_high_throughput_recovery(st: &AppState, node_id: &str) -> bool {
    st.node_health_pool
        .read()
        .ok()
        .and_then(|pool| pool.get(node_id).map(node_entry_needs_high_throughput_recovery))
        .unwrap_or(false)
}

pub(super) fn snapshot_node_in_cooldown(st: &AppState, node_id: &str, now: Instant) -> bool {
    st.node_health_pool
        .read()
        .ok()
        .and_then(|pool| pool.get(node_id).map(|entry| entry.is_in_cooldown(now)))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_node(
        id: &str,
        sub: &str,
        server: &str,
        entry_direct_verified: bool,
        affinity_relay_ids: &[&str],
    ) -> ProxyNode {
        ProxyNode {
            id: id.to_string(),
            sub_id: sub.to_string(),
            name: id.to_string(),
            protocol: "anytls".to_string(),
            server: server.to_string(),
            port: 443,
            enabled: true,
            preaccel_eligible: true,
            entry_is_cn: if entry_direct_verified {
                Some(true)
            } else {
                Some(false)
            },
            entry_direct_verified,
            affinity_relay_ids: affinity_relay_ids.iter().map(|s| (*s).to_string()).collect(),
            ..Default::default()
        }
    }

    fn mk_relay(id: &str, name: &str, enabled: bool, supports_ipv6: bool) -> PreAccelRelay {
        PreAccelRelay {
            id: id.to_string(),
            name: name.to_string(),
            provider: "cmcc".to_string(),
            region: "CN-JS".to_string(),
            server: "198.51.100.88".to_string(),
            port: 443,
            protocol: "anytls".to_string(),
            password: "relay-password".to_string(),
            priority: 10,
            enabled,
            supports_ipv6,
            ..Default::default()
        }
    }

    #[test]
    fn failover_prioritization_ranks_stable_tier0_ahead_of_instability_tier1_while_preserving_purity_first() {
        let active = mk_node("active-1", "sub-a", "a.example.invalid", false, &[]);
        let nodes = vec![
            active.clone(),
            // Cross-sub, bucket 0, but hit a session storm within the last 6h -> instability Tier 1.
            mk_node("storm-6h", "sub-b", "b.example.invalid", false, &[]),
            // Cross-sub, bucket 0, 2 total outages within 24h -> instability Tier 1.
            mk_node("multi-outage", "sub-c", "c.example.invalid", false, &[]),
            // Same-sub & bucket 1 (`gate_passed_ok`), but stable Tier 0 -> MUST beat instability Tier 1!
            mk_node("stable-same-sub", "sub-a", "a2.example.invalid", false, &[]),
            // Cross-sub, bucket 0, stable Tier 0, but intermittent Google dirty (purity Tier 1) -> MUST stay behind purity Tier 0!
            mk_node("dirty-stable", "sub-d", "d.example.invalid", false, &[]),
        ];

        let mut snaps = HashMap::new();
        snaps.insert(
            "storm-6h".to_string(),
            ProbeSnapshot {
                node_id: "storm-6h".to_string(),
                ok: true,
                google_clean: Some(true),
                recent_instability_count: 1,
                recent_storm_count: 1,
                recent_6h_storm_count: 1,
                ..Default::default()
            },
        );
        snaps.insert(
            "multi-outage".to_string(),
            ProbeSnapshot {
                node_id: "multi-outage".to_string(),
                ok: true,
                google_clean: Some(true),
                recent_instability_count: 2,
                recent_storm_count: 0,
                recent_6h_storm_count: 0,
                ..Default::default()
            },
        );
        snaps.insert(
            "stable-same-sub".to_string(),
            ProbeSnapshot {
                node_id: "stable-same-sub".to_string(),
                ok: true,
                google_clean: Some(true),
                ..Default::default()
            },
        );
        snaps.insert(
            "dirty-stable".to_string(),
            ProbeSnapshot {
                node_id: "dirty-stable".to_string(),
                ok: true,
                google_clean: Some(true),
                recent_google_dirty_count: 1,
                ..Default::default()
            },
        );

        let ranked_bucketed = vec![
            ("storm-6h".to_string(), 0u8),
            ("multi-outage".to_string(), 0u8),
            ("stable-same-sub".to_string(), 1u8),
            ("dirty-stable".to_string(), 0u8),
        ];
        let trigger = WatchdogFailoverTrigger::RepeatedSessionStorm {
            burst_count: 10,
            window_secs: 10,
            strikes_in_window: 2,
        };

        let ordered = prioritize_watchdog_failover_candidates_with_relays(
            ranked_bucketed,
            &active,
            &nodes,
            &snaps,
            &[],
            trigger,
            true,
            6,
        );
        assert_eq!(
            ordered,
            vec![
                "stable-same-sub", // purity 0 + instability 0 (beats instability Tier 1 even from bucket 1 / same sub)
                "storm-6h",        // purity 0 + instability 1 (still ahead of Google dirty purity Tier 1)
                "multi-outage",    // purity 0 + instability 1
                "dirty-stable",    // purity 1 strictly behind all purity Tier 0 candidates
            ]
        );
    }

    #[test]
    fn failover_prioritization_exempts_effective_affinity_revived_nodes_from_bare_direct_demotion() {
        let active = mk_node("active-1", "sub-a", "a.example.invalid", false, &[]);
        // TAG node previously marked `entry_direct_verified = true`, now revived by enabled affinity relay `r-cmcc`.
        let tag_affinity = mk_node(
            "tag-affinity",
            "sub-tag",
            "198.51.100.170",
            true,
            &["r-cmcc"],
        );
        // True bare-direct node with no enabled affinity relay.
        let bare_direct = mk_node("bare-direct", "sub-bare", "198.51.100.99", true, &[]);
        // Same-sub global preaccel node (same sub -> provider_penalty = 1 vs cross-sub = 0).
        let same_sub_global = mk_node("same-sub-global", "sub-a", "a2.example.invalid", false, &[]);
        // IPv6-only node pointing to an IPv4-only affinity relay -> affinity intersection is empty -> still bare direct.
        let mut ipv6_aff_no_v6 = mk_node(
            "ipv6-no-v6-relay",
            "sub-v6",
            "2001:db8::10",
            true,
            &["r-cmcc"],
        );
        ipv6_aff_no_v6.raw_config = serde_json::json!({ "ip-version": "ipv6" });

        let nodes = vec![
            active.clone(),
            tag_affinity,
            bare_direct,
            same_sub_global,
            ipv6_aff_no_v6,
        ];
        let mut snaps = HashMap::new();
        for id in [
            "tag-affinity",
            "bare-direct",
            "same-sub-global",
            "ipv6-no-v6-relay",
        ] {
            snaps.insert(
                id.to_string(),
                ProbeSnapshot {
                    node_id: id.to_string(),
                    ok: true,
                    google_clean: Some(true),
                    ..Default::default()
                },
            );
        }

        let ranked_bucketed = vec![
            ("same-sub-global".to_string(), 0u8),
            ("bare-direct".to_string(), 0u8),
            ("tag-affinity".to_string(), 0u8),
            ("ipv6-no-v6-relay".to_string(), 0u8),
        ];
        let trigger = WatchdogFailoverTrigger::TotalOutage { fail_count: 2 };

        // 1. With `r-cmcc` enabled (IPv4-only): `tag-affinity` MUST NOT be demoted as bare-direct,
        //    so its cross-subscription advantage beats `same-sub-global`; `ipv6-no-v6-relay` and
        //    `bare-direct` lack an effective affinity relay and stay demoted behind accelerated nodes.
        let enabled_relays = vec![mk_relay("r-cmcc", "CMCC-443", true, false)];
        let ordered_enabled = prioritize_watchdog_failover_candidates_with_relays(
            ranked_bucketed.clone(),
            &active,
            &nodes,
            &snaps,
            &enabled_relays,
            trigger,
            true,
            6,
        );
        assert_eq!(
            ordered_enabled,
            vec![
                "tag-affinity",
                "same-sub-global",
                "bare-direct",
                "ipv6-no-v6-relay",
            ]
        );

        // 2. When `r-cmcc` is disabled, `tag-affinity` safely converges back to bare-direct demotion
        //    behind `same-sub-global`.
        let disabled_relays = vec![mk_relay("r-cmcc", "CMCC-443", false, false)];
        let ordered_disabled = prioritize_watchdog_failover_candidates_with_relays(
            ranked_bucketed,
            &active,
            &nodes,
            &snaps,
            &disabled_relays,
            trigger,
            true,
            6,
        );
        assert_eq!(ordered_disabled[0], "same-sub-global");
        assert!(ordered_disabled[1..].contains(&"tag-affinity".to_string()));
    }

    #[test]
    fn runtime_storm_demotion_ranks_recently_stormed_dud_behind_stable_same_host_and_disambiguates_names() {
        let mut active = mk_node("tw-05", "sub-a", "2xp.example.invalid", false, &[]);
        active.name = "台湾 05 | 2x".into();
        let mut stable_same_host = mk_node("tw-07-a", "sub-a", "2xp.example.invalid", false, &[]);
        stable_same_host.name = "台湾 07 | 2x".into();
        let mut stable_clone = mk_node("tw-07-b", "sub-b", "2xp-b.example.invalid", false, &[]);
        stable_clone.name = "台湾 07 | 2x".into();
        let mut recent_dud = mk_node("tw-04-home", "sub-c", "vc.example.invalid", false, &[]);
        recent_dud.name = "台湾 04 [Home]".into();

        let nodes = vec![
            active.clone(),
            stable_same_host.clone(),
            stable_clone.clone(),
            recent_dud.clone(),
        ];
        let mut snaps = HashMap::new();
        for id in ["tw-05", "tw-07-a", "tw-07-b", "tw-04-home"] {
            snaps.insert(
                id.to_string(),
                ProbeSnapshot {
                    node_id: id.to_string(),
                    ok: true,
                    google_clean: Some(true),
                    // Zero persistent SQLite instability (RecoverOnly shared-cloud path).
                    recent_instability_count: 0,
                    ..Default::default()
                },
            );
        }

        let mut pool = NodeHealthPool::new();
        let t0 = Instant::now();
        pool.record_session_storm_failure("tw-04-home", t0);
        // 28 minutes later: 15m hard cooldown expired, yet 2h runtime demotion tier is still 1!
        let t_28m = t0 + Duration::from_secs(28 * 60);
        assert!(!pool.is_in_cooldown("tw-04-home", t_28m));
        assert_eq!(pool.runtime_instability_tier("tw-04-home", t_28m), 1);

        let mut topology = CompiledRoutingTopology::default();
        topology.node_names.insert("tw-05".into(), "台湾 05 | 2x".into());
        topology.node_names.insert("tw-07-a".into(), "台湾 07 | 2x".into());
        topology.node_names.insert("tw-07-b".into(), "台湾 07 | 2x (2)".into());
        topology.node_names.insert("tw-04-home".into(), "台湾 04 [Home]".into());

        let ranked_bucketed = vec![
            ("tw-04-home".to_string(), 0u8),
            ("tw-07-a".to_string(), 0u8),
            ("tw-07-b".to_string(), 0u8),
        ];
        let ordered = prioritize_with_topology_and_pool(
            ranked_bucketed.clone(),
            &active,
            &nodes,
            &snaps,
            &[],
            WatchdogFailoverTrigger::L1StallBlackhole,
            true,
            6,
            &topology,
            &[],
            Some(&pool),
            t_28m,
        );
        // Both stable nodes (even same-sub & same-host `tw-07-a`) MUST strictly beat `tw-04-home`!
        assert_eq!(ordered, vec!["tw-07-b", "tw-07-a", "tw-04-home"]);

        // Disambiguation helper keeps unique names clean and adds compiled `(2)` for duplicates.
        assert_eq!(
            disambiguate_node_display_name("tw-05", &nodes, Some(&topology)),
            "台湾 05 | 2x"
        );
        assert_eq!(
            disambiguate_node_display_name("tw-07-a", &nodes, Some(&topology)),
            "台湾 07 | 2x"
        );
        assert_eq!(
            disambiguate_node_display_name("tw-07-b", &nodes, Some(&topology)),
            "台湾 07 | 2x (2)"
        );

        // Candidate traces expose disambiguated names AND explain the 2h runtime storm demotion.
        let group = MultiGroup {
            id: "g-tw".into(),
            name: "台湾多选组".into(),
            member_node_ids: vec![
                "tw-05".into(),
                "tw-07-a".into(),
                "tw-07-b".into(),
                "tw-04-home".into(),
            ],
            active_node_id: Some("tw-05".into()),
            ..Default::default()
        };
        let effective_ids: HashSet<String> =
            ["tw-05", "tw-07-a", "tw-07-b", "tw-04-home"].into_iter().map(String::from).collect();
        let ranked_map: HashMap<String, u8> = ranked_bucketed.into_iter().collect();
        let shortlisted: HashSet<String> =
            ["tw-07-b", "tw-07-a", "tw-04-home"].into_iter().map(String::from).collect();
        let ctx = WatchdogTraceContext {
            trigger: WatchdogFailoverTrigger::L1StallBlackhole,
            preaccel_active: true,
            enabled_relays: &[],
            topology: &topology,
            groups: &[],
            effective_node_ids: &effective_ids,
            ranked_buckets: &ranked_map,
            shortlisted_candidate_ids: &shortlisted,
            recent_failover_departures: None,
        };
        let traces = build_watchdog_candidate_traces_with_context(
            &group,
            &nodes,
            &snaps,
            &pool,
            t_28m,
            "tw-05",
            &HashSet::new(),
            &[(("tw-07-b".into(), "台湾 07 | 2x (2)".into()), DualProbeHealth::FullHealthy(109))],
            None,
            Some("tw-07-b"),
            Some(&ctx),
        );
        let clone_trace = traces.iter().find(|t| t.node_id == "tw-07-b").unwrap();
        assert_eq!(clone_trace.node_name, "台湾 07 | 2x (2)");
        let dud_trace = traces.iter().find(|t| t.node_id == "tw-04-home").unwrap();
        assert!(
            dud_trace.reason.contains("近 2h 内存在运行期断流风暴降档"),
            "unexpected dud trace reason: {}",
            dud_trace.reason
        );
    }

    #[test]
    fn s2_silent_drop_route_fingerprint_distinguishes_live_relay_endpoint_and_session() {
        let landing = mk_node("n-tw", "sub-a", "tw.example.invalid", false, &[]);
        let nodes_map: HashMap<&str, &ProxyNode> = [(landing.id.as_str(), &landing)].into_iter().collect();
        let mut topology = CompiledRoutingTopology::default();
        topology
            .bindings
            .insert(landing.id.clone(), CompiledDialerBinding::GlobalPreAccel);

        let mut preaccel_cfg = catcloud_core::models::PreAccelConfig::default();
        preaccel_cfg.enabled = true;
        preaccel_cfg.auto_failover = true;
        preaccel_cfg.dispatch_strategy = catcloud_core::models::PreAccelDispatchStrategy::Fallback;
        preaccel_cfg.active_relay_id = Some("r-sh".to_string());

        let mut r_sh = mk_relay("r-sh", "Ali-SH-443", true, false);
        r_sh.server = "198.51.100.10".to_string();
        r_sh.port = 443;
        r_sh.priority = 1;
        let mut r_hz = mk_relay("r-hz", "Ali-HZ-443", true, false);
        r_hz.server = "198.51.100.20".to_string();
        r_hz.port = 443;
        r_hz.priority = 2;
        let relays = vec![r_sh.clone(), r_hz.clone()];

        let info_sh = resolve_node_silent_drop_path_info(
            &landing,
            &nodes_map,
            &topology,
            &[],
            &preaccel_cfg,
            &relays,
            1,
            &LivePreAccelCtrlState::Concrete("Ali-SH-443".to_string()),
        );
        let info_hz = resolve_node_silent_drop_path_info(
            &landing,
            &nodes_map,
            &topology,
            &[],
            &preaccel_cfg,
            &relays,
            1,
            &LivePreAccelCtrlState::Concrete("Ali-HZ-443".to_string()),
        );
        assert_ne!(
            info_sh.route_fingerprint, info_hz.route_fingerprint,
            "switching live relay A -> B under Fallback MUST change route_fingerprint"
        );
        assert!(!info_sh.preaccel_identity_uncertain);

        // Explicit fallback to DIRECT MUST change fingerprint (even for single-relay pools!) and
        // never collide with a concrete relay strike.
        let info_direct = resolve_node_silent_drop_path_info(
            &landing,
            &nodes_map,
            &topology,
            &[],
            &preaccel_cfg,
            std::slice::from_ref(&r_sh),
            1,
            &LivePreAccelCtrlState::NonSingle("DIRECT".to_string()),
        );
        let info_single_concrete = resolve_node_silent_drop_path_info(
            &landing,
            &nodes_map,
            &topology,
            &[],
            &preaccel_cfg,
            std::slice::from_ref(&r_sh),
            1,
            &LivePreAccelCtrlState::Concrete("Ali-SH-443".to_string()),
        );
        assert_ne!(
            info_direct.route_fingerprint, info_single_concrete.route_fingerprint,
            "single-relay fallback into DIRECT must isolate fingerprint from concrete relay"
        );
        assert!(info_direct.route_fingerprint.contains("non_single:DIRECT"));

        // Credential/TLS mutation on the SAME host:port MUST also invalidate fingerprint.
        let mut r_sh_rekeyed = r_sh.clone();
        r_sh_rekeyed.password = "rotated-secret-password".to_string();
        let relays_rekeyed = vec![r_sh_rekeyed, r_hz.clone()];
        let info_sh_rekeyed = resolve_node_silent_drop_path_info(
            &landing,
            &nodes_map,
            &topology,
            &[],
            &preaccel_cfg,
            &relays_rekeyed,
            1,
            &LivePreAccelCtrlState::Concrete("Ali-SH-443".to_string()),
        );
        assert_ne!(info_sh.route_fingerprint, info_sh_rekeyed.route_fingerprint);
        assert!(
            !info_sh_rekeyed
                .route_fingerprint
                .contains("rotated-secret-password"),
            "dial fingerprint must NEVER leak raw relay credentials"
        );

        // Endpoint mutation on the same relay ID/name MUST also invalidate fingerprint.
        let mut r_sh_moved = r_sh.clone();
        r_sh_moved.server = "198.51.100.99".to_string();
        let relays_moved = vec![r_sh_moved, r_hz.clone()];
        let info_sh_moved = resolve_node_silent_drop_path_info(
            &landing,
            &nodes_map,
            &topology,
            &[],
            &preaccel_cfg,
            &relays_moved,
            1,
            &LivePreAccelCtrlState::Concrete("Ali-SH-443".to_string()),
        );
        assert_ne!(info_sh.route_fingerprint, info_sh_moved.route_fingerprint);

        // Session change MUST invalidate fingerprint.
        let info_sess2 = resolve_node_silent_drop_path_info(
            &landing,
            &nodes_map,
            &topology,
            &[],
            &preaccel_cfg,
            &relays,
            2,
            &LivePreAccelCtrlState::Concrete("Ali-SH-443".to_string()),
        );
        assert_ne!(info_sh.route_fingerprint, info_sess2.route_fingerprint);

        // Unavailable controller readback MUST fail closed (`preaccel_identity_uncertain = true`)
        // for both multi-relay and single-relay pools.
        let info_unknown = resolve_node_silent_drop_path_info(
            &landing,
            &nodes_map,
            &topology,
            &[],
            &preaccel_cfg,
            &relays,
            1,
            &LivePreAccelCtrlState::Unavailable,
        );
        assert!(info_unknown.preaccel_identity_uncertain);
        let info_single_unknown = resolve_node_silent_drop_path_info(
            &landing,
            &nodes_map,
            &topology,
            &[],
            &preaccel_cfg,
            std::slice::from_ref(&r_sh),
            1,
            &LivePreAccelCtrlState::Unavailable,
        );
        assert!(info_single_unknown.preaccel_identity_uncertain);
        // Even if `enabled_relays` is empty (e.g., DB query degraded), an Unavailable controller
        // on a compiled GlobalPreAccel path MUST still fail closed (`preaccel_identity_uncertain = true`).
        let info_empty_unknown = resolve_node_silent_drop_path_info(
            &landing,
            &nodes_map,
            &topology,
            &[],
            &preaccel_cfg,
            &[],
            1,
            &LivePreAccelCtrlState::Unavailable,
        );
        assert!(info_empty_unknown.preaccel_identity_uncertain);

        // P1-3 regression: `resolve_silent_drop_override_trigger` MUST reject hits whose
        // `route_fingerprint` does not match the current active path fingerprint.
        let hit = crate::watchdog::silent_drop::SilentDropHit {
            group_id: "grp-tw".to_string(),
            node_id: "n-tw".to_string(),
            route_fingerprint: info_sh.route_fingerprint.clone(),
            uses_domestic_preaccel: true,
            routing_version: crate::commands::TopologyVersion::default(),
            sampled_at: Instant::now(),
            dropped_count: 6,
            prev_established: 8,
            distinct_procs: 3,
            distinct_hosts: 3,
            new_conn_count: 3,
            correlated_new_conn_count: 3,
            strikes_in_window: 2,
            long_window_strikes: 2,
            confirmed_for_failover: true,
            chain_front_dropped_count: 0,
            chain_front_prev_established: 0,
            escalated_from_chain_front: false,
            relay_reviewed: false,
        };
        assert!(
            resolve_silent_drop_override_trigger(
                None,
                Some(&hit),
                "n-tw",
                &info_hz.route_fingerprint,
                true,
            )
            .is_none(),
            "mismatched route_fingerprint must block SilentDropStorm override"
        );
        assert!(
            matches!(
                resolve_silent_drop_override_trigger(
                    None,
                    Some(&hit),
                    "n-tw",
                    &info_sh.route_fingerprint,
                    true,
                ),
                Some(WatchdogFailoverTrigger::SilentDropStorm { .. })
            ),
            "exact route_fingerprint match must allow SilentDropStorm override"
        );
    }

    #[test]
    fn route_fingerprint_relay_identity_parser_prevents_colon_equals_prefix_collisions_and_affinity_spill() {
        let fp_colon = "sess:1:pa:global:ri:live:r1@anytls:443:abc123=阿里云:杭州:palb:0:cflb:0:cf:";
        let fp_equals = "sess:1:pa:global:ri:live:r2@anytls:443:def456=CN=HK:443:palb:0:cflb:0:cf:";
        let fp_raw = "sess:1:pa:global:ri:live_raw:阿里云:杭州:palb:0:cflb:0:cf:";
        let fp_affinity = "sess:1:pa:aff-1:ri:pool:[1:r3@anytls:443:999]:palb:0:cflb:0:cf:";

        assert_eq!(
            extract_route_fingerprint_relay_identity(fp_colon),
            Some(RouteFingerprintRelayIdentity::Live {
                relay_id: "r1",
                endpoint_fp: "anytls:443:abc123",
                proxy_name: "阿里云:杭州",
            })
        );
        assert!(route_fingerprint_uses_concrete_relay(
            fp_colon,
            "阿里云:杭州",
            Some(("r1", "anytls:443:abc123"))
        ));
        assert!(
            !route_fingerprint_uses_concrete_relay(fp_colon, "阿里云", None),
            "prefix relay name before colon MUST NOT match full relay name"
        );
        assert!(
            !route_fingerprint_uses_concrete_relay(fp_equals, "HK", None),
            "substring after embedded `=` MUST NOT match relay name `CN=HK:443`"
        );
        assert!(route_fingerprint_uses_concrete_relay(
            fp_equals,
            "CN=HK:443",
            Some(("r2", "anytls:443:def456"))
        ));
        assert!(!route_fingerprint_uses_concrete_relay(fp_raw, "阿里云", None));
        assert!(route_fingerprint_uses_concrete_relay(
            fp_raw,
            "阿里云:杭州",
            None
        ));
        assert!(route_fingerprint_is_global_preaccel(fp_colon));
        assert!(
            !route_fingerprint_is_global_preaccel(fp_affinity),
            "independent affinity pool fingerprint must NOT be treated as global preaccel"
        );
        assert!(!route_fingerprint_uses_concrete_relay(
            fp_affinity,
            "阿里云:杭州",
            None
        ));

        // Bijective length-prefixed encoding handles literal `:palb:0:cflb:` inside relay name
        // and rejects `LiveRaw` when exact `(id, ep)` binding is requested.
        let evil_name = "Ali:palb:0:cflb:0:cf:=HZ";
        let fp_evil = format!(
            "sess:1:pa:global:ri:live:r9@anytls:443:abc#{}={evil_name}:palb:0:cflb:0:cf:",
            evil_name.len()
        );
        assert_eq!(
            extract_route_fingerprint_relay_identity(&fp_evil),
            Some(RouteFingerprintRelayIdentity::Live {
                relay_id: "r9",
                endpoint_fp: "anytls:443:abc",
                proxy_name: evil_name,
            })
        );
        assert!(route_fingerprint_uses_concrete_relay(
            &fp_evil,
            evil_name,
            Some(("r9", "anytls:443:abc"))
        ));
        assert!(!route_fingerprint_uses_concrete_relay(&fp_evil, "Ali", None));
        let fp_raw_prefixed = format!(
            "sess:1:pa:global:ri:live_raw#{}={evil_name}:palb:0:cflb:0:cf:",
            evil_name.len()
        );
        assert!(route_fingerprint_uses_concrete_relay(
            &fp_raw_prefixed,
            evil_name,
            None
        ));
        assert!(
            !route_fingerprint_uses_concrete_relay(
                &fp_raw_prefixed,
                evil_name,
                Some(("r9", "anytls:443:abc"))
            ),
            "LiveRaw must NOT satisfy exact `(id, ep)` carrier binding"
        );
        // Truncated/corrupted length prefix fails closed (`None`).
        assert_eq!(
            extract_route_fingerprint_relay_identity(
                "sess:1:pa:global:ri:live:r9@ep#999=short:palb:0:cflb:0:cf:"
            ),
            None
        );
    }

    #[test]
    fn v0325_recent_failover_departure_breaks_cross_sub_ping_pong_and_blocks_score_anchor() {
        let now = Instant::now();
        let make_node = |id: &str, name: &str, sub: &str, host: &str| ProxyNode {
            id: id.to_string(),
            sub_id: sub.to_string(),
            name: name.to_string(),
            protocol: "vless".to_string(),
            server: host.to_string(),
            port: 443,
            enabled: true,
            ..Default::default()
        };
        let active_hk = make_node("hk-ip4", "香港 04", "sub-alt", "hk4.example.net");
        let tw_02 = make_node("tw-02", "台湾 02 [A]", "sub-ys", "tw2.example.net");
        let tw_05 = make_node("tw-05", "台湾 05", "sub-ys", "tw5.example.net");
        let tw_06 = make_node("tw-06", "台湾 06", "sub-ys", "tw6.example.net");
        let tw_07 = make_node("tw-07", "台湾 07", "sub-ys", "tw7.example.net");
        let nodes = vec![
            active_hk.clone(),
            tw_02.clone(),
            tw_05.clone(),
            tw_06.clone(),
            tw_07.clone(),
        ];
        let mut topology = CompiledRoutingTopology::default();
        for n in &nodes {
            topology.node_names.insert(n.id.clone(), n.name.clone());
            topology
                .bindings
                .insert(n.id.clone(), CompiledDialerBinding::GlobalPreAccel);
        }
        let snaps: HashMap<String, ProbeSnapshot> = nodes
            .iter()
            .map(|n| {
                (
                    n.id.clone(),
                    ProbeSnapshot {
                        node_id: n.id.clone(),
                        latency_ms: Some(85.0),
                        up_mbps: Some(20.0),
                        down_mbps: Some(25.0),
                        ..Default::default()
                    },
                )
            })
            .collect();
        let scores = HashMap::from([
            ("tw-02".to_string(), 1031.0),
            ("tw-05".to_string(), 820.0),
            ("tw-06".to_string(), 810.0),
            ("tw-07".to_string(), 800.0),
        ]);
        let ranked_bucketed = vec![
            ("tw-02".to_string(), 0u8),
            ("tw-05".to_string(), 0u8),
            ("tw-06".to_string(), 0u8),
            ("tw-07".to_string(), 0u8),
        ];
        let departures = HashSet::from(["tw-02".to_string()]);
        let trigger = WatchdogFailoverTrigger::RepeatedSessionStorm {
            burst_count: 8,
            window_secs: 10,
            strikes_in_window: 1,
        };
        let ordered = prioritize_with_topology_and_pool_and_scores_and_departures(
            ranked_bucketed.clone(),
            &active_hk,
            &nodes,
            &snaps,
            &[],
            trigger,
            true,
            3,
            &topology,
            &[],
            None,
            now,
            Some(&scores),
            Some(&departures),
        );
        assert_eq!(
            ordered,
            vec!["tw-05".to_string(), "tw-06".to_string(), "tw-07".to_string()],
            "recently departed highest-score node tw-02 must yield to stable peers AND must not reclaim top-score anchor slot"
        );

        // Verify candidate trace accurately attributes 10m soft avoidance when shortlisted.
        let group = MultiGroup {
            id: "g-tw".to_string(),
            name: "台湾多选组".to_string(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: nodes.iter().map(|n| n.id.clone()).collect(),
            active_node_id: Some("hk-ip4".to_string()),
            ..Default::default()
        };
        let effective_ids: HashSet<String> = nodes.iter().map(|n| n.id.clone()).collect();
        let ranked_map: HashMap<String, u8> = ranked_bucketed.into_iter().collect();
        let shortlisted_all: HashSet<String> =
            ["tw-05", "tw-06", "tw-07", "tw-02"].into_iter().map(String::from).collect();
        let ctx = WatchdogTraceContext {
            trigger,
            preaccel_active: true,
            enabled_relays: &[],
            topology: &topology,
            groups: &[group.clone()],
            effective_node_ids: &effective_ids,
            ranked_buckets: &ranked_map,
            shortlisted_candidate_ids: &shortlisted_all,
            recent_failover_departures: Some(&departures),
        };
        let traces = build_watchdog_candidate_traces_with_context(
            &group,
            &nodes,
            &snaps,
            &NodeHealthPool::new(),
            now,
            "hk-ip4",
            &HashSet::new(),
            &[(("tw-05".into(), "台湾 05".into()), DualProbeHealth::FullHealthy(85))],
            None,
            Some("tw-05"),
            Some(&ctx),
        );
        let tw02_trace = traces.iter().find(|t| t.node_id == "tw-02").unwrap();
        assert!(
            tw02_trace.reason.contains("10 分钟内刚因故障/断流切离"),
            "expected 10m soft-avoidance explanation, got: {}",
            tw02_trace.reason
        );
    }

    #[test]
    fn v0325_same_physical_fault_domain_ranks_after_recent_cross_domain_departure_and_no_deadlock_when_all_avoided() {
        let now = Instant::now();
        let make_node = |id: &str, name: &str, sub: &str, host: &str| ProxyNode {
            id: id.to_string(),
            sub_id: sub.to_string(),
            name: name.to_string(),
            protocol: "vless".to_string(),
            server: host.to_string(),
            port: 443,
            enabled: true,
            ..Default::default()
        };
        // Active A on sub-ys host `shared-tw.example.net`.
        // - `tw-same-host`: same sub & SAME physical entry host (`provider_penalty == 2`), un-departed.
        // - `hk-departed`: cross sub & independent host (`provider_penalty == 0`), departed 5m ago.
        // - `tw-diff-host`: same sub, DIFFERENT physical host (`provider_penalty == 1`), un-departed.
        let active_a = make_node("tw-a", "台湾 A", "sub-ys", "shared-tw.example.net");
        let tw_same_host = make_node("tw-same-host", "台湾 同入口", "sub-ys", "shared-tw.example.net");
        let hk_departed = make_node("hk-departed", "香港 刚切离", "sub-alt", "hk4.example.net");
        let tw_diff_host = make_node("tw-diff-host", "台湾 异入口", "sub-ys", "tw5.example.net");
        let nodes = vec![
            active_a.clone(),
            tw_same_host.clone(),
            hk_departed.clone(),
            tw_diff_host.clone(),
        ];
        let mut topology = CompiledRoutingTopology::default();
        for n in &nodes {
            topology.node_names.insert(n.id.clone(), n.name.clone());
            topology
                .bindings
                .insert(n.id.clone(), CompiledDialerBinding::GlobalPreAccel);
        }
        let snaps: HashMap<String, ProbeSnapshot> = nodes
            .iter()
            .map(|n| {
                (
                    n.id.clone(),
                    ProbeSnapshot {
                        node_id: n.id.clone(),
                        latency_ms: Some(90.0),
                        up_mbps: Some(20.0),
                        down_mbps: Some(25.0),
                        ..Default::default()
                    },
                )
            })
            .collect();
        let ranked_bucketed = vec![
            ("tw-same-host".to_string(), 0u8),
            ("hk-departed".to_string(), 0u8),
            ("tw-diff-host".to_string(), 0u8),
        ];
        let trigger = WatchdogFailoverTrigger::RepeatedSessionStorm {
            burst_count: 8,
            window_secs: 10,
            strikes_in_window: 2,
        };
        let departures = HashSet::from(["hk-departed".to_string()]);
        let ordered = prioritize_with_topology_and_pool_and_scores_and_departures(
            ranked_bucketed.clone(),
            &active_a,
            &nodes,
            &snaps,
            &[],
            trigger,
            true,
            8,
            &topology,
            &[],
            None,
            now,
            None,
            Some(&departures),
        );
        assert_eq!(
            ordered,
            vec![
                "tw-diff-host".to_string(),
                "tw-same-host".to_string(),
                "hk-departed".to_string()
            ],
            "un-departed independent host ranks first, un-departed peers precede 10m recently-departed peers (P1-5 anti-8m-ping-pong order)"
        );

        // P1-5: Even when `tw-diff-host` is untested (`upload_tier = 1`), it still strictly beats
        // 10m recently-departed `hk-departed` (`upload_tier = 0`) because `recently_departed_soft`
        // precedes `upload_tier`.
        let mut snaps_untested_diff = snaps.clone();
        if let Some(s) = snaps_untested_diff.get_mut("tw-diff-host") {
            s.up_mbps = None;
        }
        let ordered_tier1_vs_departed = prioritize_with_topology_and_pool_and_scores_and_departures(
            vec![
                ("hk-departed".to_string(), 0u8),
                ("tw-diff-host".to_string(), 0u8),
            ],
            &active_a,
            &nodes,
            &snaps_untested_diff,
            &[],
            trigger,
            true,
            8,
            &topology,
            &[],
            None,
            now,
            None,
            Some(&departures),
        );
        assert_eq!(
            ordered_tier1_vs_departed,
            vec!["tw-diff-host".to_string(), "hk-departed".to_string()],
            "un-departed upload_tier=1 peer must strictly rank ahead of 10m recently-departed upload_tier=0 peer"
        );

        // When EVERY backup is inside the 10m soft-avoidance window, candidates remain available (no deadlock).
        let all_departed = HashSet::from([
            "tw-same-host".to_string(),
            "hk-departed".to_string(),
            "tw-diff-host".to_string(),
        ]);
        let ordered_all = prioritize_with_topology_and_pool_and_scores_and_departures(
            ranked_bucketed,
            &active_a,
            &nodes,
            &snaps,
            &[],
            trigger,
            true,
            8,
            &topology,
            &[],
            None,
            now,
            None,
            Some(&all_departed),
        );
        assert_eq!(
            ordered_all,
            vec![
                "hk-departed".to_string(),
                "tw-diff-host".to_string(),
                "tw-same-host".to_string()
            ],
            "when all peers are recently departed, cross-sub independent peer still beats same-sub and same-host without deadlocking"
        );
    }

    #[test]
    fn v0325_state_recent_failover_departure_lifecycle_and_manual_clear() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "catcloud_v0325_dep_state_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let paths = catcloud_core::paths::AppPaths::from_data_dir(tmp_dir.clone(), false)
            .expect("resolve paths");
        let storage = catcloud_core::storage::Storage::open_in_memory().expect("open mem db");
        let job_guard =
            std::sync::Arc::new(catcloud_core::process_guard::JobGuard::new().expect("job guard"));
        let st = crate::commands::AppState::new(
            paths,
            catcloud_core::models::AppConfig::default(),
            storage,
            job_guard,
        );

        st.record_recent_failover_departure("g-tw", "tw-02", Duration::from_secs(600));
        st.record_recent_failover_departure("g-jp", "jp-01", Duration::from_secs(600));
        let now = Instant::now();
        assert!(st.active_recent_failover_departures_for_group("g-tw", now).contains("tw-02"));
        assert!(!st.active_recent_failover_departures_for_group("g-tw", now).contains("jp-01"));

        // Manual clear only clears the targeted node in the targeted group.
        st.clear_recent_failover_departure_for_node("g-tw", "tw-02");
        assert!(st.active_recent_failover_departures_for_group("g-tw", now).is_empty());
        assert!(st.active_recent_failover_departures_for_group("g-jp", now).contains("jp-01"));

        // Retain prunes deleted groups and expired entries.
        st.retain_recent_failover_departures(now, &HashSet::from(["g-tw".to_string()]));
        assert!(st.active_recent_failover_departures_for_group("g-jp", now).is_empty());

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn f7_full_healthy_first_silent_drop_rejects_small_sample_and_allows_large_or_failing() {
        let mk_hit = |dropped: usize, prev: usize, cf_drop: usize, cf_prev: usize| SilentDropHit {
            group_id: "grp-tw".to_string(),
            node_id: "node-tw-01".to_string(),
            route_fingerprint: "fp-tw-01".to_string(),
            uses_domestic_preaccel: false,
            routing_version: crate::commands::TopologyVersion::default(),
            sampled_at: Instant::now(),
            dropped_count: dropped,
            prev_established: prev,
            distinct_procs: 3,
            distinct_hosts: 4,
            new_conn_count: 2,
            correlated_new_conn_count: 2,
            strikes_in_window: 1,
            long_window_strikes: 1,
            confirmed_for_failover: false,
            chain_front_dropped_count: cf_drop,
            chain_front_prev_established: cf_prev,
            escalated_from_chain_front: false,
            relay_reviewed: false,
        };

        // 1. Live incident regression: 8/8 app + 2/2 bound chain-front + FullHealthy(104ms) at 74s
        //    probation MUST NOT trigger 1st-strike fast failover (holds strike=1 for observation).
        let small_8_of_8_and_2_of_2 = mk_hit(8, 8, 2, 2);
        assert!(
            !is_severe_first_silent_drop_for_full_healthy(
                &small_8_of_8_and_2_of_2,
                Some(Duration::from_secs(74))
            ),
            "8/8 + 2/2 must NOT pass tightened FullHealthy 1st-strike threshold"
        );
        assert!(
            resolve_first_silent_drop_accelerated_trigger_strict(
                None,
                Some(&small_8_of_8_and_2_of_2),
                "node-tw-01",
                "fp-tw-01",
                DualProbeHealth::FullHealthy(104),
                true,
                Some(Duration::from_secs(74)),
                true,
                true,
            )
            .is_none(),
            "8/8 + 2/2 + FullHealthy(104ms) at 74s probation must NOT fast-switch on 1st strike"
        );

        // Even with 4/4 bound chain-front wipe, prev_established=8 (<12) stays gated on FullHealthy.
        let small_app_large_front = mk_hit(8, 8, 4, 4);
        assert!(!is_severe_first_silent_drop_for_full_healthy(
            &small_app_large_front,
            Some(Duration::from_secs(74))
        ));

        // Even with prev_established=12, chain_front=2/2 (<4) outside probation stays gated.
        let large_app_small_front = mk_hit(12, 12, 2, 2);
        assert!(!is_severe_first_silent_drop_for_full_healthy(
            &large_app_small_front,
            None
        ));

        // Pure L2 reload with NO genuine switch-in record (`None`) MUST NOT enter probation even
        // for a large 12/12 non-chain drop.
        let large_no_front = mk_hit(12, 12, 0, 0);
        assert!(!is_severe_first_silent_drop_for_full_healthy(
            &large_no_front,
            None
        ));
        assert!(!is_severe_first_silent_drop_for_full_healthy(
            &large_no_front,
            Some(Duration::from_secs(24))
        ));
        assert!(!is_severe_first_silent_drop_for_full_healthy(
            &large_no_front,
            Some(Duration::from_secs(301))
        ));

        // 2. Large-sample probation (10/12 >= 80% within 25..=300s) and large-sample total app +
        //    bound chain-front wipe (12/12 + 4/4 even outside probation) still qualify.
        let large_probation = mk_hit(10, 12, 0, 0);
        assert!(is_severe_first_silent_drop_for_full_healthy(
            &large_probation,
            Some(Duration::from_secs(25))
        ));
        assert!(is_severe_first_silent_drop_for_full_healthy(
            &large_probation,
            Some(Duration::from_secs(300))
        ));
        let large_full_chain_wipe = mk_hit(12, 12, 4, 4);
        assert!(is_severe_first_silent_drop_for_full_healthy(
            &large_full_chain_wipe,
            None
        ));
        let (_, is_fast_skip) = resolve_first_silent_drop_accelerated_trigger_strict(
            None,
            Some(&large_full_chain_wipe),
            "node-tw-01",
            "fp-tw-01",
            DualProbeHealth::FullHealthy(104),
            true,
            None,
            true,
            true,
        )
        .expect("large 12/12 + 4/4 wipe with fast standby must still accelerate");
        assert!(is_fast_skip);

        // 3. Small 8/8 sample with live TotalFailure or Degraded MUST still accelerate immediately!
        let (trig_fail, fast_skip_fail) = resolve_first_silent_drop_accelerated_trigger_strict(
            None,
            Some(&small_8_of_8_and_2_of_2),
            "node-tw-01",
            "fp-tw-01",
            DualProbeHealth::TotalFailure,
            true,
            None,
            false,
            false,
        )
        .expect("TotalFailure after 1st silent drop must still accelerate immediately");
        assert!(!fast_skip_fail);
        assert!(matches!(
            trig_fail,
            WatchdogFailoverTrigger::SilentDropStorm {
                dropped_count: 8,
                prev_established: 8,
                strikes_in_window: 1,
                ..
            }
        ));

        let (_, fast_skip_deg) = resolve_first_silent_drop_accelerated_trigger_strict(
            None,
            Some(&small_8_of_8_and_2_of_2),
            "node-tw-01",
            "fp-tw-01",
            DualProbeHealth::Degraded {
                passed_delay_ms: 140,
                failed_source: "Cloudflare",
            },
            true,
            None,
            false,
            false,
        )
        .expect("Degraded after 1st silent drop must still accelerate immediately");
        assert!(!fast_skip_deg);
    }

    #[test]
    fn stage49_watchdog_fallback_anchor_and_fast_standby_boundaries() {
        let now = Instant::now();
        let now_utc = Utc::now();
        let mk_node = |id: &str, sub: &str, host: &str| ProxyNode {
            id: id.into(),
            sub_id: sub.into(),
            name: id.into(),
            protocol: "trojan".into(),
            server: host.into(),
            port: 443,
            enabled: true,
            ..Default::default()
        };
        let mk_snap = |id: &str, up: f64, dirty_24h: u32, clean: Option<bool>| {
            let mut s = ProbeSnapshot {
                node_id: id.into(),
                tested_at: now_utc.to_rfc3339(),
                ok: true,
                latency_ms: Some(70.0),
                up_mbps: Some(up),
                down_mbps: Some(up),
                google_clean: clean,
                yt_gl: Some("TW".into()),
                cf_loc: Some("TW".into()),
                recent_google_dirty_count: dirty_24h,
                ..Default::default()
            };
            s.per_probe_ok.insert("builtin_upload".into(), true);
            s.per_probe_tested_at
                .insert("builtin_upload".into(), now_utc.to_rfc3339());
            s
        };

        let active = mk_node("p-act", "sub-a", "same.entry.invalid");
        let p1 = mk_node("p-1", "sub-a", "same.entry.invalid");
        let p2 = mk_node("p-2", "sub-a", "same.entry.invalid");
        let p3 = mk_node("p-3", "sub-a", "same.entry.invalid");
        let p4 = mk_node("p-4", "sub-a", "same.entry.invalid");
        let p5 = mk_node("p-5", "sub-b", "indep.entry.invalid");
        let fb = mk_node("fb-jp", "sub-c", "jp.entry.invalid");

        let nodes = vec![
            active.clone(),
            p1.clone(),
            p2.clone(),
            p3.clone(),
            p4.clone(),
            p5.clone(),
            fb.clone(),
        ];
        let mut snaps = HashMap::new();
        for n in &nodes {
            snaps.insert(n.id.clone(), mk_snap(&n.id, 20.0, 0, Some(true)));
        }
        let group = MultiGroup {
            id: "g-tw".into(),
            name: "TW".into(),
            member_node_ids: nodes.iter().map(|n| n.id.clone()).collect(),
            fallback_member_node_ids: vec!["fb-jp".into()],
            active_node_id: Some("p-act".into()),
            ..Default::default()
        };
        let ranked = vec![
            ("p-1".into(), 0u8),
            ("p-2".into(), 0u8),
            ("p-3".into(), 0u8),
            ("p-4".into(), 0u8),
            ("p-5".into(), 0u8),
            ("fb-jp".into(), 0u8),
        ];
        let scores: HashMap<String, f64> = [
            ("p-1".into(), 900.0),
            ("p-2".into(), 880.0),
            ("p-3".into(), 860.0),
            ("p-4".into(), 840.0),
            ("p-5".into(), 100.0), // low score triggers diversify soft demotion, still independent
            ("fb-jp".into(), 1500.0),
        ]
        .into_iter()
        .collect();
        let topo = CompiledRoutingTopology::default();
        let groups = vec![group.clone()];

        // 1. max_candidates=0 -> empty; max_candidates=1 -> keeps primary, never replaced by fallback.
        assert!(
            prioritize_with_topology_and_pool_and_scores_and_departures_and_group(
                ranked.clone(),
                &active,
                &nodes,
                &snaps,
                &[],
                WatchdogFailoverTrigger::TotalOutage { fail_count: 2 },
                false,
                0,
                &topo,
                &groups,
                None,
                now,
                Some(&scores),
                None,
                Some(&group),
                None,
            )
            .is_empty()
        );
        let cap1 = prioritize_with_topology_and_pool_and_scores_and_departures_and_group(
            ranked.clone(),
            &active,
            &nodes,
            &snaps,
            &[],
            WatchdogFailoverTrigger::TotalOutage { fail_count: 2 },
            false,
            1,
            &topo,
            &groups,
            None,
            now,
            Some(&scores),
            None,
            Some(&group),
            None,
        );
        assert_eq!(cap1.len(), 1);
        assert_ne!(cap1[0], "fb-jp");

        // 2. max_candidates=2 -> slot #1 primary, slot #2 fallback lifeline anchor.
        let cap2 = prioritize_with_topology_and_pool_and_scores_and_departures_and_group(
            ranked.clone(),
            &active,
            &nodes,
            &snaps,
            &[],
            WatchdogFailoverTrigger::TotalOutage { fail_count: 2 },
            false,
            2,
            &topo,
            &groups,
            None,
            now,
            Some(&scores),
            None,
            Some(&group),
            None,
        );
        assert_eq!(cap2.len(), 2);
        assert_ne!(cap2[0], "fb-jp");
        assert_eq!(cap2[1], "fb-jp");

        // 3. max_candidates=4 -> ALL primaries (including independent `p-5`) strictly precede
        //    fallback lifeline `fb-jp` at the tail, AND `p-5` is never clobbered whether it
        //    ranked naturally or was promoted.
        let cap4 = prioritize_with_topology_and_pool_and_scores_and_departures_and_group(
            ranked.clone(),
            &active,
            &nodes,
            &snaps,
            &[],
            WatchdogFailoverTrigger::TotalOutage { fail_count: 2 },
            false,
            4,
            &topo,
            &groups,
            None,
            now,
            Some(&scores),
            None,
            Some(&group),
            None,
        );
        assert_eq!(cap4.len(), 4);
        assert!(cap4.contains(&"p-5".to_string()));
        assert_eq!(cap4.last().map(String::as_str), Some("fb-jp"));
        assert!(
            cap4.iter().position(|id| id == "p-5").unwrap()
                < cap4.iter().position(|id| id == "fb-jp").unwrap(),
            "independent primary p-5 MUST precede fallback fb-jp in probe order: {cap4:?}"
        );

        // 3b. When independent primary `p-5` naturally occupies the 4th seat (no promotion needed),
        //     inserting `fb-jp` MUST protect `p-5`, evict a redundant same-domain primary, and
        //     keep `fb-jp` strictly at the tail!
        let natural_tail_nodes = vec![
            active.clone(),
            p1.clone(),
            p2.clone(),
            p3.clone(),
            p5.clone(),
            fb.clone(),
        ];
        let natural_tail_ranked = vec![
            ("p-1".into(), 0u8),
            ("p-2".into(), 0u8),
            ("p-3".into(), 0u8),
            ("p-5".into(), 0u8),
            ("fb-jp".into(), 0u8),
        ];
        let cap4_natural = prioritize_with_topology_and_pool_and_scores_and_departures_and_group(
            natural_tail_ranked,
            &active,
            &natural_tail_nodes,
            &snaps,
            &[],
            WatchdogFailoverTrigger::TotalOutage { fail_count: 2 },
            false,
            4,
            &topo,
            &groups,
            None,
            now,
            Some(&scores),
            None,
            Some(&group),
            None,
        );
        assert_eq!(cap4_natural.len(), 4);
        assert!(
            cap4_natural.contains(&"p-5".to_string()),
            "naturally-selected sole independent primary p-5 must NOT be overwritten by fallback anchor: {cap4_natural:?}"
        );
        assert_eq!(cap4_natural.last().map(String::as_str), Some("fb-jp"));

        // 4. Active primary with ONLY a fallback standby MUST NOT satisfy fast-clean-standby
        //    early observation-window skip!
        let only_fb_nodes = vec![active.clone(), fb.clone()];
        let only_fb_group = MultiGroup {
            id: "g-only-fb".into(),
            name: "OnlyFB".into(),
            member_node_ids: vec!["p-act".into(), "fb-jp".into()],
            fallback_member_node_ids: vec!["fb-jp".into()],
            active_node_id: Some("p-act".into()),
            ..Default::default()
        };
        let pool = NodeHealthPool::new();
        let empty_cd = HashSet::new();
        assert!(!has_verified_fast_clean_standby_with_topology_and_subs(
            &only_fb_group,
            "p-act",
            &only_fb_nodes,
            &only_fb_nodes,
            &snaps,
            &[],
            1440,
            &empty_cd,
            None,
            &pool,
            &topo,
            &[only_fb_group.clone()],
            now,
            now_utc,
            None,
        ));
    }
}
