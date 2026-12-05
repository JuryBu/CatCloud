//! Multi-group health watchdog and automatic failover engine.
//!
//! Periodically probes active nodes and round-robin backup candidates via dual independent
//! 204 origins (Google + Cloudflare), enforcing retry-before-penalize, high-throughput
//! transfer suppression, exponential backoff cooldowns, anti-ping-pong protection, and
//! atomic `watchdog-state.json` persistence.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use catcloud_core::models::{
    MultiGroup, MultiGroupMode, NodeSummary, ProbeSnapshot, ProxyMode, ProxyNode, RouteTargetMode,
    SwitchMode,
};
use catcloud_core::strategy::evaluator::evaluate_group_candidates_with_runtime;
use catcloud_core::strategy::health_pool::{
    NodeHealthPool, RuntimeDualHealth, WatchdogCandidateTrace, WatchdogCooldownNodeEntry,
    WatchdogDecisionEvent, WatchdogGroupBackoffEntry,
};
#[cfg(test)]
use catcloud_core::strategy::health_pool::{
    WatchdogStateSnapshot, read_watchdog_state_snapshot, write_watchdog_state_snapshot,
};
use tauri::{Emitter, Manager};

use crate::commands::{self, AppState};

const WATCHDOG_PROBE_PRIMARY_URL: &str = "https://www.gstatic.com/generate_204";
const WATCHDOG_PROBE_SECONDARY_URL: &str = "https://cp.cloudflare.com/generate_204";
const WATCHDOG_DEGRADED_THRESHOLD_ROUNDS: u32 = 4;
const WATCHDOG_INTERVAL_SECS: u64 = 25;
const WATCHDOG_RETRY_DELAY_MS: u64 = 1500;
const WATCHDOG_ACTIVE_PROBE_TIMEOUT_MS: u64 = 4500;
const WATCHDOG_CANDIDATE_PROBE_TIMEOUT_MS: u64 = 3500;
const WATCHDOG_SWEEP_BATCH_SIZE: usize = 3;
const WATCHDOG_SWEEP_TIMEOUT_MS: u64 = 3000;
const WATCHDOG_RECOVERY_LIMIT: usize = 2;

const WATCHDOG_STORM_BURST_WINDOW: Duration = Duration::from_secs(10);
const WATCHDOG_STORM_BURST_THRESHOLD: usize = 6;
const WATCHDOG_STORM_WAKE_COOLDOWN: Duration = Duration::from_secs(12);
const WATCHDOG_STORM_ALERT_TTL: Duration = Duration::from_secs(45);
const WATCHDOG_STORM_DIRECT_OUTAGE_WINDOW: Duration = Duration::from_secs(15);
const WATCHDOG_STORM_DIRECT_OUTAGE_SUPPRESS_THRESHOLD: usize = 3;
const WATCHDOG_STORM_STRIKE_WINDOW: Duration = Duration::from_secs(900);
const WATCHDOG_STORM_STRIKE_THRESHOLD: u32 = 2;
const WATCHDOG_STORM_MAX_TIMESTAMPS_PER_GROUP: usize = 64;
const WATCHDOG_STORM_MAX_TRACKED_GROUPS: usize = 32;
const WATCHDOG_STORM_WAKE_DEBOUNCE_MS: u64 = 1200;

/// Per-group session-storm alert emitted by `SessionStormTracker` when a proxy group suffers a
/// short burst of dial/session errors while local `DIRECT` connectivity remains healthy.
#[derive(Debug, Clone)]
pub struct SessionStormAlert {
    pub group_name: String,
    pub burst_count: usize,
    pub triggered_at: Instant,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DialLogClassification {
    Ignore,
    DirectNetworkError,
    ProxyGroupSessionError { group_name: String },
}

fn is_direct_network_error_payload(lower: &str) -> bool {
    [
        "i/o timeout",
        "context deadline exceeded",
        "network is unreachable",
        "no route to host",
        "connection refused",
        "connection reset",
        "broken pipe",
        "unexpected eof",
        "error: eof",
        "closed network connection",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

fn is_proxy_session_storm_payload(lower: &str) -> bool {
    [
        "failed to create session",
        "use of closed network connection",
        "read/write on closed pipe",
        "closed pipe",
        "broken pipe",
        "connection reset by peer",
        "unexpected eof",
        "error: eof",
        "context deadline exceeded",
        "i/o timeout",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

/// Classify a single live Mihomo log line for session-storm detection:
/// - Ignores info/debug lines, internal app events, and DNS/client cancellation noise.
/// - Extracts `DIRECT` network failures to detect and suppress physical internet outages.
/// - Extracts proxy-group dial/session burst errors (e.g., AnyTLS zombie session storms).
fn classify_mihomo_dial_log(level: &str, payload: &str) -> DialLogClassification {
    let lvl = level.trim().to_ascii_lowercase();
    if !matches!(lvl.as_str(), "warning" | "warn" | "error") {
        return DialLogClassification::Ignore;
    }
    if payload.starts_with(crate::app_log::APP_EVENT_PREFIX) {
        return DialLogClassification::Ignore;
    }
    let lower = payload.to_ascii_lowercase();
    if lower.contains("operation was canceled") || lower.contains("context canceled") {
        return DialLogClassification::Ignore;
    }

    let Some(dial_pos) = payload.find("dial ") else {
        return DialLogClassification::Ignore;
    };
    let after_dial = payload[dial_pos + 5..].trim_start();
    if after_dial.is_empty() {
        return DialLogClassification::Ignore;
    }

    let arrow_pos = after_dial.find(" --> ");
    let group_name = match after_dial.find(" (match ") {
        Some(match_pos) if arrow_pos.is_none_or(|ap| match_pos < ap) => {
            after_dial[..match_pos].trim()
        }
        _ => after_dial.split_whitespace().next().unwrap_or("").trim(),
    };
    if group_name.is_empty()
        || group_name.eq_ignore_ascii_case("REJECT")
        || group_name.eq_ignore_ascii_case("REJECT-DROP")
    {
        return DialLogClassification::Ignore;
    }

    if group_name.eq_ignore_ascii_case("DIRECT") {
        if is_direct_network_error_payload(&lower) {
            return DialLogClassification::DirectNetworkError;
        }
        return DialLogClassification::Ignore;
    }

    if is_proxy_session_storm_payload(&lower) {
        DialLogClassification::ProxyGroupSessionError {
            group_name: group_name.to_string(),
        }
    } else {
        DialLogClassification::Ignore
    }
}

/// Bounded in-memory sliding-window detector for Mihomo proxy-group session/dial storms.
#[derive(Debug, Default)]
pub struct SessionStormTracker {
    direct_errors: VecDeque<Instant>,
    group_errors: HashMap<String, VecDeque<Instant>>,
    last_triggered_at: HashMap<String, Instant>,
    pending_alerts: HashMap<String, SessionStormAlert>,
}

impl SessionStormTracker {
    pub fn new() -> Self {
        Self::default()
    }

    fn prune_deque(deque: &mut VecDeque<Instant>, now: Instant, window: Duration) {
        while let Some(&front) = deque.front() {
            if now.saturating_duration_since(front) > window {
                deque.pop_front();
            } else {
                break;
            }
        }
    }

    /// Observe one live Mihomo log line and return a `SessionStormAlert` when a proxy group
    /// breaches the 10-second burst threshold without concurrent local `DIRECT` outage signals.
    pub fn observe_log(
        &mut self,
        level: &str,
        payload: &str,
        now: Instant,
    ) -> Option<SessionStormAlert> {
        Self::prune_deque(
            &mut self.direct_errors,
            now,
            WATCHDOG_STORM_DIRECT_OUTAGE_WINDOW,
        );

        match classify_mihomo_dial_log(level, payload) {
            DialLogClassification::Ignore => None,
            DialLogClassification::DirectNetworkError => {
                if self.direct_errors.len() >= WATCHDOG_STORM_MAX_TIMESTAMPS_PER_GROUP {
                    self.direct_errors.pop_front();
                }
                self.direct_errors.push_back(now);
                if self.direct_errors.len() >= WATCHDOG_STORM_DIRECT_OUTAGE_SUPPRESS_THRESHOLD {
                    // Physical upstream internet outage detected: suppress proxy-group storm
                    // triggers so we never blame healthy nodes for local ISP disconnects.
                    self.group_errors.clear();
                    self.pending_alerts.clear();
                }
                None
            }
            DialLogClassification::ProxyGroupSessionError { group_name } => {
                if self.direct_errors.len() >= WATCHDOG_STORM_DIRECT_OUTAGE_SUPPRESS_THRESHOLD {
                    return None;
                }
                // Drop residual tail errors during the 12-second post-trigger cooldown before
                // pushing them into the sliding window, so trailing logs from an already-handled
                // burst cannot accumulate and false-trigger on a single log once cooldown ends.
                if self
                    .last_triggered_at
                    .get(&group_name)
                    .is_some_and(|last| {
                        now.saturating_duration_since(*last) < WATCHDOG_STORM_WAKE_COOLDOWN
                    })
                {
                    return None;
                }

                if !self.group_errors.contains_key(&group_name)
                    && self.group_errors.len() >= WATCHDOG_STORM_MAX_TRACKED_GROUPS
                {
                    self.group_errors.retain(|_, q| {
                        Self::prune_deque(q, now, WATCHDOG_STORM_BURST_WINDOW);
                        !q.is_empty()
                    });
                    if self.group_errors.len() >= WATCHDOG_STORM_MAX_TRACKED_GROUPS {
                        if let Some(oldest_key) = self
                            .group_errors
                            .iter()
                            .min_by_key(|(_, q)| q.back().copied())
                            .map(|(k, _)| k.clone())
                        {
                            self.group_errors.remove(&oldest_key);
                        }
                    }
                }

                let deque = self.group_errors.entry(group_name.clone()).or_default();
                Self::prune_deque(deque, now, WATCHDOG_STORM_BURST_WINDOW);
                if deque.len() >= WATCHDOG_STORM_MAX_TIMESTAMPS_PER_GROUP {
                    deque.pop_front();
                }
                deque.push_back(now);
                let burst_count = deque.len();

                if burst_count < WATCHDOG_STORM_BURST_THRESHOLD {
                    return None;
                }

                self.last_triggered_at.insert(group_name.clone(), now);
                deque.clear();

                let alert = SessionStormAlert {
                    group_name: group_name.clone(),
                    burst_count,
                    triggered_at: now,
                };
                self.pending_alerts
                    .entry(group_name)
                    .and_modify(|existing| {
                        existing.burst_count = existing.burst_count.max(alert.burst_count);
                        existing.triggered_at = alert.triggered_at;
                    })
                    .or_insert_with(|| alert.clone());
                Some(alert)
            }
        }
    }

    /// Drain unexpired pending alerts for watchdog consumption.
    pub fn drain_pending_alerts(&mut self, now: Instant) -> HashMap<String, SessionStormAlert> {
        let mut drained = std::mem::take(&mut self.pending_alerts);
        drained.retain(|_, alert| {
            now.saturating_duration_since(alert.triggered_at) <= WATCHDOG_STORM_ALERT_TTL
        });
        drained
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DualProbeHealth {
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
enum WatchdogFailoverTrigger {
    TotalOutage {
        fail_count: u32,
    },
    SustainedDegraded {
        degraded_rounds: u32,
        failed_source: &'static str,
    },
    RepeatedSessionStorm {
        burst_count: usize,
        strikes_in_window: u32,
    },
}

fn classify_dual_probe_health(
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

fn dual_health_to_runtime(health: DualProbeHealth) -> (RuntimeDualHealth, Option<f64>) {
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

fn collect_enabled_group_member_ids(group: &MultiGroup, nodes: &[ProxyNode]) -> Vec<String> {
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
    } else if matches!(group.mode, MultiGroupMode::ConditionalPool)
        || group.dynamic_filter.is_some()
    {
        for n in nodes.iter().filter(|n| n.enabled) {
            if seen.insert(n.id.as_str()) {
                out.push(n.id.clone());
            }
        }
    }
    out
}

fn collect_enabled_group_member_ids_from_summaries(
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
    } else if matches!(group.mode, MultiGroupMode::ConditionalPool)
        || group.dynamic_filter.is_some()
    {
        for n in nodes.iter().filter(|n| n.enabled) {
            if seen.insert(n.id.as_str()) {
                out.push(n.id.clone());
            }
        }
    }
    out
}

fn resolve_node_compiled_proxy(st: &AppState, nodes: &[NodeSummary], node_id: &str) -> String {
    let fallback = nodes
        .iter()
        .find(|n| n.id == node_id)
        .map(|n| n.name.as_str())
        .unwrap_or(node_id);
    st.resolve_compiled_proxy_name(node_id, fallback)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WatchdogTickDecision {
    HoldHealthy,
    HoldTransient { count: u32, threshold: u32 },
    HoldStormFirstStrike { burst_count: usize, strikes: u32 },
    HoldCooldown,
    Trigger(WatchdogFailoverTrigger),
}

/// Pure watchdog state-transition evaluator for one active-node dual-probe tick:
/// - `FullHealthy`: clears both failure/degraded counters and holds sticky.
/// - `TotalFailure`: increments `consecutive_failures`, clears `consecutive_degraded`; triggers
///   only when `count >= required_failures` AND `cooldown_elapsed`.
/// - `Degraded`: increments `consecutive_degraded`, clears `consecutive_failures`; triggers
///   only when `count >= WATCHDOG_DEGRADED_THRESHOLD_ROUNDS` AND `cooldown_elapsed`.
fn evaluate_watchdog_active_health_tick(
    health: DualProbeHealth,
    consecutive_failures: &mut u32,
    consecutive_degraded: &mut u32,
    required_failures: u32,
    cooldown_elapsed: bool,
) -> WatchdogTickDecision {
    let min_failures = required_failures.max(2);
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
fn evaluate_storm_assisted_tick(
    health: DualProbeHealth,
    storm_alert: Option<&SessionStormAlert>,
    consecutive_failures: &mut u32,
    consecutive_degraded: &mut u32,
    required_failures: u32,
    cooldown_elapsed: bool,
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
        if now.saturating_duration_since(front) > WATCHDOG_STORM_STRIKE_WINDOW {
            storm_strikes.pop_front();
        } else {
            break;
        }
    }

    let min_failures = required_failures.max(2);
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
            let strikes_in_window = storm_strikes.len() as u32;
            if !cooldown_elapsed {
                WatchdogTickDecision::HoldCooldown
            } else {
                WatchdogTickDecision::Trigger(WatchdogFailoverTrigger::RepeatedSessionStorm {
                    burst_count: alert.burst_count,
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
            let strikes_in_window = storm_strikes.len() as u32;
            if strikes_in_window < WATCHDOG_STORM_STRIKE_THRESHOLD {
                WatchdogTickDecision::HoldStormFirstStrike {
                    burst_count: alert.burst_count,
                    strikes: strikes_in_window,
                }
            } else if !cooldown_elapsed {
                WatchdogTickDecision::HoldCooldown
            } else {
                WatchdogTickDecision::Trigger(WatchdogFailoverTrigger::RepeatedSessionStorm {
                    burst_count: alert.burst_count,
                    strikes_in_window,
                })
            }
        }
    }
}

fn format_dual_probe_summary(health: DualProbeHealth) -> String {
    match health {
        DualProbeHealth::FullHealthy(ms) => format!("双源全绿（均 {ms} ms）"),
        DualProbeHealth::Degraded {
            passed_delay_ms,
            failed_source,
        } => format!("单源超时（{failed_source} 失败，另一侧通过 {passed_delay_ms} ms）"),
        DualProbeHealth::TotalFailure => "双源全挂（Google 与 Cloudflare 均失败）".to_string(),
    }
}

fn format_trigger_reason(trigger: WatchdogFailoverTrigger) -> String {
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
            strikes_in_window,
        } => {
            format!("当前节点在 15 分钟内第 {strikes_in_window} 次突发连接断流风暴（10 秒内 {burst_count} 次失败）")
        }
    }
}

/// Resolve `(close_old_override, keep_existing_connections)` for multi-group watchdog failover:
/// - `SustainedDegraded` and `RepeatedSessionStorm` always preserve live streams
///   (`Some(false)`, `true`).
/// - `TotalOutage` strictly preserves the group's `SwitchMode::{ForceCloseOld, GracefulNewOnly}`
///   policy without mutating or simplifying user-selected switch semantics.
fn resolve_watchdog_switch_close_policy(
    trigger: WatchdogFailoverTrigger,
    switch_mode: &SwitchMode,
) -> (Option<bool>, bool) {
    let close_old_override = match trigger {
        WatchdogFailoverTrigger::SustainedDegraded { .. }
        | WatchdogFailoverTrigger::RepeatedSessionStorm { .. } => Some(false),
        WatchdogFailoverTrigger::TotalOutage { .. } => None,
    };
    let keep_existing_connections = match close_old_override {
        Some(close_old) => !close_old,
        None => matches!(switch_mode, SwitchMode::GracefulNewOnly),
    };
    (close_old_override, keep_existing_connections)
}

/// Build per-candidate decision traces across every enabled member in `group`, recording why each
/// candidate was selected, passed/degraded/failed live probing, or skipped due to cooldown,
/// recent switch-out anti-ping-pong protection, hard gates, or lower rank.
#[allow(clippy::too_many_arguments)]
fn build_watchdog_candidate_traces(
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
    let member_ids = collect_enabled_group_member_ids(group, nodes);
    let eval_report = evaluate_group_candidates_with_runtime(
        group,
        nodes,
        snaps,
        Some(health_pool),
        now,
    )
    .ok();

    let mut score_map: HashMap<&str, (Option<f64>, bool, Vec<String>)> = HashMap::new();
    if let Some(ref rep) = eval_report {
        for c in rep.gate_passed.iter().chain(rep.gate_rejected.iter()) {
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

    let mut traces = Vec::with_capacity(member_ids.len());
    for mid in member_ids {
        let node_name = nodes
            .iter()
            .find(|n| n.id == mid)
            .map(|n| n.name.clone())
            .unwrap_or_else(|| mid.clone());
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
                    "实测双源探测均失败，已记入退避冷却".to_string(),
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
            if entry.is_in_cooldown(now) {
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

        traces.push(WatchdogCandidateTrace {
            node_id: mid,
            node_name,
            status: "skipped_unprobed".to_string(),
            score,
            latency_ms: live_latency,
            reason: if selected_node_id.is_some() {
                "顺位靠后，更高顺位备用已实测通过".to_string()
            } else {
                "顺位超出本轮探活上限（前 4 名）".to_string()
            },
        });
    }

    traces
}

fn build_watchdog_cooldown_entries(
    health_pool: &NodeHealthPool,
    nodes: &[ProxyNode],
    now: Instant,
) -> Vec<WatchdogCooldownNodeEntry> {
    let name_map: HashMap<&str, &str> = nodes
        .iter()
        .map(|n| (n.id.as_str(), n.name.as_str()))
        .collect();
    let hints = health_pool.build_hints_snapshot(now);
    let mut entries: Vec<WatchdogCooldownNodeEntry> = hints
        .into_iter()
        .filter(|(_, h)| h.status != "healthy" || h.cooldown_remaining_sec > 0)
        .map(|(node_id, h)| {
            let node_name = name_map
                .get(node_id.as_str())
                .copied()
                .unwrap_or(node_id.as_str())
                .to_string();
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

fn build_watchdog_backoff_entries(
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

fn format_watchdog_decision_log_line(event: &WatchdogDecisionEvent) -> String {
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
fn record_watchdog_decision_event_and_persist(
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
fn choose_verified_candidate_from_probes<T: Clone>(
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

async fn probe_compiled_proxy_delay_url(
    http_client: &reqwest::Client,
    ctrl_host: &str,
    port: u16,
    secret: &str,
    compiled_proxy: &str,
    probe_url: &str,
    timeout_ms: u64,
) -> Option<u64> {
    let encoded_proxy = commands::percent_encode_path_segment(compiled_proxy);
    let encoded_url = commands::percent_encode_path_segment(probe_url);
    let delay_url = format!(
        "http://{ctrl_host}:{port}/proxies/{encoded_proxy}/delay?url={encoded_url}&timeout={timeout_ms}"
    );
    let mut req = http_client.get(&delay_url);
    if !secret.trim().is_empty() {
        req = req.bearer_auth(secret);
    }
    match req.send().await {
        Ok(resp) if resp.status().is_success() => resp
            .json::<serde_json::Value>()
            .await
            .ok()
            .and_then(|v| v.get("delay").and_then(|d| d.as_u64()))
            .filter(|&delay| delay > 0),
        _ => None,
    }
}

async fn probe_compiled_proxy_dual_health(
    http_client: &reqwest::Client,
    ctrl_host: &str,
    port: u16,
    secret: &str,
    compiled_proxy: &str,
    timeout_ms: u64,
) -> DualProbeHealth {
    let (primary_ms, secondary_ms) = tokio::join!(
        probe_compiled_proxy_delay_url(
            http_client,
            ctrl_host,
            port,
            secret,
            compiled_proxy,
            WATCHDOG_PROBE_PRIMARY_URL,
            timeout_ms,
        ),
        probe_compiled_proxy_delay_url(
            http_client,
            ctrl_host,
            port,
            secret,
            compiled_proxy,
            WATCHDOG_PROBE_SECONDARY_URL,
            timeout_ms,
        ),
    );
    classify_dual_probe_health(primary_ms, secondary_ms)
}

/// Retry-before-penalize dual 204 health check:
/// - If the initial probe returns `FullHealthy`, return immediately.
/// - If the initial probe returns `Degraded` or `TotalFailure`, wait 1500ms and re-verify once.
///   A 2/2 `FullHealthy` re-check is treated as transient jitter (refreshes latency, zero penalty).
async fn probe_compiled_proxy_dual_health_with_retry(
    http_client: &reqwest::Client,
    ctrl_host: &str,
    port: u16,
    secret: &str,
    compiled_proxy: &str,
    timeout_ms: u64,
    shutting_down: &std::sync::atomic::AtomicBool,
) -> DualProbeHealth {
    let first = probe_compiled_proxy_dual_health(
        http_client,
        ctrl_host,
        port,
        secret,
        compiled_proxy,
        timeout_ms,
    )
    .await;
    if matches!(first, DualProbeHealth::FullHealthy(_)) || shutting_down.load(Ordering::SeqCst) {
        return first;
    }
    tokio::time::sleep(Duration::from_millis(WATCHDOG_RETRY_DELAY_MS)).await;
    if shutting_down.load(Ordering::SeqCst) {
        return first;
    }
    probe_compiled_proxy_dual_health(
        http_client,
        ctrl_host,
        port,
        secret,
        compiled_proxy,
        timeout_ms,
    )
    .await
}

/// Probe a small batch of member nodes with bounded concurrency (<= 2) and retry-before-penalize,
/// aborting immediately if shutdown, isolated speed probes, or high-throughput traffic starts.
#[allow(clippy::too_many_arguments)]
async fn probe_node_batch_bounded(
    st: &AppState,
    http_client: &reqwest::Client,
    ctrl_host: &str,
    port: u16,
    secret: &str,
    targets: &[(String, String)],
    timeout_ms: u64,
) -> Vec<(String, DualProbeHealth)> {
    let mut results = Vec::with_capacity(targets.len());
    for chunk in targets.chunks(2) {
        if st.shutting_down.load(Ordering::SeqCst)
            || st.probe_running.load(Ordering::SeqCst)
            || is_watchdog_high_throughput(st)
        {
            break;
        }
        match chunk {
            [(id0, proxy0)] => {
                let h0 = probe_compiled_proxy_dual_health_with_retry(
                    http_client,
                    ctrl_host,
                    port,
                    secret,
                    proxy0,
                    timeout_ms,
                    &st.shutting_down,
                )
                .await;
                if !st.shutting_down.load(Ordering::SeqCst)
                    && !st.probe_running.load(Ordering::SeqCst)
                    && !is_watchdog_high_throughput(st)
                {
                    results.push((id0.clone(), h0));
                }
            }
            [(id0, proxy0), (id1, proxy1)] => {
                let (h0, h1) = tokio::join!(
                    probe_compiled_proxy_dual_health_with_retry(
                        http_client,
                        ctrl_host,
                        port,
                        secret,
                        proxy0,
                        timeout_ms,
                        &st.shutting_down,
                    ),
                    probe_compiled_proxy_dual_health_with_retry(
                        http_client,
                        ctrl_host,
                        port,
                        secret,
                        proxy1,
                        timeout_ms,
                        &st.shutting_down,
                    ),
                );
                if !st.shutting_down.load(Ordering::SeqCst)
                    && !st.probe_running.load(Ordering::SeqCst)
                    && !is_watchdog_high_throughput(st)
                {
                    results.push((id0.clone(), h0));
                    results.push((id1.clone(), h1));
                }
            }
            _ => {}
        }
    }
    results
}

const WATCHDOG_HIGH_THROUGHPUT_RECOVERY_REFRESH_COOLDOWN: Duration = Duration::from_secs(20);

/// Guard #1 policy: high-throughput traffic suppresses routine periodic probing and background
/// sweeps, but MUST NEVER silently swallow confirmed session-storm alerts (`!pending_storms.is_empty()`).
fn should_suppress_watchdog_for_high_throughput(
    high_throughput: bool,
    has_pending_storms: bool,
) -> bool {
    high_throughput && !has_pending_storms
}

/// Guard #1 recovery exception: while high-throughput traffic is active (e.g. immediately after a
/// brief host internet blip self-heals), allow a throttled read-only probe for any active node
/// that still needs recovery attention (`cooldown`, `backoff_stage`, `penalty_score`, `probation`,
/// or `last_health == Failed/Degraded`) so both Mihomo Controller and CatCloud's `NodeHealthPool`
/// progress cleanly through the full recovery streak & probation back to `"healthy"` (~20-25s per
/// tick) without ever penalizing or switching live transfers.
fn should_run_high_throughput_recovery_refresh(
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

fn node_entry_needs_high_throughput_recovery(
    entry: &catcloud_core::strategy::RuntimeNodeHealth,
) -> bool {
    entry.needs_recovery_attention()
        || matches!(
            entry.last_health,
            Some(RuntimeDualHealth::Failed | RuntimeDualHealth::Degraded)
        )
}

fn is_watchdog_high_throughput(st: &AppState) -> bool {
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

fn snapshot_node_needs_high_throughput_recovery(st: &AppState, node_id: &str) -> bool {
    st.node_health_pool
        .read()
        .ok()
        .and_then(|pool| pool.get(node_id).map(node_entry_needs_high_throughput_recovery))
        .unwrap_or(false)
}

fn snapshot_node_in_cooldown(st: &AppState, node_id: &str, now: Instant) -> bool {
    st.node_health_pool
        .read()
        .ok()
        .and_then(|pool| pool.get(node_id).map(|entry| entry.is_in_cooldown(now)))
        .unwrap_or(false)
}

#[allow(clippy::too_many_arguments)]
async fn maybe_refresh_stale_unhealthy_active_nodes_during_high_throughput(
    app_h: &tauri::AppHandle,
    st: &AppState,
    cfg: &catcloud_core::models::AppConfig,
    http_client: &reqwest::Client,
    ctrl_host: &str,
    controller_port: u16,
    secret: &str,
    last_refresh_at: &mut HashMap<String, Instant>,
    failed_group_backoff_until: &mut HashMap<String, Instant>,
) {
    let targets: Vec<(String, String, Vec<String>)> = st
        .storage
        .lock()
        .ok()
        .map(|db| {
            let nodes = db.list_node_summaries().unwrap_or_default();
            if nodes.is_empty() {
                return Vec::new();
            }
            let mut out: Vec<(String, String, Vec<String>)> = Vec::new();
            let mut index_by_node: HashMap<String, usize> = HashMap::new();
            if cfg.route_mode == RouteTargetMode::Single {
                let active = cfg
                    .active_single_node_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .and_then(|id| nodes.iter().find(|n| n.id == id && n.enabled))
                    .or_else(|| nodes.iter().find(|n| n.enabled));
                if let Some(node) = active {
                    let compiled = st.resolve_compiled_proxy_name(&node.id, &node.name);
                    out.push((node.id.clone(), compiled, Vec::new()));
                }
            } else {
                let groups = db.list_multi_groups().unwrap_or_default();
                let primary_gid = cfg
                    .active_group_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .and_then(|aid| groups.iter().find(|g| g.id == aid).map(|g| g.id.clone()))
                    .or_else(|| groups.first().map(|g| g.id.clone()));
                for g in &groups {
                    let is_primary = primary_gid.as_deref() == Some(g.id.as_str());
                    if !(is_primary || g.independent_routing) {
                        continue;
                    }
                    if let Some(active_node) =
                        commands::resolve_valid_group_active_node_summary(g, &nodes)
                    {
                        if let Some(&idx) = index_by_node.get(&active_node.id) {
                            if !out[idx].2.contains(&g.id) {
                                out[idx].2.push(g.id.clone());
                            }
                        } else {
                            let compiled = st
                                .resolve_compiled_proxy_name(&active_node.id, &active_node.name);
                            index_by_node.insert(active_node.id.clone(), out.len());
                            out.push((active_node.id.clone(), compiled, vec![g.id.clone()]));
                        }
                    }
                }
            }
            out
        })
        .unwrap_or_default();

    let now = Instant::now();
    let active_ids: HashSet<&str> = targets.iter().map(|(id, _, _)| id.as_str()).collect();
    last_refresh_at.retain(|id, _| active_ids.contains(id.as_str()));

    let mut refreshed_any = false;
    for (node_id, compiled_proxy, group_ids) in targets {
        if st.shutting_down.load(Ordering::SeqCst) || st.probe_running.load(Ordering::SeqCst) {
            break;
        }
        let needs_recovery = snapshot_node_needs_high_throughput_recovery(st, &node_id);
        if !should_run_high_throughput_recovery_refresh(
            needs_recovery,
            last_refresh_at.get(&node_id).copied(),
            now,
        ) {
            continue;
        }
        last_refresh_at.insert(node_id.clone(), now);
        // Single-shot read-only probe (no retries, no penalty on failure): clears stale
        // Mihomo Controller `alive=false` and advances CatCloud `NodeHealthPool` recovery streak
        // / probation cleanly back to `"healthy"` without interrupting live transfers.
        let health = probe_compiled_proxy_dual_health(
            http_client,
            ctrl_host,
            controller_port,
            secret,
            &compiled_proxy,
            WATCHDOG_ACTIVE_PROBE_TIMEOUT_MS,
        )
        .await;
        if let DualProbeHealth::FullHealthy(avg_ms) = health {
            st.record_node_health_probe(
                &node_id,
                RuntimeDualHealth::FullHealthy,
                Some(avg_ms as f64),
            );
            let after_now = Instant::now();
            if !snapshot_node_in_cooldown(st, &node_id, after_now) {
                for gid in &group_ids {
                    failed_group_backoff_until.remove(gid);
                    st.set_group_backoff_until(gid, None);
                }
            }
            refreshed_any = true;
            tracing::info!(
                node_id = %node_id,
                proxy = %compiled_proxy,
                delay_ms = avg_ms,
                "group strategy watchdog progressed stale unhealthy recovery via read-only high-throughput probe"
            );
        }
    }
    if refreshed_any {
        commands::emit_runtime_snapshot(app_h, st);
        commands::refresh_tray(app_h, st);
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
        const MAX_FAILOVER_CANDIDATES: usize = 4;

        let mut consecutive_fail_counts: HashMap<String, u32> = HashMap::new();
        let mut consecutive_degraded_counts: HashMap<String, u32> = HashMap::new();
        let mut last_auto_switch_at: HashMap<String, Instant> = HashMap::new();
        let mut failed_group_backoff_until: HashMap<String, Instant> = HashMap::new();
        let mut last_checked_node: HashMap<String, String> = HashMap::new();
        let mut storm_strikes: HashMap<(String, String), VecDeque<Instant>> = HashMap::new();
        let mut last_ht_recovery_refresh_at: HashMap<String, Instant> = HashMap::new();

        loop {
            let wake_notify = app_h
                .try_state::<AppState>()
                .map(|st| Arc::clone(&st.watchdog_wake_notify));
            let woken_by_storm = if let Some(ref notify) = wake_notify {
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(WATCHDOG_INTERVAL_SECS)) => false,
                    _ = notify.notified() => true,
                }
            } else {
                tokio::time::sleep(Duration::from_secs(WATCHDOG_INTERVAL_SECS)).await;
                false
            };

            if woken_by_storm {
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
            // (do NOT drain pending storm alerts here so real storms survive brief probes).
            if st.probe_running.load(Ordering::SeqCst) {
                continue;
            }

            let cfg = st.snapshot_config();
            if cfg.proxy_mode == ProxyMode::Direct {
                let _ = st.drain_session_storm_alerts();
                consecutive_fail_counts.clear();
                consecutive_degraded_counts.clear();
                continue;
            }

            if !st.adapter.has_live_controller().await {
                let _ = st.drain_session_storm_alerts();
                consecutive_fail_counts.clear();
                consecutive_degraded_counts.clear();
                continue;
            }
            let rt = st.adapter.runtime_status().await;
            if !rt.running {
                let _ = st.drain_session_storm_alerts();
                consecutive_fail_counts.clear();
                consecutive_degraded_counts.clear();
                continue;
            }

            let mut pending_storms = st.drain_session_storm_alerts();
            let high_throughput = is_watchdog_high_throughput(&st);
            let has_pending_storms = !pending_storms.is_empty();

            let secret = st.adapter.controller_secret().await;
            let ctrl_host = match rt.controller_host.trim() {
                "" | "0.0.0.0" | "::" => "127.0.0.1".to_string(),
                h if h.contains(':') && !h.starts_with('[') => format!("[{h}]"),
                h => h.to_string(),
            };

            // Guard #1: suppress routine probing & reset failure counters whenever sustained
            // high-throughput traffic (>= 256 KiB/s within the 10s sliding window) is active and
            // no session-storm alert is pending. Still allow a throttled read-only recovery probe
            // for active nodes stuck in Failed/Degraded so post-outage red badges self-clear.
            if should_suppress_watchdog_for_high_throughput(high_throughput, has_pending_storms) {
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

            if woken_by_storm && !has_pending_storms {
                continue;
            }

            // When high throughput is active and we only bypassed Guard #1 due to a confirmed
            // session storm, restrict this round strictly to storm-affected groups and skip
            // unrelated read-only / background sweeps.
            let storm_only_round = woken_by_storm || (high_throughput && has_pending_storms);

            // Single-node mode: run one read-only dual 204 health check (no failover) so the
            // home page and floating capsule always receive fresh real-time latency.
            if cfg.route_mode == RouteTargetMode::Single {
                consecutive_fail_counts.clear();
                consecutive_degraded_counts.clear();
                if storm_only_round {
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
                        && !is_watchdog_high_throughput(&st)
                    {
                        let (rt_h, rt_ms) = dual_health_to_runtime(health);
                        st.record_node_health_probe(&node_id, rt_h, rt_ms);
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
                .and_then(|aid| groups.iter().find(|g| g.id == aid).map(|g| g.id.clone()))
                .or_else(|| groups.first().map(|g| g.id.clone()));

            let mut failover_groups: Vec<MultiGroup> = Vec::new();
            let mut readonly_groups: Vec<MultiGroup> = Vec::new();
            for g in &groups {
                let is_primary = primary_gid.as_deref() == Some(g.id.as_str());
                if !(is_primary || g.independent_routing) {
                    continue;
                }
                let supports_failover = matches!(
                    g.mode,
                    MultiGroupMode::StickyBest | MultiGroupMode::ConditionalPool
                ) && commands::count_enabled_group_members_from_summaries(g, &nodes) >= 2;
                if supports_failover {
                    if !failover_groups.iter().any(|existing| existing.id == g.id) {
                        failover_groups.push(g.clone());
                    }
                } else if !readonly_groups.iter().any(|existing| existing.id == g.id) {
                    readonly_groups.push(g.clone());
                }
            }

            consecutive_fail_counts
                .retain(|gid, _| failover_groups.iter().any(|g| &g.id == gid));
            consecutive_degraded_counts
                .retain(|gid, _| failover_groups.iter().any(|g| &g.id == gid));
            last_auto_switch_at.retain(|gid, _| failover_groups.iter().any(|g| &g.id == gid));
            failed_group_backoff_until.retain(|gid, until| {
                Instant::now() < *until && failover_groups.iter().any(|g| &g.id == gid)
            });
            last_checked_node.retain(|gid, _| failover_groups.iter().any(|g| &g.id == gid));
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

            if failover_groups.is_empty() && readonly_groups.is_empty() {
                continue;
            }

            let mut should_emit_runtime = false;

            // Read-only latency refresh for single-member groups and non-failover active groups
            // (skipped on targeted session-storm wakeups to keep storm probing zero-overhead).
            if !storm_only_round {
                for group in &readonly_groups {
                if st.shutting_down.load(Ordering::SeqCst)
                    || st.probe_running.load(Ordering::SeqCst)
                    || is_watchdog_high_throughput(&st)
                {
                    break;
                }
                let Some(active_node) =
                    commands::resolve_valid_group_active_node_summary(group, &nodes)
                else {
                    continue;
                };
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
                    && !is_watchdog_high_throughput(&st)
                {
                    let (rt_h, rt_ms) = dual_health_to_runtime(health);
                    st.record_node_health_probe(&active_node.id, rt_h, rt_ms);
                    commands::emit_runtime_snapshot(&app_h, &st);
                }
            }
            }

            let mut handled_any_storm_group = false;

            for group in failover_groups {
                if st.shutting_down.load(Ordering::SeqCst)
                    || st.probe_running.load(Ordering::SeqCst)
                {
                    break;
                }
                let g_proxy_name = if group.name.trim().is_empty() {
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
                if storm_alert.is_some() {
                    handled_any_storm_group = true;
                }
                if storm_only_round && storm_alert.is_none() {
                    continue;
                }
                if storm_alert.is_none() && is_watchdog_high_throughput(&st) {
                    if pending_storms.is_empty() {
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
                    last_checked_node.insert(group.id.clone(), active_node.id.clone());
                }

                let mut effective_active_id = active_node.id.clone();
                let mut probed_this_round: HashSet<String> = HashSet::new();
                let in_group_backoff = failed_group_backoff_until
                    .get(&group.id)
                    .is_some_and(|until| Instant::now() < *until);

                // Step 1: Active node dual 204 health check with retry-before-penalize (1500ms)
                // and runtime-health-aware failover when confirmed outage / sustained degradation.
                if !in_group_backoff {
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
                        break;
                    }
                    // Guard #1 (re-check): abort routine penalty & failover if high-throughput
                    // transfer started during the probe (never suppress confirmed storm alerts or
                    // skip remaining storm-affected groups still waiting in `pending_storms`).
                    if storm_alert.is_none() && is_watchdog_high_throughput(&st) {
                        tracing::debug!(
                            group = %group.name,
                            "group strategy watchdog aborted penalty/failover: high-throughput transfer active"
                        );
                        if pending_storms.is_empty() {
                            consecutive_fail_counts.clear();
                            consecutive_degraded_counts.clear();
                            break;
                        }
                        consecutive_fail_counts.remove(&group.id);
                        consecutive_degraded_counts.remove(&group.id);
                        continue;
                    }

                    let (rt_health, rt_ms) = dual_health_to_runtime(health);
                    st.record_node_health_probe(&active_node.id, rt_health, rt_ms);
                    should_emit_runtime = true;

                    let cooldown = Duration::from_secs(group.cooldown_sec.max(45));
                    let local_cooldown_elapsed = last_auto_switch_at
                        .get(&group.id)
                        .is_none_or(|last| last.elapsed() >= cooldown);
                    let shared_cooldown_elapsed = st
                        .group_last_auto_switch_elapsed(&group.id)
                        .is_none_or(|elapsed| elapsed >= cooldown);
                    let cooldown_elapsed = local_cooldown_elapsed && shared_cooldown_elapsed;
                    let required_failures = commands::group_watchdog_failure_threshold(&group);

                    let mut cur_fails = consecutive_fail_counts.get(&group.id).copied().unwrap_or(0);
                    let mut cur_degraded = consecutive_degraded_counts
                        .get(&group.id)
                        .copied()
                        .unwrap_or(0);
                    let strike_key = (group.id.clone(), active_node.id.clone());
                    let tick_decision = if storm_alert.is_some() {
                        let strikes_entry = storm_strikes.entry(strike_key).or_default();
                        evaluate_storm_assisted_tick(
                            health,
                            storm_alert.as_ref(),
                            &mut cur_fails,
                            &mut cur_degraded,
                            required_failures,
                            cooldown_elapsed,
                            strikes_entry,
                            Instant::now(),
                        )
                    } else {
                        evaluate_watchdog_active_health_tick(
                            health,
                            &mut cur_fails,
                            &mut cur_degraded,
                            required_failures,
                            cooldown_elapsed,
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

                    let failover_trigger = match tick_decision {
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
                            strikes,
                        } => {
                            st.log_app_event(
                                "warning",
                                "自动切优",
                                &format!(
                                    "分组「{}」当前节点「{}」在 10 秒内出现 {burst_count} 次连接断流风暴，实时复测已自愈（15 分钟内第 {strikes} 次观察，暂保持当前节点）",
                                    group.name, active_node.name
                                ),
                            );
                            None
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

                    if let Some(trigger) = failover_trigger {
                        // Guard #2: combine `NodeHealthPool` exponential backoff with shared
                        // per-group recently-switched-out anti-ping-pong cooldowns.
                        let rank_now = Instant::now();
                        let switch_out_cooldowns =
                            st.active_recently_switched_out_for_group(&group.id, rank_now);
                        let health_pool_snap = st.snapshot_node_health_pool();

                        // Re-read latest group, nodes, and probe snapshots under a brief sync lock
                        // before ranking up to 4 backup candidates fused with runtime health pool.
                        let candidate_plan = st.storage.lock().ok().and_then(|db| {
                            let latest_group = db.get_multi_group(&group.id).ok().flatten()?;
                            let latest_nodes = db.list_nodes().ok()?;
                            let latest_active = commands::resolve_valid_group_active_node(
                                &latest_group,
                                &latest_nodes,
                            )?;
                            if latest_active.id != active_node.id {
                                return None;
                            }
                            let node_ids: Vec<String> =
                                latest_nodes.iter().map(|n| n.id.clone()).collect();
                            let snaps = db
                                .get_probe_snapshots_batch(
                                    &node_ids,
                                    latest_group.primary_probe_id.as_deref(),
                                )
                                .unwrap_or_default();
                            let candidate_ids =
                                commands::pick_group_candidates_with_cooldown_and_runtime(
                                    &latest_group,
                                    &latest_nodes,
                                    &snaps,
                                    Some(&active_node.id),
                                    &switch_out_cooldowns,
                                    Some(&health_pool_snap),
                                    rank_now,
                                    MAX_FAILOVER_CANDIDATES,
                                );
                            if candidate_ids.is_empty() {
                                return Some((latest_group, latest_nodes, snaps, Vec::new()));
                            }
                            let candidates: Vec<(String, String, String)> = candidate_ids
                                .into_iter()
                                .map(|cid| {
                                    let cname = latest_nodes
                                        .iter()
                                        .find(|n| n.id == cid)
                                        .map(|n| n.name.clone())
                                        .unwrap_or_else(|| cid.clone());
                                    let compiled = st.resolve_compiled_proxy_name(&cid, &cname);
                                    (cid, cname, compiled)
                                })
                                .collect();
                            Some((latest_group, latest_nodes, snaps, candidates))
                        });

                        if let Some((latest_group, latest_nodes, latest_snaps, candidates)) =
                            candidate_plan
                        {
                            if candidates.is_empty() {
                                let gid = latest_group.id.clone();
                                let gname = latest_group.name.clone();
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
                                    st.record_group_auto_switch(&gid);
                                    if latest_group.fallback_policy
                                        == catcloud_core::models::FallbackPolicy::StrictCircuitBreak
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
                                                let trigger_reason_text =
                                                    format_trigger_reason(trigger);
                                                let decision_event = WatchdogDecisionEvent {
                                                    timestamp: now_utc.to_rfc3339(),
                                                    group_id: gid.clone(),
                                                    group_name: gname.clone(),
                                                    trigger_reason: format!(
                                                        "{trigger_reason_text}（其余备用节点均未通过 AI/Google 纯净度要求，严格熔断切至 REJECT）"
                                                    ),
                                                    action: "circuit_break_reject".to_string(),
                                                    from_node_id: Some(active_node.id.clone()),
                                                    from_node_name: Some(active_node.name.clone()),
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
                                                    build_watchdog_cooldown_entries(
                                                        &updated_pool,
                                                        &latest_nodes,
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
                            let trigger_reason_text = format_trigger_reason(trigger);

                            // Guard #3: sequentially dual-probe top 4 candidates outside sync locks
                            // with retry-before-penalize (`timeout=3500ms`), and run bounded
                            // pre-switch cleanliness verification (`<= 6s` total budget, max 2 live
                            // probes) so dirty/hijacked backups are skipped BEFORE switching.
                            let probed_total = candidates.len();
                            let mut probed_results: Vec<((String, String), DualProbeHealth)> =
                                Vec::with_capacity(probed_total);
                            let pre_verify_total_budget = Duration::from_secs(6);
                            let mut pre_verify_elapsed = Duration::ZERO;
                            let mut pre_verify_live_probes: usize = 0;
                            let mut rejected_dirty_backup_ids: HashSet<String> = HashSet::new();
                            for (cand_id, cand_name, cand_compiled) in candidates {
                                if st.shutting_down.load(Ordering::SeqCst)
                                    || st.probe_running.load(Ordering::SeqCst)
                                    || (storm_alert.is_none() && is_watchdog_high_throughput(&st))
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
                                    || (storm_alert.is_none() && is_watchdog_high_throughput(&st))
                                {
                                    break;
                                }
                                let (cand_rt_h, cand_rt_ms) = dual_health_to_runtime(cand_health);
                                st.record_node_health_probe(&cand_id, cand_rt_h, cand_rt_ms);
                                should_emit_runtime = true;

                                let passes_trigger_health = match cand_health {
                                    DualProbeHealth::FullHealthy(_) => true,
                                    DualProbeHealth::Degraded { .. } => {
                                        matches!(trigger, WatchdogFailoverTrigger::TotalOutage { .. })
                                    }
                                    DualProbeHealth::TotalFailure => false,
                                };

                                if passes_trigger_health {
                                    if let Some(cand_node) =
                                        latest_nodes.iter().find(|n| n.id == cand_id)
                                    {
                                        // Beyond the live-probe cap (2 backups), pass Duration::ZERO
                                        // so the 0 ms fresh-snapshot dirty check still blocks known-dirty
                                        // backups without spawning another isolated probe core.
                                        let remaining_budget = if pre_verify_live_probes < 2 {
                                            pre_verify_total_budget.saturating_sub(pre_verify_elapsed)
                                        } else {
                                            Duration::ZERO
                                        };
                                        let verify_started = Instant::now();
                                        let verify_outcome =
                                            crate::account_guard::verify_candidate_clean_before_switch(
                                                &app_h,
                                                &st,
                                                &latest_group,
                                                cand_node,
                                                latest_snaps.get(&cand_id),
                                                remaining_budget,
                                            )
                                            .await;
                                        let took = verify_started.elapsed();
                                        if remaining_budget > Duration::ZERO
                                            && took >= Duration::from_millis(50)
                                        {
                                            pre_verify_elapsed =
                                                pre_verify_elapsed.saturating_add(took);
                                            pre_verify_live_probes += 1;
                                        }
                                        match verify_outcome {
                                            crate::account_guard::PreSwitchVerifyOutcome::RiskDetected {
                                                reasons,
                                            } => {
                                                rejected_dirty_backup_ids.insert(cand_id.clone());
                                                st.log_app_event(
                                                    "warning",
                                                    "保号守卫",
                                                    &format!(
                                                        "自动切优切入前验净拦截脏备用「{cand_name}」（{}），继续检测下一候选",
                                                        reasons.join("；")
                                                    ),
                                                );
                                                continue;
                                            }
                                            crate::account_guard::PreSwitchVerifyOutcome::Inconclusive {
                                                reason,
                                            } => {
                                                tracing::info!(
                                                    "pre-switch verify inconclusive for clean-history backup '{}': {}",
                                                    cand_name,
                                                    reason
                                                );
                                            }
                                            crate::account_guard::PreSwitchVerifyOutcome::Clean => {}
                                        }
                                    }
                                }

                                let is_full = matches!(cand_health, DualProbeHealth::FullHealthy(_));
                                probed_results.push(((cand_id, cand_name), cand_health));
                                if is_full {
                                    break;
                                }
                            }

                            if let Some(((next_id, next_name), verified_delay_ms, is_full_healthy)) =
                                choose_verified_candidate_from_probes(trigger, &probed_results)
                            {
                                // Re-check latest user config and high-throughput state right
                                // before failover so we never interrupt active transfers or mode changes.
                                let latest_cfg = st.snapshot_config();
                                let ht_now = is_watchdog_high_throughput(&st);
                                let blocked_by_ht = storm_alert.is_none() && ht_now;
                                let aborted_by_env = latest_cfg.route_mode != RouteTargetMode::Group
                                    || latest_cfg.proxy_mode == ProxyMode::Direct
                                    || st.probe_running.load(Ordering::SeqCst)
                                    || blocked_by_ht;
                                if aborted_by_env {
                                    if blocked_by_ht {
                                        if pending_storms.is_empty() {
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
                                                "分组「{gname}」在备用候选探活期间已被手动切换节点，后台守护已放弃本次自动覆盖（原探测节点：{}）",
                                                active_node.name
                                            ),
                                        );
                                    } else {
                                        // Guard #5: smooth migration on partial degradation never
                                        // force-kills live streams; storm failover during high
                                        // throughput also preserves existing healthy transfers.
                                        let (mut close_old_override, mut keep_existing_connections) =
                                            resolve_watchdog_switch_close_policy(
                                                trigger,
                                                &latest_group.switch_mode,
                                            );
                                        if ht_now {
                                            close_old_override = Some(false);
                                            keep_existing_connections = true;
                                        }
                                        let expected_active = latest_group.active_node_id.as_deref();
                                        let switch_res =
                                            commands::select_group_node_in_place_checked_internal(
                                                &app_h,
                                                &st,
                                                gid.clone(),
                                                next_id.clone(),
                                                close_old_override,
                                                Some(active_node.name.clone()),
                                                expected_active,
                                            )
                                            .await;

                                        match switch_res {
                                            Ok(_) => {
                                                let now_inst = Instant::now();
                                                let now_utc = chrono::Utc::now();
                                                consecutive_fail_counts.remove(&gid);
                                                consecutive_degraded_counts.remove(&gid);
                                                failed_group_backoff_until.remove(&gid);
                                                storm_strikes
                                                    .remove(&(gid.clone(), active_node.id.clone()));
                                                if matches!(
                                                    trigger,
                                                    WatchdogFailoverTrigger::RepeatedSessionStorm { .. }
                                                ) {
                                                    st.record_node_health_probe(
                                                        &active_node.id,
                                                        RuntimeDualHealth::Degraded,
                                                        rt_ms,
                                                    );
                                                }
                                                st.set_group_backoff_until(&gid, None);
                                                last_auto_switch_at.insert(gid.clone(), now_inst);
                                                st.record_group_auto_switch(&gid);
                                                // Anti-ping-pong protection shared with account_guard:
                                                // shield the switched-out old node inside cooldown_sec.
                                                st.record_recently_switched_out(
                                                    &gid,
                                                    &active_node.id,
                                                    cooldown,
                                                );
                                                last_checked_node
                                                    .insert(gid.clone(), next_id.clone());
                                                effective_active_id = next_id.clone();
                                                should_emit_runtime = true;

                                                let health_tag = if is_full_healthy {
                                                    "双源全绿"
                                                } else {
                                                    "单源兜底"
                                                };
                                                let reason = match trigger {
                                                    WatchdogFailoverTrigger::TotalOutage {
                                                        fail_count,
                                                    } => format!(
                                                        "原节点连续 {fail_count} 次双源健康探活失败，已自动切换至{health_tag}备用节点（{verified_delay_ms} ms）"
                                                    ),
                                                    WatchdogFailoverTrigger::SustainedDegraded {
                                                        degraded_rounds,
                                                        failed_source,
                                                    } => format!(
                                                        "原节点连续 {degraded_rounds} 轮对 {failed_source} 单源超时（部分丢包），已平滑切换至{health_tag}节点（{verified_delay_ms} ms，不断开存量连接）"
                                                    ),
                                                    WatchdogFailoverTrigger::RepeatedSessionStorm {
                                                        burst_count,
                                                        strikes_in_window,
                                                    } => format!(
                                                        "原节点在 15 分钟内第 {strikes_in_window} 次突发断流风暴（10 秒内 {burst_count} 次失败），已平滑切换至{health_tag}节点（{verified_delay_ms} ms，不断开存量连接）"
                                                    ),
                                                };

                                                let updated_pool = st.snapshot_node_health_pool();
                                                let candidate_traces = build_watchdog_candidate_traces(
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
                                                    from_node_name: Some(active_node.name.clone()),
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
                                                    build_watchdog_cooldown_entries(
                                                        &updated_pool,
                                                        &latest_nodes,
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
                                                        "from_node": active_node.name,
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
                                                        "分组「{gname}」后台自动切优失败（{} -> {}）：{err}",
                                                        active_node.name, next_name
                                                    ),
                                                );
                                            }
                                        }
                                    }
                                }
                            } else if !probed_results.is_empty() || !rejected_dirty_backup_ids.is_empty() {
                                if matches!(
                                    trigger,
                                    WatchdogFailoverTrigger::RepeatedSessionStorm { .. }
                                ) && matches!(health, DualProbeHealth::FullHealthy(_))
                                {
                                    // Active node already self-healed; do not lock the whole group
                                    // into 180s outage backoff just because no better 2/2 backup
                                    // passed right now. Enter regular cooldown instead.
                                    last_auto_switch_at.insert(gid.clone(), Instant::now());
                                    st.record_group_auto_switch(&gid);
                                    st.log_app_event(
                                        "warning",
                                        "自动切优",
                                        &format!(
                                            "分组「{gname}」节点「{}」已自愈，但顺位前 {probed_total} 个备用均未通过双源全绿及纯净度复核，暂维持当前节点",
                                            active_node.name
                                        ),
                                    );
                                } else {
                                    consecutive_fail_counts.remove(&gid);
                                    consecutive_degraded_counts.remove(&gid);
                                    let now = Instant::now();
                                    let now_utc = chrono::Utc::now();
                                    let backoff_until = now + ALL_CANDIDATES_FAILED_BACKOFF;
                                    last_auto_switch_at.insert(gid.clone(), now);
                                    st.record_group_auto_switch(&gid);
                                    failed_group_backoff_until.insert(gid.clone(), backoff_until);
                                    st.set_group_backoff_until(&gid, Some(backoff_until));
                                    if latest_group.fallback_policy
                                        == catcloud_core::models::FallbackPolicy::StrictCircuitBreak
                                        && matches!(trigger, WatchdogFailoverTrigger::TotalOutage { .. })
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
                                    let candidate_traces = build_watchdog_candidate_traces(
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
                                        from_node_name: Some(active_node.name.clone()),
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
                                    let cooldown_entries = build_watchdog_cooldown_entries(
                                        &updated_pool,
                                        &latest_nodes,
                                        now,
                                    );
                                    let _ = st.record_watchdog_decision_event(
                                        decision_event,
                                        Some(active_backoffs),
                                        Some(cooldown_entries),
                                    );
                                }
                            }
                        }
                    }
                }

                if storm_only_round {
                    continue;
                }

                // Step 2: Lightweight round-robin background 204 sweep of 2-3 non-cooling backup
                // members (bounded concurrency <= 2, 3000ms timeout, retry-before-penalize).
                if st.shutting_down.load(Ordering::SeqCst)
                    || st.probe_running.load(Ordering::SeqCst)
                {
                    break;
                }
                if is_watchdog_high_throughput(&st) {
                    if pending_storms.is_empty() {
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
                        let (rt_h, rt_ms) = dual_health_to_runtime(health);
                        st.record_node_health_probe(&node_id, rt_h, rt_ms);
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
                    break;
                }
                if is_watchdog_high_throughput(&st) {
                    if pending_storms.is_empty() {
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
                        let (rt_h, rt_ms) = dual_health_to_runtime(health);
                        st.record_node_health_probe(&node_id, rt_h, rt_ms);
                        should_emit_runtime = true;
                    }
                }
            }

            if high_throughput
                && !handled_any_storm_group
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dual_probe_watchdog_classifies_health_and_blocks_half_broken_ping_pong() {
        assert_eq!(
            classify_dual_probe_health(Some(60), Some(80)),
            DualProbeHealth::FullHealthy(70)
        );
        assert_eq!(
            classify_dual_probe_health(Some(64), None),
            DualProbeHealth::Degraded {
                passed_delay_ms: 64,
                failed_source: "Cloudflare",
            }
        );
        assert_eq!(
            classify_dual_probe_health(None, Some(65)),
            DualProbeHealth::Degraded {
                passed_delay_ms: 65,
                failed_source: "Google",
            }
        );
        assert_eq!(
            classify_dual_probe_health(None, None),
            DualProbeHealth::TotalFailure
        );

        let degraded_trigger = WatchdogFailoverTrigger::SustainedDegraded {
            degraded_rounds: WATCHDOG_DEGRADED_THRESHOLD_ROUNDS,
            failed_source: "Cloudflare",
        };
        let outage_trigger = WatchdogFailoverTrigger::TotalOutage { fail_count: 2 };

        // Sustained degraded node must SKIP another degraded candidate and pick the verified 2/2 node.
        let mixed_candidates = vec![
            (
                "tw-02",
                DualProbeHealth::Degraded {
                    passed_delay_ms: 64,
                    failed_source: "Google",
                },
            ),
            ("tw-05", DualProbeHealth::FullHealthy(108)),
        ];
        assert_eq!(
            choose_verified_candidate_from_probes(degraded_trigger, &mixed_candidates),
            Some(("tw-05", 108, true))
        );

        // If NO 2/2 healthy candidate exists, a degraded node must NOT ping-pong into another degraded node.
        let only_degraded = vec![
            (
                "tw-02",
                DualProbeHealth::Degraded {
                    passed_delay_ms: 64,
                    failed_source: "Google",
                },
            ),
            ("tw-04", DualProbeHealth::TotalFailure),
        ];
        assert_eq!(
            choose_verified_candidate_from_probes(degraded_trigger, &only_degraded),
            None
        );

        // On total outage (0/2), a full-healthy backup still wins, and degraded is only last-resort fallback.
        assert_eq!(
            choose_verified_candidate_from_probes(outage_trigger, &mixed_candidates),
            Some(("tw-05", 108, true))
        );
        assert_eq!(
            choose_verified_candidate_from_probes(outage_trigger, &only_degraded),
            Some(("tw-02", 64, false))
        );
    }


    #[test]
    fn dual_health_to_runtime_and_member_collection_behave_accurately() {
        assert_eq!(
            dual_health_to_runtime(DualProbeHealth::FullHealthy(82)),
            (RuntimeDualHealth::FullHealthy, Some(82.0))
        );
        assert_eq!(
            dual_health_to_runtime(DualProbeHealth::Degraded {
                passed_delay_ms: 95,
                failed_source: "Google",
            }),
            (RuntimeDualHealth::Degraded, Some(95.0))
        );
        assert_eq!(
            dual_health_to_runtime(DualProbeHealth::TotalFailure),
            (RuntimeDualHealth::Failed, None)
        );

        let make_node = |id: &str, enabled: bool| ProxyNode {
            id: id.to_string(),
            name: format!("node-{id}"),
            enabled,
            ..Default::default()
        };
        let nodes = vec![
            make_node("a", true),
            make_node("b", false),
            make_node("c", true),
        ];
        let explicit_group = MultiGroup {
            id: "g1".to_string(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec!["a".into(), "b".into(), "a".into(), "c".into()],
            ..Default::default()
        };
        assert_eq!(
            collect_enabled_group_member_ids(&explicit_group, &nodes),
            vec!["a".to_string(), "c".to_string()]
        );

        let dynamic_pool = MultiGroup {
            id: "g2".to_string(),
            mode: MultiGroupMode::ConditionalPool,
            member_node_ids: Vec::new(),
            ..Default::default()
        };
        assert_eq!(
            collect_enabled_group_member_ids(&dynamic_pool, &nodes),
            vec!["a".to_string(), "c".to_string()]
        );

        let summaries: Vec<NodeSummary> = nodes
            .iter()
            .map(|n| NodeSummary {
                id: n.id.clone(),
                sub_id: n.sub_id.clone(),
                name: n.name.clone(),
                region_code: n.region_code.clone(),
                protocol: n.protocol.clone(),
                server: n.server.clone(),
                port: n.port,
                multiplier: n.multiplier,
                enabled: n.enabled,
                ..Default::default()
            })
            .collect();
        assert_eq!(
            collect_enabled_group_member_ids_from_summaries(&explicit_group, &summaries),
            vec!["a".to_string(), "c".to_string()]
        );
        assert_eq!(
            collect_enabled_group_member_ids_from_summaries(&dynamic_pool, &summaries),
            vec!["a".to_string(), "c".to_string()]
        );
        assert_eq!(
            commands::count_enabled_group_members_from_summaries(&explicit_group, &summaries),
            2
        );
    }


    #[test]
    fn watchdog_does_not_flap_when_business_healthy_or_single_transient_jitter() {
        let mut fails = 0u32;
        let mut degraded = 0u32;
        let required_failures = 2u32;

        // 1. Healthy dual-origin probe -> stays sticky, zero switch.
        assert_eq!(
            evaluate_watchdog_active_health_tick(
                DualProbeHealth::FullHealthy(62),
                &mut fails,
                &mut degraded,
                required_failures,
                true,
            ),
            WatchdogTickDecision::HoldHealthy
        );
        assert_eq!(fails, 0);
        assert_eq!(degraded, 0);

        // 2. Single transient total failure (1 < 2) followed by recovery -> holds and resets, never flaps.
        assert_eq!(
            evaluate_watchdog_active_health_tick(
                DualProbeHealth::TotalFailure,
                &mut fails,
                &mut degraded,
                required_failures,
                true,
            ),
            WatchdogTickDecision::HoldTransient {
                count: 1,
                threshold: 2,
            }
        );
        assert_eq!(
            evaluate_watchdog_active_health_tick(
                DualProbeHealth::FullHealthy(68),
                &mut fails,
                &mut degraded,
                required_failures,
                true,
            ),
            WatchdogTickDecision::HoldHealthy
        );
        assert_eq!(fails, 0);

        // 3. Partial single-origin timeouts (business still reachable on the other origin) for 1..3 rounds
        //    followed by recovery -> holds and resets without spurious switching.
        for round in 1..WATCHDOG_DEGRADED_THRESHOLD_ROUNDS {
            assert_eq!(
                evaluate_watchdog_active_health_tick(
                    DualProbeHealth::Degraded {
                        passed_delay_ms: 74,
                        failed_source: "Cloudflare",
                    },
                    &mut fails,
                    &mut degraded,
                    required_failures,
                    true,
                ),
                WatchdogTickDecision::HoldTransient {
                    count: round,
                    threshold: WATCHDOG_DEGRADED_THRESHOLD_ROUNDS,
                }
            );
        }
        assert_eq!(
            evaluate_watchdog_active_health_tick(
                DualProbeHealth::FullHealthy(70),
                &mut fails,
                &mut degraded,
                required_failures,
                true,
            ),
            WatchdogTickDecision::HoldHealthy
        );
        assert_eq!(degraded, 0);

        // 4. Inside cooldown window, even consecutive total failures hold to prevent ping-pong.
        let _ = evaluate_watchdog_active_health_tick(
            DualProbeHealth::TotalFailure,
            &mut fails,
            &mut degraded,
            required_failures,
            false,
        );
        assert_eq!(
            evaluate_watchdog_active_health_tick(
                DualProbeHealth::TotalFailure,
                &mut fails,
                &mut degraded,
                required_failures,
                false,
            ),
            WatchdogTickDecision::HoldCooldown
        );
    }


    #[test]
    fn watchdog_switches_to_verified_backup_and_persists_structured_event_on_sustained_outage() {
        let tmp = std::env::temp_dir().join(format!(
            "catcloud_watchdog_event_test_{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&tmp).expect("create temp dir");

        let make_node = |id: &str, name: &str| ProxyNode {
            id: id.to_string(),
            name: name.to_string(),
            region_code: "TW".to_string(),
            protocol: "vless".to_string(),
            server: "203.0.113.10".to_string(),
            port: 443,
            multiplier: 1.0,
            enabled: true,
            ..Default::default()
        };
        let nodes = vec![
            make_node("n-active", "TW-Primary"),
            make_node("n-old-cool", "JP-RecentlySwitchedOut"),
            make_node("n-bad-bak", "SG-Backup-Down"),
            make_node("n-good-bak", "HK-Backup-Healthy"),
        ];
        let group = MultiGroup {
            id: "grp-ai".to_string(),
            name: "AI主力组".to_string(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec![
                "n-active".into(),
                "n-old-cool".into(),
                "n-bad-bak".into(),
                "n-good-bak".into(),
            ],
            active_node_id: Some("n-active".to_string()),
            switch_mode: SwitchMode::GracefulNewOnly,
            cooldown_sec: 60,
            ..Default::default()
        };
        let mut snaps = HashMap::new();
        for (nid, up, lat) in [
            ("n-active", 12.0, 50.0),
            ("n-old-cool", 18.0, 45.0),
            ("n-bad-bak", 15.0, 55.0),
            ("n-good-bak", 14.0, 60.0),
        ] {
            snaps.insert(
                nid.to_string(),
                ProbeSnapshot {
                    node_id: nid.to_string(),
                    ok: true,
                    up_mbps: Some(up),
                    down_mbps: Some(120.0),
                    latency_ms: Some(lat),
                    google_clean: Some(true),
                    keepalive_60s_ok: Some(true),
                    ..Default::default()
                },
            );
        }

        // 1. Sustained dual-origin outage hits threshold (2/2) with cooldown elapsed -> triggers failover.
        let mut fails = 0u32;
        let mut degraded = 0u32;
        assert_eq!(
            evaluate_watchdog_active_health_tick(
                DualProbeHealth::TotalFailure,
                &mut fails,
                &mut degraded,
                2,
                true,
            ),
            WatchdogTickDecision::HoldTransient {
                count: 1,
                threshold: 2,
            }
        );
        let trigger = match evaluate_watchdog_active_health_tick(
            DualProbeHealth::TotalFailure,
            &mut fails,
            &mut degraded,
            2,
            true,
        ) {
            WatchdogTickDecision::Trigger(t) => t,
            other => panic!("expected Trigger on 2nd failure, got {other:?}"),
        };
        assert_eq!(trigger, WatchdogFailoverTrigger::TotalOutage { fail_count: 2 });

        // 2. Recently switched-out old node is shielded from ping-pong candidate ranking.
        let now = Instant::now();
        let mut pool = NodeHealthPool::new();
        pool.record_probe_result("n-active", RuntimeDualHealth::Failed, None, now);
        let switch_out_cooldowns: HashSet<String> =
            ["n-old-cool".to_string()].into_iter().collect();
        let ranked = commands::pick_group_candidates_with_cooldown_and_runtime(
            &group,
            &nodes,
            &snaps,
            Some("n-active"),
            &switch_out_cooldowns,
            Some(&pool),
            now,
            4,
        );
        assert!(
            !ranked.contains(&"n-old-cool".to_string()),
            "recently switched-out node must be excluded during cooldown window: {ranked:?}"
        );
        assert_eq!(ranked, vec!["n-bad-bak".to_string(), "n-good-bak".to_string()]);

        // 3. Live probing: n-bad-bak fails, n-good-bak passes 2/2 -> decisively selects n-good-bak.
        pool.record_probe_result("n-bad-bak", RuntimeDualHealth::Failed, None, now);
        pool.record_probe_result("n-good-bak", RuntimeDualHealth::FullHealthy, Some(58.0), now);
        let probed_results = vec![
            (
                ("n-bad-bak".to_string(), "SG-Backup-Down".to_string()),
                DualProbeHealth::TotalFailure,
            ),
            (
                ("n-good-bak".to_string(), "HK-Backup-Healthy".to_string()),
                DualProbeHealth::FullHealthy(58),
            ),
        ];
        let ((chosen_id, chosen_name), delay_ms, full_healthy) =
            choose_verified_candidate_from_probes(trigger, &probed_results)
                .expect("verified backup must be selected");
        assert_eq!(chosen_id, "n-good-bak");
        assert_eq!(chosen_name, "HK-Backup-Healthy");
        assert_eq!(delay_ms, 58);
        assert!(full_healthy);

        // 4. Construct structured decision event and atomically persist `watchdog-state.json`.
        let traces = build_watchdog_candidate_traces(
            &group,
            &nodes,
            &snaps,
            &pool,
            now,
            "n-active",
            &switch_out_cooldowns,
            &probed_results,
            None,
            Some(&chosen_id),
        );
        assert_eq!(traces.len(), 4);
        assert_eq!(
            traces
                .iter()
                .find(|t| t.node_id == "n-old-cool")
                .map(|t| t.status.as_str()),
            Some("skipped_recently_switched_out")
        );
        assert_eq!(
            traces
                .iter()
                .find(|t| t.node_id == "n-bad-bak")
                .map(|t| t.status.as_str()),
            Some("probed_failed")
        );
        assert_eq!(
            traces
                .iter()
                .find(|t| t.node_id == "n-good-bak")
                .map(|t| t.status.as_str()),
            Some("selected")
        );

        let event = WatchdogDecisionEvent {
            timestamp: chrono::Utc::now().to_rfc3339(),
            group_id: group.id.clone(),
            group_name: group.name.clone(),
            trigger_reason: format_trigger_reason(trigger),
            action: "switch_node".to_string(),
            from_node_id: Some("n-active".to_string()),
            from_node_name: Some("TW-Primary".to_string()),
            to_node_id: Some(chosen_id.clone()),
            to_node_name: Some(chosen_name.clone()),
            current_probe_summary: format_dual_probe_summary(DualProbeHealth::TotalFailure),
            candidates: traces,
            next_recheck_at: Some((chrono::Utc::now() + chrono::Duration::seconds(60)).to_rfc3339()),
            keep_existing_connections: true,
        };
        let log_line = format_watchdog_decision_log_line(&event);
        assert!(log_line.contains("AI主力组"));
        assert!(log_line.contains("TW-Primary -> HK-Backup-Healthy"));
        assert!(log_line.contains("skipped_recently_switched_out"));

        let mut snapshot = WatchdogStateSnapshot::default();
        let cooldown_entries = build_watchdog_cooldown_entries(&pool, &nodes, now);
        assert!(cooldown_entries.iter().any(|c| c.node_id == "n-active"));
        assert!(cooldown_entries.iter().any(|c| c.node_id == "n-bad-bak"));

        // Persist 22 events to verify atomic disk persistence + 20-event ring cap.
        for _ in 0..22 {
            record_watchdog_decision_event_and_persist(
                &tmp,
                &mut snapshot,
                event.clone(),
                Vec::new(),
                cooldown_entries.clone(),
            )
            .expect("persist watchdog-state.json");
        }
        let reloaded =
            read_watchdog_state_snapshot(&tmp).expect("read persisted watchdog-state.json");
        assert_eq!(reloaded.recent_events.len(), 20);
        let last = reloaded.recent_events.last().unwrap();
        assert_eq!(last.action, "switch_node");
        assert_eq!(last.from_node_id.as_deref(), Some("n-active"));
        assert_eq!(last.to_node_id.as_deref(), Some("n-good-bak"));
        assert!(last.keep_existing_connections);
        assert!(last.next_recheck_at.is_some());
        assert_eq!(last.candidates.len(), 4);
        assert!(!reloaded.cooldown_nodes.is_empty());

        let _ = std::fs::remove_dir_all(&tmp);
    }


    #[test]
    fn watchdog_switch_policy_preserves_both_switch_modes_and_failure_threshold_floor() {
        use catcloud_core::models::TriggerRule;

        let degraded = WatchdogFailoverTrigger::SustainedDegraded {
            degraded_rounds: 4,
            failed_source: "Google",
        };
        let outage = WatchdogFailoverTrigger::TotalOutage { fail_count: 2 };

        // Partial degradation always keeps existing live connections regardless of switch_mode.
        assert_eq!(
            resolve_watchdog_switch_close_policy(degraded, &SwitchMode::ForceCloseOld),
            (Some(false), true)
        );
        assert_eq!(
            resolve_watchdog_switch_close_policy(degraded, &SwitchMode::GracefulNewOnly),
            (Some(false), true)
        );

        // Total outage strictly preserves both SwitchMode options without regression.
        assert_eq!(
            resolve_watchdog_switch_close_policy(outage, &SwitchMode::ForceCloseOld),
            (None, false)
        );
        assert_eq!(
            resolve_watchdog_switch_close_policy(outage, &SwitchMode::GracefulNewOnly),
            (None, true)
        );

        // SwitchMode serialization contract remains untouched.
        assert_eq!(
            serde_json::to_string(&SwitchMode::ForceCloseOld).unwrap(),
            "\"force_close_old\""
        );
        assert_eq!(
            serde_json::to_string(&SwitchMode::GracefulNewOnly).unwrap(),
            "\"graceful_new_only\""
        );

        // Failure threshold guard stays clamped at >= 2.
        let mut group = MultiGroup::default();
        assert!(commands::group_watchdog_failure_threshold(&group) >= 2);
        group.trigger_rules = vec![TriggerRule {
            expr: "ok == 0".to_string(),
            consecutive_failures: 1,
            bypass_cooldown_on_disconnect: true,
        }];
        assert_eq!(commands::group_watchdog_failure_threshold(&group), 2);
        group.trigger_rules = vec![TriggerRule {
            expr: "ok == 0".to_string(),
            consecutive_failures: 3,
            bypass_cooldown_on_disconnect: true,
        }];
        assert_eq!(commands::group_watchdog_failure_threshold(&group), 3);
    }


    #[test]
    fn session_storm_tracker_detects_burst_ignores_dns_noise_and_suppresses_direct_outage() {
        // 1. Log classification accurately separates proxy-group AnyTLS bursts, DIRECT network
        //    failures, and benign DNS race cancellations.
        assert_eq!(
            classify_mihomo_dial_log(
                "warning",
                "[TCP] dial 测试多选组 (match Match/) 198.18.0.1:50123 --> api.github.com:443 error: failed to create session: use of closed network connection"
            ),
            DialLogClassification::ProxyGroupSessionError {
                group_name: "测试多选组".to_string()
            }
        );
        assert_eq!(
            classify_mihomo_dial_log(
                "warning",
                "[TCP] dial DIRECT (match DomainSuffix/qq.com) 198.18.0.1:50124 --> oth.eve.mdt.qq.com:8081 error: dial tcp 203.0.113.10:8081: i/o timeout"
            ),
            DialLogClassification::DirectNetworkError
        );
        assert_eq!(
            classify_mihomo_dial_log(
                "warning",
                "[TCP] dial DIRECT 198.18.0.1:50125 --> 120.53.53.53:853 error: i/o timeout"
            ),
            DialLogClassification::DirectNetworkError
        );
        assert_eq!(
            classify_mihomo_dial_log(
                "warning",
                "[TCP] dial DIRECT 198.18.0.1:50126 --> 223.5.5.5:853 error: operation was canceled"
            ),
            DialLogClassification::Ignore
        );
        assert_eq!(
            classify_mihomo_dial_log(
                "info",
                "[TCP] dial 测试多选组 (match Match/) 198.18.0.1:50123 --> api.github.com:443 error: failed to create session"
            ),
            DialLogClassification::Ignore
        );

        // 2. Six burst errors within 10s trigger exactly once, then throttle for 12s.
        let mut tracker = SessionStormTracker::new();
        let t0 = Instant::now();
        let line = "[TCP] dial 测试多选组 (match Match/) 198.18.0.1:50123 --> api.github.com:443 error: failed to create session: io: read/write on closed pipe";
        for i in 0..5 {
            assert!(
                tracker
                    .observe_log("warning", line, t0 + Duration::from_millis(i * 500))
                    .is_none(),
                "must not fire before threshold 6"
            );
        }
        let alert = tracker
            .observe_log("warning", line, t0 + Duration::from_secs(3))
            .expect("6th burst error must emit storm alert");
        assert_eq!(alert.group_name, "测试多选组");
        assert_eq!(alert.burst_count, 6);

        // Immediate follow-up burst within 12s wake cooldown is throttled.
        for i in 0..8 {
            assert!(
                tracker
                    .observe_log("warning", line, t0 + Duration::from_secs(5) + Duration::from_millis(i * 100))
                    .is_none()
            );
        }
        let drained = tracker.drain_pending_alerts(t0 + Duration::from_secs(6));
        assert!(drained.contains_key("测试多选组"));
        assert!(tracker.drain_pending_alerts(t0 + Duration::from_secs(7)).is_empty());

        // 3. Physical upstream internet outage (>= 3 DIRECT failures in 15s) suppresses storm alerts.
        let t1 = t0 + Duration::from_secs(40);
        let direct_line = "[TCP] dial DIRECT 198.18.0.1:50200 --> 120.53.53.53:853 error: i/o timeout";
        for i in 0..3 {
            assert!(
                tracker
                    .observe_log("warning", direct_line, t1 + Duration::from_millis(i * 300))
                    .is_none()
            );
        }
        for i in 0..10 {
            assert!(
                tracker
                    .observe_log("warning", line, t1 + Duration::from_secs(2) + Duration::from_millis(i * 100))
                    .is_none(),
                "proxy storm must be suppressed while DIRECT is failing"
            );
        }
        assert!(tracker.drain_pending_alerts(t1 + Duration::from_secs(4)).is_empty());
    }


    #[test]
    fn storm_assisted_tick_observes_first_self_healed_strike_and_migrates_gracefully_on_repeat() {
        let t0 = Instant::now();
        let mut fails = 0u32;
        let mut degraded = 0u32;
        let mut strikes = VecDeque::new();
        let alert = SessionStormAlert {
            group_name: "测试多选组".to_string(),
            burst_count: 14,
            triggered_at: t0,
        };

        // 1. First self-healed storm strike -> observe & hold, never flap on a one-off blip.
        assert_eq!(
            evaluate_storm_assisted_tick(
                DualProbeHealth::FullHealthy(142),
                Some(&alert),
                &mut fails,
                &mut degraded,
                2,
                true,
                &mut strikes,
                t0,
            ),
            WatchdogTickDecision::HoldStormFirstStrike {
                burst_count: 14,
                strikes: 1,
            }
        );

        // 2. Second self-healed storm within 15 minutes -> triggers RepeatedSessionStorm.
        let alert2 = SessionStormAlert {
            group_name: "测试多选组".to_string(),
            burst_count: 18,
            triggered_at: t0 + Duration::from_secs(300),
        };
        assert_eq!(
            evaluate_storm_assisted_tick(
                DualProbeHealth::FullHealthy(148),
                Some(&alert2),
                &mut fails,
                &mut degraded,
                2,
                true,
                &mut strikes,
                t0 + Duration::from_secs(300),
            ),
            WatchdogTickDecision::Trigger(WatchdogFailoverTrigger::RepeatedSessionStorm {
                burst_count: 18,
                strikes_in_window: 2,
            })
        );

        // 3. Storm + active node actually dead right now -> immediate TotalOutage escalation
        //    without waiting another 25s tick.
        let mut fails2 = 0u32;
        let mut degraded2 = 0u32;
        let mut strikes2 = VecDeque::new();
        assert_eq!(
            evaluate_storm_assisted_tick(
                DualProbeHealth::TotalFailure,
                Some(&alert),
                &mut fails2,
                &mut degraded2,
                2,
                true,
                &mut strikes2,
                t0,
            ),
            WatchdogTickDecision::Trigger(WatchdogFailoverTrigger::TotalOutage { fail_count: 2 })
        );
    }


    #[test]
    fn repeated_session_storm_policy_forces_graceful_and_full_healthy_only() {
        let storm_trigger = WatchdogFailoverTrigger::RepeatedSessionStorm {
            burst_count: 12,
            strikes_in_window: 2,
        };
        // Always preserves live connections even when group switch_mode is ForceCloseOld.
        assert_eq!(
            resolve_watchdog_switch_close_policy(storm_trigger, &SwitchMode::ForceCloseOld),
            (Some(false), true)
        );
        assert_eq!(
            resolve_watchdog_switch_close_policy(storm_trigger, &SwitchMode::GracefulNewOnly),
            (Some(false), true)
        );

        // Only accepts 2/2 FullHealthy backups; refuses to migrate into a half-broken node.
        let only_degraded = vec![(
            "tw-degraded",
            DualProbeHealth::Degraded {
                passed_delay_ms: 88,
                failed_source: "Google",
            },
        )];
        assert_eq!(
            choose_verified_candidate_from_probes(storm_trigger, &only_degraded),
            None
        );

        let with_healthy = vec![
            (
                "tw-degraded",
                DualProbeHealth::Degraded {
                    passed_delay_ms: 88,
                    failed_source: "Google",
                },
            ),
            ("jp-healthy", DualProbeHealth::FullHealthy(76)),
        ];
        assert_eq!(
            choose_verified_candidate_from_probes(storm_trigger, &with_healthy),
            Some(("jp-healthy", 76, true))
        );
    }

    #[test]
    fn high_throughput_guard_never_swallows_storms_and_allows_throttled_stale_unhealthy_recovery() {
        // 1. Routine high-throughput rounds stay suppressed when no session storm is pending.
        assert!(should_suppress_watchdog_for_high_throughput(true, false));
        assert!(!should_suppress_watchdog_for_high_throughput(false, false));
        // 2. Confirmed session-storm alerts MUST bypass high-throughput suppression.
        assert!(!should_suppress_watchdog_for_high_throughput(true, true));
        assert!(!should_suppress_watchdog_for_high_throughput(false, true));

        // 3. During high-throughput suppression, any active node that still needs recovery
        //    attention (Failed/Degraded/cooldown/probation) qualifies for read-only recovery
        //    probes throttled to 20s until NodeHealthPool returns all the way to "healthy".
        let t0 = Instant::now();
        assert!(!should_run_high_throughput_recovery_refresh(false, None, t0));
        assert!(should_run_high_throughput_recovery_refresh(true, None, t0));
        assert!(!should_run_high_throughput_recovery_refresh(
            true,
            Some(t0),
            t0 + Duration::from_secs(19),
        ));
        assert!(should_run_high_throughput_recovery_refresh(
            true,
            Some(t0),
            t0 + Duration::from_secs(20),
        ));

        // 4. Full NodeHealthPool state-machine progression under sustained high throughput:
        //    Failed (cooldown) -> FullHealthy #1 (still cooldown, must NOT stop refreshing!)
        //    -> FullHealthy #2 (probation, still needs 1 more tick) -> FullHealthy #3 (healthy).
        let mut pool = catcloud_core::strategy::NodeHealthPool::new();
        pool.record_probe_result("tw04", RuntimeDualHealth::Failed, None, t0);
        let e0 = pool.get("tw04").expect("entry exists after Failed");
        assert_eq!(e0.status_label(t0), "cooldown");
        assert!(node_entry_needs_high_throughput_recovery(e0));

        let t1 = t0 + Duration::from_secs(25);
        pool.record_probe_result("tw04", RuntimeDualHealth::FullHealthy, Some(141.0), t1);
        let e1 = pool.get("tw04").expect("entry after 1st FullHealthy");
        assert_eq!(e1.status_label(t1), "cooldown");
        assert!(
            node_entry_needs_high_throughput_recovery(e1),
            "must keep refreshing after 1st FullHealthy while cooldown/backoff_stage still active"
        );

        let t2 = t1 + Duration::from_secs(25);
        pool.record_probe_result("tw04", RuntimeDualHealth::FullHealthy, Some(138.0), t2);
        let e2 = pool.get("tw04").expect("entry after 2nd FullHealthy");
        assert!(!e2.is_in_cooldown(t2), "2nd FullHealthy must lift cooldown");
        assert_eq!(e2.status_label(t2), "probation");
        assert!(
            node_entry_needs_high_throughput_recovery(e2),
            "must keep refreshing through probation until fully healthy"
        );

        let t3 = t2 + Duration::from_secs(25);
        pool.record_probe_result("tw04", RuntimeDualHealth::FullHealthy, Some(135.0), t3);
        let e3 = pool.get("tw04").expect("entry after 3rd FullHealthy");
        assert_eq!(e3.status_label(t3), "healthy");
        assert!(
            !node_entry_needs_high_throughput_recovery(e3),
            "fully recovered healthy node must stop high-throughput recovery probes"
        );
    }

    #[test]
    fn session_storm_cooldown_drops_tail_packets_preventing_single_log_false_retrigger() {
        let mut tracker = SessionStormTracker::new();
        let t0 = Instant::now();
        let line = "[TCP] dial 测试多选组 (match Match/) 198.18.0.1:50123 --> api.github.com:443 error: failed to create session: use of closed network connection";

        // 1. Trigger first storm within t=0..2s (6 errors, alert emitted at t=2s; 12s cooldown runs until t=14s).
        for i in 0..5 {
            assert!(
                tracker
                    .observe_log("warning", line, t0 + Duration::from_millis(i * 400))
                    .is_none()
            );
        }
        let first = tracker
            .observe_log("warning", line, t0 + Duration::from_secs(2))
            .expect("6th log at t=2s must trigger 1st storm");
        assert_eq!(first.burst_count, 6);

        // 2. Residual tail logs arrive during t=5..8s (still inside the 12s cooldown, yet <= 10s
        //    before t=15s). They MUST be dropped before entering the sliding window.
        for sec in 5..=8 {
            for sub in 0..2 {
                assert!(
                    tracker
                        .observe_log(
                            "warning",
                            line,
                            t0 + Duration::from_secs(sec) + Duration::from_millis(sub * 200),
                        )
                        .is_none(),
                    "tail logs inside 12s cooldown must be dropped"
                );
            }
        }

        // 3. At t=15s (just past the 12s cooldown), a single isolated error MUST NOT re-trigger
        //    using leftover tail packets from t=5..8s.
        assert!(
            tracker
                .observe_log("warning", line, t0 + Duration::from_secs(15))
                .is_none(),
            "isolated single log at t=15s must NOT trigger 2nd storm via stale cooldown tail packets"
        );
    }

    #[test]
    fn session_storm_12s_cooldown_retriggers_promptly_on_sustained_burst() {
        let mut tracker = SessionStormTracker::new();
        let t0 = Instant::now();
        let line = "[TCP] dial 测试多选组 (match Match/) 198.18.0.1:50123 --> api.github.com:443 error: failed to create session: io: read/write on closed pipe";

        // 1. Trigger 1st storm at t=0.5s (12s cooldown expires at t=12.5s).
        for i in 0..5 {
            assert!(
                tracker
                    .observe_log("warning", line, t0 + Duration::from_millis(i * 100))
                    .is_none()
            );
        }
        let first = tracker
            .observe_log("warning", line, t0 + Duration::from_millis(500))
            .expect("initial burst must trigger 1st storm");
        assert_eq!(first.burst_count, 6);

        // 2. Errors continue through cooldown (t=2..11s) -> throttled & dropped.
        for sec in 2..=11 {
            assert!(
                tracker
                    .observe_log("warning", line, t0 + Duration::from_secs(sec))
                    .is_none()
            );
        }

        // 3. Sustained burst continues after cooldown (t=13..22s): first 5 fresh errors accumulate
        //    at t=13..17s, and the 6th fresh error at t=18s (earlier than legacy 20s cooldown)
        //    promptly triggers the 2nd storm alert.
        for sec in 13..=17 {
            assert!(
                tracker
                    .observe_log("warning", line, t0 + Duration::from_secs(sec))
                    .is_none(),
                "fresh errors 1..5 after cooldown must not fire prematurely"
            );
        }
        let second = tracker
            .observe_log("warning", line, t0 + Duration::from_secs(18))
            .expect("6th fresh error after 12s cooldown must promptly trigger 2nd storm alert");
        assert_eq!(second.group_name, "测试多选组");
        assert_eq!(second.burst_count, 6);
    }
}
