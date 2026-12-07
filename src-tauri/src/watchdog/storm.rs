use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use super::{
    WATCHDOG_STORM_ALERT_TTL, WATCHDOG_STORM_BURST_THRESHOLD, WATCHDOG_STORM_BURST_WINDOW,
    WATCHDOG_STORM_DIRECT_OUTAGE_SUPPRESS_THRESHOLD, WATCHDOG_STORM_DIRECT_OUTAGE_WINDOW,
    WATCHDOG_STORM_MAX_TIMESTAMPS_PER_GROUP, WATCHDOG_STORM_MAX_TRACKED_GROUPS,
    WATCHDOG_STORM_SUSTAINED_THRESHOLD, WATCHDOG_STORM_SUSTAINED_WINDOW,
    WATCHDOG_STORM_WAKE_COOLDOWN,
};

/// Per-group session-storm alert emitted by `SessionStormTracker` when a proxy group suffers a
/// short burst (10s) or sustained drip (180s) of dial/session errors while local `DIRECT`
/// connectivity remains healthy.
#[derive(Debug, Clone)]
pub struct SessionStormAlert {
    pub group_name: String,
    pub burst_count: usize,
    pub window_secs: u64,
    pub triggered_at: Instant,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum DialLogClassification {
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
pub(super) fn classify_mihomo_dial_log(level: &str, payload: &str) -> DialLogClassification {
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
    sustained_group_errors: HashMap<String, VecDeque<Instant>>,
    last_triggered_at: HashMap<String, Instant>,
    pending_alerts: HashMap<String, SessionStormAlert>,
    relay_failover_suppress_until: Option<Instant>,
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
                    self.sustained_group_errors.clear();
                    self.pending_alerts.clear();
                }
                None
            }
            DialLogClassification::ProxyGroupSessionError { group_name } => {
                if self.direct_errors.len() >= WATCHDOG_STORM_DIRECT_OUTAGE_SUPPRESS_THRESHOLD {
                    return None;
                }
                if self
                    .relay_failover_suppress_until
                    .is_some_and(|until| now < until)
                {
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
                            self.sustained_group_errors.remove(&oldest_key);
                        }
                    }
                }

                // Independently prune and bound `sustained_group_errors` (180s) and
                // `last_triggered_at` (12s cooldown) so distinct group names arriving >10s apart
                // can never grow these maps unboundedly.
                if !self.sustained_group_errors.contains_key(&group_name)
                    && self.sustained_group_errors.len() >= WATCHDOG_STORM_MAX_TRACKED_GROUPS
                {
                    self.sustained_group_errors.retain(|_, q| {
                        Self::prune_deque(q, now, WATCHDOG_STORM_SUSTAINED_WINDOW);
                        !q.is_empty()
                    });
                    if self.sustained_group_errors.len() >= WATCHDOG_STORM_MAX_TRACKED_GROUPS {
                        if let Some(oldest_key) = self
                            .sustained_group_errors
                            .iter()
                            .min_by_key(|(_, q)| q.back().copied())
                            .map(|(k, _)| k.clone())
                        {
                            self.sustained_group_errors.remove(&oldest_key);
                            self.group_errors.remove(&oldest_key);
                        }
                    }
                }
                if self.last_triggered_at.len() >= WATCHDOG_STORM_MAX_TRACKED_GROUPS {
                    self.last_triggered_at.retain(|_, last| {
                        now.saturating_duration_since(*last) < WATCHDOG_STORM_WAKE_COOLDOWN
                    });
                    if self.last_triggered_at.len() >= WATCHDOG_STORM_MAX_TRACKED_GROUPS {
                        if let Some(oldest_key) = self
                            .last_triggered_at
                            .iter()
                            .min_by_key(|(_, ts)| **ts)
                            .map(|(k, _)| k.clone())
                        {
                            self.last_triggered_at.remove(&oldest_key);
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

                let sustained = self
                    .sustained_group_errors
                    .entry(group_name.clone())
                    .or_default();
                Self::prune_deque(sustained, now, WATCHDOG_STORM_SUSTAINED_WINDOW);
                if sustained.len() >= WATCHDOG_STORM_MAX_TIMESTAMPS_PER_GROUP {
                    sustained.pop_front();
                }
                sustained.push_back(now);
                let sustained_count = sustained.len();

                let triggered = if burst_count >= WATCHDOG_STORM_BURST_THRESHOLD {
                    Some((burst_count, WATCHDOG_STORM_BURST_WINDOW.as_secs()))
                } else if sustained_count >= WATCHDOG_STORM_SUSTAINED_THRESHOLD {
                    Some((sustained_count, WATCHDOG_STORM_SUSTAINED_WINDOW.as_secs()))
                } else {
                    None
                };

                let Some((effective_count, window_secs)) = triggered else {
                    return None;
                };

                self.last_triggered_at.insert(group_name.clone(), now);
                deque.clear();
                sustained.clear();

                let alert = SessionStormAlert {
                    group_name: group_name.clone(),
                    burst_count: effective_count,
                    window_secs,
                    triggered_at: now,
                };
                self.pending_alerts
                    .entry(group_name)
                    .and_modify(|existing| {
                        if alert.burst_count >= existing.burst_count
                            || alert.window_secs < existing.window_secs
                        {
                            existing.burst_count = alert.burst_count;
                            existing.window_secs = alert.window_secs;
                        }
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

    /// Clear buffered dial errors, pending alerts, and start a post-switch cooldown for
    /// `group_name` so residual `io: read/write on closed pipe` / timeout logs from a departing
    /// node's force-closed connections are never falsely attributed to the newly selected node.
    pub fn reset_group_after_switch(&mut self, group_name: &str, now: Instant) {
        let key = group_name.trim();
        if key.is_empty() {
            return;
        }
        self.group_errors.remove(key);
        self.sustained_group_errors.remove(key);
        self.pending_alerts.remove(key);
        self.last_triggered_at.insert(key.to_string(), now);
    }

    /// Clear all buffered per-group dial errors and pending storm alerts, and enter a short
    /// global post-failover grace window (`WATCHDOG_STORM_WAKE_COOLDOWN`, 12s) after a domestic
    /// pre-acceleration relay failover or faulty-relay zombie drain, so residual `closed pipe` /
    /// timeout errors emitted by the departing relay are never misattributed to innocent overseas
    /// exit nodes.
    pub fn reset_all_groups_after_relay_failover(&mut self, now: Instant) {
        self.group_errors.clear();
        self.sustained_group_errors.clear();
        self.pending_alerts.clear();
        self.relay_failover_suppress_until = Some(now + WATCHDOG_STORM_WAKE_COOLDOWN);
    }

    /// Return `true` while the post-relay-failover global storm grace window is still active.
    pub fn is_in_relay_failover_grace(&self, now: Instant) -> bool {
        self.relay_failover_suppress_until
            .is_some_and(|until| now < until)
    }
}
