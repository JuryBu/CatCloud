use std::collections::{HashMap, HashSet, VecDeque};
use std::net::Ipv6Addr;
use std::time::{Duration, Instant};

use super::{
    WATCHDOG_RELAY_DIAL_ALERT_TTL, WATCHDOG_RELAY_DIAL_MAX_ENDPOINTS,
    WATCHDOG_RELAY_DIAL_MAX_TIMESTAMPS, WATCHDOG_RELAY_DIAL_WINDOW, WATCHDOG_STORM_ALERT_TTL,
    WATCHDOG_STORM_BURST_THRESHOLD, WATCHDOG_STORM_BURST_WINDOW,
    WATCHDOG_STORM_DIRECT_OUTAGE_SUPPRESS_THRESHOLD, WATCHDOG_STORM_DIRECT_OUTAGE_WINDOW,
    WATCHDOG_STORM_MAX_TIMESTAMPS_PER_GROUP, WATCHDOG_STORM_MAX_TRACKED_GROUPS,
    WATCHDOG_STORM_SESSION_CREATE_THRESHOLD, WATCHDOG_STORM_SESSION_CREATE_WINDOW,
    WATCHDOG_STORM_SUSTAINED_THRESHOLD, WATCHDOG_STORM_SUSTAINED_WINDOW,
    WATCHDOG_STORM_WAKE_COOLDOWN,
};

mod transport;
#[cfg(test)]
mod transport_tests;

use transport::TransportError;

const PLANNED_CLOSE_WINDOW: Duration = Duration::from_secs(2);
const RELAY_DUPLICATE_WINDOW: Duration = Duration::from_millis(500);
const EARLY_PREACCEL_SUSPECT_WINDOW: Duration = Duration::from_secs(60);
const EARLY_PREACCEL_SUSPECT_DISTINCT_SOURCES: usize = 4;
const EARLY_PREACCEL_SUSPECT_COOLDOWN: Duration = Duration::from_secs(90);

/// Live transport failure hint for a configured domestic relay endpoint. Wakes the
/// pre-acceleration guard even when the relay's single-hop latency probe is still green.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayDialAlert {
    pub endpoint: String,
    pub error_count: usize,
    pub triggered_at: Instant,
    pub repeated_io: bool,
}

/// Canonicalize a relay `host` + `port` into lowercase `host:port` (bracketing bare IPv6 hosts)
/// for deterministic comparison against Mihomo transport error logs.
pub fn normalize_relay_endpoint(host: &str, port: u16) -> String {
    let trimmed = host.trim().to_ascii_lowercase();
    let trimmed = trimmed.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ipv6) = trimmed.parse::<Ipv6Addr>() {
        format!("[{ipv6}]:{port}")
    } else if trimmed.contains(':') {
        format!("[{trimmed}]:{port}")
    } else {
        format!("{trimmed}:{port}")
    }
}

fn mihomo_warning_payload(level: &str, payload: &str) -> Option<String> {
    let level = level.trim();
    if !["warning", "warn", "error"]
        .iter()
        .any(|accepted| level.eq_ignore_ascii_case(accepted))
        || payload.trim_start().starts_with(crate::app_log::APP_EVENT_PREFIX)
    {
        return None;
    }
    let lower = payload.to_ascii_lowercase();
    if [
        "operation was canceled",
        "operation was cancelled",
        "context canceled",
        "context cancelled",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
    {
        return None;
    }
    Some(lower)
}

/// Extract the innermost remote endpoint from a Mihomo dial/read/write error.
#[cfg_attr(not(test), allow(dead_code))]
pub fn extract_dial_failure_endpoint(level: &str, payload: &str) -> Option<String> {
    let lower = mihomo_warning_payload(level, payload)?;
    transport::innermost_error(&lower)?.relay_endpoint()
}

/// Per-group session-storm alert emitted by `SessionStormTracker` when a proxy group suffers a
/// short burst (10s) or sustained drip (180s) of dial/session errors while local `DIRECT`
/// connectivity remains healthy.
#[derive(Debug, Clone)]
pub struct SessionStormAlert {
    pub group_name: String,
    pub burst_count: usize,
    pub window_secs: u64,
    pub triggered_at: Instant,
    /// True when the storm included repeated `failed to create session` handshake failures
    /// (>= 4 within 15s), distinguishing concurrent session-creation blackholes from benign
    /// idle multiplexed connection closes (`use of closed network connection`).
    pub severe_session_create: bool,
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

fn is_severe_session_create_payload(lower: &str) -> bool {
    lower.contains("failed to create session")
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
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn classify_mihomo_dial_log(level: &str, payload: &str) -> DialLogClassification {
    let Some(lower) = mihomo_warning_payload(level, payload) else {
        return DialLogClassification::Ignore;
    };
    classify_mihomo_warning(payload, &lower)
}

fn classify_mihomo_warning(payload: &str, lower: &str) -> DialLogClassification {
    let Some(lower_tail) = transport::dial_log_tail(lower) else {
        return DialLogClassification::Ignore;
    };
    let after_dial = &payload[payload.len() - lower_tail.len()..];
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
        || (arrow_pos.is_none()
            && transport::is_network_protocol(group_name.trim_end_matches(':')))
        || group_name.eq_ignore_ascii_case("REJECT")
        || group_name.eq_ignore_ascii_case("REJECT-DROP")
    {
        return DialLogClassification::Ignore;
    }

    if group_name.eq_ignore_ascii_case("DIRECT") {
        if is_direct_network_error_payload(lower) {
            return DialLogClassification::DirectNetworkError;
        }
        return DialLogClassification::Ignore;
    }

    if is_proxy_session_storm_payload(lower) {
        DialLogClassification::ProxyGroupSessionError {
            group_name: group_name.to_string(),
        }
    } else {
        DialLogClassification::Ignore
    }
}

/// Extract the client source `host:port` token immediately preceding ` --> ` in a Mihomo dial
/// warning line (e.g. `127.0.0.1:52837` or `[::1]:52837`), allowing early preaccel-suspect
/// detection to deduplicate across distinct client connections rather than firing on repeated log
/// lines emitted by a single connection.
pub(super) fn extract_client_source_addr(payload: &str) -> Option<String> {
    let lower = payload.to_ascii_lowercase();
    let lower_tail = transport::dial_log_tail(&lower)?;
    let after_dial = &payload[payload.len() - lower_tail.len()..];
    let arrow_pos = after_dial.find(" --> ")?;
    let before_arrow = after_dial[..arrow_pos].trim_end();
    let token = before_arrow
        .split_whitespace()
        .next_back()?
        .trim_matches(['(', ')', ',', ';', '"', '\'']);
    let (host, port) = token.rsplit_once(':')?;
    if host.is_empty()
        || port.is_empty()
        || !port.bytes().all(|b| b.is_ascii_digit())
        || port.parse::<u16>().ok().is_none_or(|p| p == 0)
    {
        return None;
    }
    Some(token.to_ascii_lowercase())
}

#[derive(Debug, Default)]
struct RelayErrorWindow {
    timestamps: VecDeque<Instant>,
    last_dial_at: Option<Instant>,
    last_io_at: Option<Instant>,
}

/// Bounded in-memory sliding-window detector for Mihomo proxy-group session/dial storms
/// and domestic pre-acceleration relay transport failures.
#[derive(Debug, Default)]
pub struct SessionStormTracker {
    direct_errors: VecDeque<Instant>,
    group_errors: HashMap<String, VecDeque<Instant>>,
    session_create_errors: HashMap<String, VecDeque<Instant>>,
    sustained_group_errors: HashMap<String, VecDeque<Instant>>,
    last_triggered_at: HashMap<String, Instant>,
    pending_alerts: HashMap<String, SessionStormAlert>,
    relay_failover_suppress_until: Option<Instant>,
    planned_close_started_at: Option<Instant>,
    known_relay_endpoints: HashSet<String>,
    relay_dial_errors: HashMap<String, RelayErrorWindow>,
    pending_relay_dial_alerts: HashMap<String, RelayDialAlert>,
    early_suspect_sources: HashMap<String, VecDeque<(Instant, String)>>,
    last_early_suspect_at: HashMap<String, Instant>,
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

    fn prune_source_deque(deque: &mut VecDeque<(Instant, String)>, now: Instant, window: Duration) {
        while let Some((front, _)) = deque.front() {
            if now.saturating_duration_since(*front) > window {
                deque.pop_front();
            } else {
                break;
            }
        }
    }

    /// Replace the known enabled domestic pre-acceleration relay `host:port` set used to spot
    /// live Mihomo dial failures targeting an active domestic relay (e.g. half-dead relay whose
    /// single-hop 204 still flashes green).
    pub fn set_known_relay_endpoints(&mut self, endpoints: HashSet<String>) {
        self.known_relay_endpoints = endpoints;
        self.relay_dial_errors
            .retain(|ep, _| self.known_relay_endpoints.contains(ep));
        self.pending_relay_dial_alerts
            .retain(|ep, _| self.known_relay_endpoints.contains(ep));
    }

    /// Arm a brief close-only grace period immediately before an intentional connection drain.
    /// Dial failures and non-close read/write errors still pass through the normal filters.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn suppress_planned_closes(&mut self, now: Instant) {
        self.planned_close_started_at = Some(now);
    }

    /// Observe one live Mihomo log line and return a `SessionStormAlert` when a proxy group
    /// breaches the 10-second burst threshold without concurrent local `DIRECT` outage signals.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn observe_log(
        &mut self,
        level: &str,
        payload: &str,
        now: Instant,
    ) -> Option<SessionStormAlert> {
        self.observe_log_with_relay(level, payload, now).0
    }

    /// Observe one live Mihomo log line for BOTH proxy-group session storms AND transport
    /// failures against known enabled domestic pre-acceleration relay endpoints.
    pub fn observe_log_with_relay(
        &mut self,
        level: &str,
        payload: &str,
        now: Instant,
    ) -> (Option<SessionStormAlert>, Option<RelayDialAlert>) {
        let (storm, relay, _) = self.observe_log_with_signals(level, payload, now);
        (storm, relay)
    }

    /// Extended observer that additionally returns `early_suspect_group: Option<String>` when a
    /// proxy group experiences `>= 4` distinct client-connection (`src:port`) non-planned session
    /// errors within 60 seconds (rate-limited to once per 90 seconds per group, NEVER emitting a
    /// `SessionStormAlert` or altering overseas failover thresholds). Callers must verify that the
    /// group's active route actually traverses `GlobalPreAccel` before waking `preaccel_guard`.
    pub fn observe_log_with_signals(
        &mut self,
        level: &str,
        payload: &str,
        now: Instant,
    ) -> (
        Option<SessionStormAlert>,
        Option<RelayDialAlert>,
        Option<String>,
    ) {
        Self::prune_deque(
            &mut self.direct_errors,
            now,
            WATCHDOG_STORM_DIRECT_OUTAGE_WINDOW,
        );

        let Some(lower) = mihomo_warning_payload(level, payload) else {
            return (None, None, None);
        };
        let suppress_planned_close = self
            .planned_close_started_at
            .and_then(|started| now.checked_duration_since(started))
            .is_some_and(|elapsed| elapsed < PLANNED_CLOSE_WINDOW);
        let transport_error = if suppress_planned_close || !self.known_relay_endpoints.is_empty() {
            transport::innermost_error(&lower)
        } else {
            None
        };
        if suppress_planned_close && transport::is_planned_io_close(&lower, transport_error) {
            return (None, None, None);
        }

        let classification = classify_mihomo_warning(payload, &lower);
        if matches!(classification, DialLogClassification::DirectNetworkError) {
            if self.direct_errors.len() >= WATCHDOG_STORM_MAX_TIMESTAMPS_PER_GROUP {
                self.direct_errors.pop_front();
            }
            self.direct_errors.push_back(now);
            if self.direct_errors.len() >= WATCHDOG_STORM_DIRECT_OUTAGE_SUPPRESS_THRESHOLD {
                // Physical upstream internet outage detected: suppress proxy-group storm and
                // relay-dial triggers so we never blame healthy relays/nodes for ISP disconnects.
                self.group_errors.clear();
                self.session_create_errors.clear();
                self.sustained_group_errors.clear();
                self.pending_alerts.clear();
                self.relay_dial_errors.clear();
                self.pending_relay_dial_alerts.clear();
                self.early_suspect_sources.clear();
                return (None, None, None);
            }
            let relay_alert = self.maybe_record_relay_dial_error(transport_error, now);
            return (None, relay_alert, None);
        }

        let relay_alert = self.maybe_record_relay_dial_error(transport_error, now);
        let mut early_suspect_group: Option<String> = None;

        let storm_alert = match classification {
            DialLogClassification::Ignore | DialLogClassification::DirectNetworkError => None,
            DialLogClassification::ProxyGroupSessionError { group_name } => {
                if self.direct_errors.len() >= WATCHDOG_STORM_DIRECT_OUTAGE_SUPPRESS_THRESHOLD {
                    return (None, None, None);
                }
                if self
                    .relay_failover_suppress_until
                    .is_some_and(|until| now < until)
                {
                    return (None, None, None);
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
                    return (None, relay_alert, None);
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
                            self.session_create_errors.remove(&oldest_key);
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
                            self.session_create_errors.remove(&oldest_key);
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

                if !self.session_create_errors.contains_key(&group_name)
                    && self.session_create_errors.len() >= WATCHDOG_STORM_MAX_TRACKED_GROUPS
                {
                    self.session_create_errors.retain(|_, q| {
                        Self::prune_deque(q, now, WATCHDOG_STORM_SESSION_CREATE_WINDOW);
                        !q.is_empty()
                    });
                    if self.session_create_errors.len() >= WATCHDOG_STORM_MAX_TRACKED_GROUPS {
                        if let Some(oldest_key) = self
                            .session_create_errors
                            .iter()
                            .min_by_key(|(_, q)| q.back().copied())
                            .map(|(k, _)| k.clone())
                        {
                            self.session_create_errors.remove(&oldest_key);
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

                let hits_known_relay = transport_error
                    .and_then(|err| err.relay_endpoint())
                    .is_some_and(|ep| self.known_relay_endpoints.contains(&ep));

                let session_create_count =
                    if is_severe_session_create_payload(&lower) && !hits_known_relay {
                        let sc_deque = self
                            .session_create_errors
                            .entry(group_name.clone())
                            .or_default();
                        Self::prune_deque(sc_deque, now, WATCHDOG_STORM_SESSION_CREATE_WINDOW);
                        if sc_deque.len() >= WATCHDOG_STORM_MAX_TIMESTAMPS_PER_GROUP {
                            sc_deque.pop_front();
                        }
                        sc_deque.push_back(now);
                        sc_deque.len()
                    } else if let Some(sc_deque) = self.session_create_errors.get_mut(&group_name) {
                        Self::prune_deque(sc_deque, now, WATCHDOG_STORM_SESSION_CREATE_WINDOW);
                        sc_deque.len()
                    } else {
                        0
                    };
                let severe_session_create =
                    session_create_count >= WATCHDOG_STORM_SESSION_CREATE_THRESHOLD;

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
                    // Below the full session-storm threshold: check if >= 4 distinct client
                    // connections (`src:port`) errored on this group within 60s to wake a
                    // rate-limited lightweight global preaccel suspect-E2E check without emitting
                    // any `SessionStormAlert`.
                    if relay_alert.is_none()
                        && let Some(client_src) = extract_client_source_addr(payload)
                        && self.last_early_suspect_at.get(&group_name).is_none_or(|last| {
                            now.saturating_duration_since(*last) >= EARLY_PREACCEL_SUSPECT_COOLDOWN
                        })
                    {
                        if !self.early_suspect_sources.contains_key(&group_name)
                            && self.early_suspect_sources.len() >= WATCHDOG_STORM_MAX_TRACKED_GROUPS
                        {
                            self.early_suspect_sources.retain(|_, q| {
                                Self::prune_source_deque(q, now, EARLY_PREACCEL_SUSPECT_WINDOW);
                                !q.is_empty()
                            });
                            if self.early_suspect_sources.len() >= WATCHDOG_STORM_MAX_TRACKED_GROUPS
                                && let Some(oldest_key) = self
                                    .early_suspect_sources
                                    .iter()
                                    .min_by_key(|(_, q)| q.back().map(|(ts, _)| *ts))
                                    .map(|(k, _)| k.clone())
                            {
                                self.early_suspect_sources.remove(&oldest_key);
                            }
                        }
                        if self.last_early_suspect_at.len() >= WATCHDOG_STORM_MAX_TRACKED_GROUPS {
                            self.last_early_suspect_at.retain(|_, last| {
                                now.saturating_duration_since(*last) < EARLY_PREACCEL_SUSPECT_COOLDOWN
                            });
                            if self.last_early_suspect_at.len() >= WATCHDOG_STORM_MAX_TRACKED_GROUPS
                                && let Some(oldest_key) = self
                                    .last_early_suspect_at
                                    .iter()
                                    .min_by_key(|(_, ts)| **ts)
                                    .map(|(k, _)| k.clone())
                            {
                                self.last_early_suspect_at.remove(&oldest_key);
                            }
                        }
                        let src_deque = self
                            .early_suspect_sources
                            .entry(group_name.clone())
                            .or_default();
                        Self::prune_source_deque(src_deque, now, EARLY_PREACCEL_SUSPECT_WINDOW);
                        if src_deque.len() >= WATCHDOG_STORM_MAX_TIMESTAMPS_PER_GROUP {
                            src_deque.pop_front();
                        }
                        src_deque.push_back((now, client_src));
                        let distinct_sources: HashSet<&str> =
                            src_deque.iter().map(|(_, src)| src.as_str()).collect();
                        if distinct_sources.len() >= EARLY_PREACCEL_SUSPECT_DISTINCT_SOURCES {
                            src_deque.clear();
                            self.last_early_suspect_at.insert(group_name.clone(), now);
                            early_suspect_group = Some(group_name);
                        }
                    }
                    return (None, relay_alert, early_suspect_group);
                };

                self.last_triggered_at.insert(group_name.clone(), now);
                deque.clear();
                sustained.clear();
                self.early_suspect_sources.remove(&group_name);
                if let Some(sc_deque) = self.session_create_errors.get_mut(&group_name) {
                    sc_deque.clear();
                }

                let alert = SessionStormAlert {
                    group_name: group_name.clone(),
                    burst_count: effective_count,
                    window_secs,
                    triggered_at: now,
                    severe_session_create,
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
                        existing.severe_session_create |= alert.severe_session_create;
                        existing.triggered_at = alert.triggered_at;
                    })
                    .or_insert_with(|| alert.clone());
                Some(alert)
            }
        };
        (storm_alert, relay_alert, early_suspect_group)
    }

    fn maybe_record_relay_dial_error(
        &mut self,
        transport_error: Option<TransportError<'_>>,
        now: Instant,
    ) -> Option<RelayDialAlert> {
        if self.known_relay_endpoints.is_empty()
            || self.direct_errors.len() >= WATCHDOG_STORM_DIRECT_OUTAGE_SUPPRESS_THRESHOLD
            || self
                .relay_failover_suppress_until
                .is_some_and(|until| now < until)
        {
            return None;
        }
        let transport_error = transport_error?;
        let endpoint = transport_error.relay_endpoint()?;
        if !self.known_relay_endpoints.contains(&endpoint) {
            return None;
        }
        if !self.relay_dial_errors.contains_key(&endpoint)
            && self.relay_dial_errors.len() >= WATCHDOG_RELAY_DIAL_MAX_ENDPOINTS
        {
            self.relay_dial_errors.retain(|_, window| {
                Self::prune_deque(&mut window.timestamps, now, WATCHDOG_RELAY_DIAL_WINDOW);
                !window.timestamps.is_empty()
            });
            if self.relay_dial_errors.len() >= WATCHDOG_RELAY_DIAL_MAX_ENDPOINTS {
                if let Some(oldest_key) = self
                    .relay_dial_errors
                    .iter()
                    .min_by_key(|(_, window)| window.timestamps.back().copied())
                    .map(|(k, _)| k.clone())
                {
                    self.relay_dial_errors.remove(&oldest_key);
                }
            }
        }
        let window = self.relay_dial_errors.entry(endpoint.clone()).or_default();
        let last_error = if transport_error.is_io() {
            &mut window.last_io_at
        } else {
            &mut window.last_dial_at
        };
        if last_error.is_some_and(|last| now.saturating_duration_since(last) < RELAY_DUPLICATE_WINDOW)
        {
            return None;
        }
        let repeated_io = transport_error.is_io() && last_error.is_some_and(|last| {
            now.saturating_duration_since(last) <= WATCHDOG_RELAY_DIAL_WINDOW
        });
        *last_error = Some(now);

        let deque = &mut window.timestamps;
        Self::prune_deque(deque, now, WATCHDOG_RELAY_DIAL_WINDOW);
        if deque.len() >= WATCHDOG_RELAY_DIAL_MAX_TIMESTAMPS {
            deque.pop_front();
        }
        deque.push_back(now);
        let error_count = deque.len();
        let alert = RelayDialAlert {
            endpoint: endpoint.clone(),
            error_count,
            triggered_at: now,
            repeated_io,
        };
        self.pending_relay_dial_alerts
            .entry(endpoint)
            .and_modify(|existing| {
                existing.error_count = existing.error_count.max(alert.error_count);
                existing.triggered_at = alert.triggered_at;
                existing.repeated_io |= alert.repeated_io;
            })
            .or_insert_with(|| alert.clone());
        Some(alert)
    }

    /// Drain unexpired pending domestic relay dial failure alerts for preaccel guard consumption.
    pub fn drain_pending_relay_dial_alerts(&mut self, now: Instant) -> HashMap<String, RelayDialAlert> {
        let mut drained = std::mem::take(&mut self.pending_relay_dial_alerts);
        drained.retain(|_, alert| {
            now.saturating_duration_since(alert.triggered_at) <= WATCHDOG_RELAY_DIAL_ALERT_TTL
        });
        drained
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
        self.session_create_errors.remove(key);
        self.sustained_group_errors.remove(key);
        self.pending_alerts.remove(key);
        self.early_suspect_sources.remove(key);
        self.last_triggered_at.insert(key.to_string(), now);
    }

    /// Clear all buffered per-group dial errors and pending storm alerts, and enter a short
    /// global post-failover grace window (`WATCHDOG_STORM_WAKE_COOLDOWN`, 12s) after a domestic
    /// pre-acceleration relay failover or faulty-relay zombie drain, so residual `closed pipe` /
    /// timeout errors emitted by the departing relay are never misattributed to innocent overseas
    /// exit nodes.
    pub fn reset_all_groups_after_relay_failover(&mut self, now: Instant) {
        self.group_errors.clear();
        self.session_create_errors.clear();
        self.sustained_group_errors.clear();
        self.pending_alerts.clear();
        self.relay_dial_errors.clear();
        self.pending_relay_dial_alerts.clear();
        self.early_suspect_sources.clear();
        self.last_early_suspect_at.clear();
        self.relay_failover_suppress_until = Some(now + WATCHDOG_STORM_WAKE_COOLDOWN);
    }

    /// Return `true` while the post-relay-failover global storm grace window is still active.
    pub fn is_in_relay_failover_grace(&self, now: Instant) -> bool {
        self.relay_failover_suppress_until
            .is_some_and(|until| now < until)
    }

    /// Return `true` when an intentional planned connection drain occurred within `window`.
    pub fn is_in_planned_close_window(&self, now: Instant, window: Duration) -> bool {
        self.planned_close_started_at
            .and_then(|started| now.checked_duration_since(started))
            .is_some_and(|elapsed| elapsed < window)
    }

    /// Return `true` when recent `DIRECT` network failures meet the local ISP outage threshold.
    pub fn has_recent_direct_outage(&mut self, now: Instant) -> bool {
        Self::prune_deque(
            &mut self.direct_errors,
            now,
            WATCHDOG_STORM_DIRECT_OUTAGE_WINDOW,
        );
        self.direct_errors.len() >= WATCHDOG_STORM_DIRECT_OUTAGE_SUPPRESS_THRESHOLD
    }
}
