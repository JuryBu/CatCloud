use std::collections::{HashMap, HashSet, VecDeque};
use std::net::Ipv6Addr;
use std::time::{Duration, Instant};

use super::{
    WATCHDOG_CHRONIC_DRIP_ALERT_TTL, WATCHDOG_CHRONIC_DRIP_COOLDOWN,
    WATCHDOG_CHRONIC_DRIP_MAX_RECORDS_PER_GROUP, WATCHDOG_CHRONIC_DRIP_MIN_DISTINCT_MINUTES,
    WATCHDOG_CHRONIC_DRIP_THRESHOLD, WATCHDOG_CHRONIC_DRIP_WINDOW, WATCHDOG_RELAY_DIAL_ALERT_TTL,
    WATCHDOG_RELAY_DIAL_MAX_ENDPOINTS, WATCHDOG_RELAY_DIAL_MAX_TIMESTAMPS,
    WATCHDOG_RELAY_DIAL_WINDOW, WATCHDOG_STORM_ALERT_TTL, WATCHDOG_STORM_BURST_THRESHOLD,
    WATCHDOG_STORM_BURST_WINDOW, WATCHDOG_STORM_DIRECT_OUTAGE_SUPPRESS_THRESHOLD,
    WATCHDOG_STORM_DIRECT_OUTAGE_WINDOW, WATCHDOG_STORM_MAX_TIMESTAMPS_PER_GROUP,
    WATCHDOG_STORM_MAX_TRACKED_GROUPS, WATCHDOG_STORM_SESSION_CREATE_THRESHOLD,
    WATCHDOG_STORM_SESSION_CREATE_WINDOW, WATCHDOG_STORM_SUSTAINED_THRESHOLD,
    WATCHDOG_STORM_SUSTAINED_WINDOW, WATCHDOG_STORM_WAKE_COOLDOWN,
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
const LOCAL_INTERFACE_TRANSITION_GRACE: Duration = Duration::from_secs(10);
const LOCAL_INTERFACE_GRACE_HARD_CAP: Duration = Duration::from_secs(12);
const LOCAL_INTERFACE_REARM_COOLDOWN: Duration = Duration::from_secs(20);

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

/// Per-group chronic slow-drip dial/session failure alert emitted when sub-storm real transport
/// errors persist across >= 5 distinct minute buckets within a 10-minute sliding window across
/// multiple processes or destination hosts (excluding benign local idle connection closes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChronicDialDripAlert {
    pub group_name: String,
    pub error_count: usize,
    pub distinct_minutes: usize,
    pub window_secs: u64,
    pub triggered_at: Instant,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum DialLogClassification {
    Ignore,
    LocalInterfaceTransition,
    DirectNetworkError,
    ProxyGroupSessionError { group_name: String },
}

/// Original transport-error keywords shared by both relay transport failure extraction and `DIRECT`
/// network outage detection. Windows local-route errors (`unreachable host`, etc.) are intentionally
/// NOT added here so they never generate false domestic relay dial alerts.
pub(super) fn is_existing_transport_network_error(lower: &str) -> bool {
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

fn is_windows_local_unreachable_error(lower: &str) -> bool {
    [
        "unreachable host",
        "unreachable network",
        "interface not found",
        "a socket operation was attempted to an unreachable",
        "the requested address is not valid in its context",
        "network dropped connection on reset",
        "an established connection was aborted by the software in your host machine",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

fn is_direct_network_error_payload(lower: &str) -> bool {
    is_existing_transport_network_error(lower) || is_windows_local_unreachable_error(lower)
}

fn is_virtual_adapter_name(name: &str) -> bool {
    let trimmed = name.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return false;
    }
    [
        "vethernet",
        "wsl",
        "docker",
        "hyper-v",
        "loopback",
        "catcloud",
        "wintun",
        "utun",
        "tailscale",
        "zerotier",
        "wireguard",
    ]
    .iter()
    .any(|kw| trimmed.contains(kw))
        || trimmed == "tun"
        || trimmed.starts_with("tun")
            && trimmed[3..].chars().all(|c| c.is_ascii_digit() || matches!(c, '-' | '_'))
}

/// Strictly match Mihomo TUN default-interface transition events (accepting `info`/`warning`/`warn`/`error`
/// because `sing-tun` emits `default interface changed by monitor` at `info` level), filtering out
/// benign same-NIC DHCP re-announcements (`old == new`) and virtual adapters (WSL/Docker/Hyper-V/TUN).
fn is_tun_default_interface_transition_any_level(level: &str, payload: &str) -> bool {
    let level = level.trim();
    if !["info", "warning", "warn", "error"]
        .iter()
        .any(|accepted| level.eq_ignore_ascii_case(accepted))
        || payload.trim_start().starts_with(crate::app_log::APP_EVENT_PREFIX)
    {
        return false;
    }
    let lower = payload.to_ascii_lowercase();
    is_tun_default_interface_transition(&lower)
}

fn is_tun_default_interface_transition(lower: &str) -> bool {
    let trimmed = lower.trim_start();
    if let Some(rest) = trimmed.strip_prefix("[tun] default interface lost by monitor") {
        return rest.is_empty()
            || rest.starts_with(|c: char| {
                c.is_ascii_whitespace() || matches!(c, ',' | ':' | ';' | '(' | '[')
            });
    }
    if let Some(rest) = trimmed.strip_prefix("[tun] default interface changed by monitor") {
        let valid_delim = rest.is_empty()
            || rest.starts_with(|c: char| {
                c.is_ascii_whitespace() || matches!(c, ',' | ':' | ';' | '(' | '[')
            });
        if !valid_delim {
            return false;
        }
        if let Some((lhs, rhs)) = rest.split_once("=>") {
            let old_nic = lhs
                .trim_start_matches(|c: char| c.is_ascii_whitespace() || matches!(c, ',' | ':' | ';'))
                .trim();
            let new_nic = rhs
                .split([',', ';', '(', '['])
                .next()
                .unwrap_or("")
                .trim();
            if !old_nic.is_empty() && !new_nic.is_empty() && old_nic.eq_ignore_ascii_case(new_nic) {
                return false;
            }
            if is_virtual_adapter_name(new_nic)
                || (!old_nic.is_empty() && is_virtual_adapter_name(old_nic) && new_nic.is_empty())
            {
                return false;
            }
        }
        return true;
    }
    if trimmed.contains("auto detect interface for ") && trimmed.contains("get empty name") {
        return true;
    }
    false
}

fn is_severe_session_create_payload(lower: &str) -> bool {
    lower.contains("failed to create session")
}

fn is_benign_local_idle_close_payload(
    lower: &str,
    transport_error: Option<TransportError<'_>>,
) -> bool {
    if is_severe_session_create_payload(lower) {
        return false;
    }
    if transport::is_planned_io_close(lower, transport_error) {
        return true;
    }
    let tail = lower
        .rsplit_once("error:")
        .map(|(_, rhs)| rhs)
        .unwrap_or(lower)
        .trim();
    let terminal = tail.rsplit(':').next().unwrap_or(tail).trim();
    matches!(
        terminal,
        "use of closed network connection"
            | "closed network connection"
            | "read/write on closed pipe"
            | "read on closed pipe"
            | "write on closed pipe"
            | "closed pipe"
    )
}

fn is_chronic_drip_error_payload(
    lower: &str,
    transport_error: Option<TransportError<'_>>,
) -> bool {
    if is_benign_local_idle_close_payload(lower, transport_error) {
        return false;
    }
    [
        "failed to create session",
        "broken pipe",
        "connection reset by peer",
        "connection reset",
        "unexpected eof",
        "error: eof",
        "context deadline exceeded",
        "i/o timeout",
        "connection refused",
        "forcibly closed by the remote host",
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
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn classify_mihomo_dial_log(level: &str, payload: &str) -> DialLogClassification {
    if is_tun_default_interface_transition_any_level(level, payload) {
        return DialLogClassification::LocalInterfaceTransition;
    }
    let Some(lower) = mihomo_warning_payload(level, payload) else {
        return DialLogClassification::Ignore;
    };
    classify_mihomo_warning(payload, &lower)
}

fn classify_mihomo_warning(payload: &str, lower: &str) -> DialLogClassification {
    if is_tun_default_interface_transition(lower) {
        return DialLogClassification::LocalInterfaceTransition;
    }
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
        || group_name.eq_ignore_ascii_case("REJECT")
        || group_name.eq_ignore_ascii_case("REJECT-DROP")
    {
        return DialLogClassification::Ignore;
    }
    if arrow_pos.is_none()
        && transport::is_network_protocol(group_name.trim_end_matches(':'))
    {
        if is_windows_local_unreachable_error(lower_tail)
            || lower_tail.contains("network is unreachable")
            || lower_tail.contains("no route to host")
        {
            return DialLogClassification::DirectNetworkError;
        }
        return DialLogClassification::Ignore;
    }

    if group_name.eq_ignore_ascii_case("DIRECT") {
        // Inspect only the error cause region (after ` --> ` or after the group token) so proxy
        // group names or hostnames can never accidentally match error keywords.
        let cause_region = arrow_pos
            .map(|ap| &lower_tail[ap + " --> ".len()..])
            .unwrap_or(&lower_tail[group_name.len()..]);
        if is_direct_network_error_payload(cause_region) {
            return DialLogClassification::DirectNetworkError;
        }
        return DialLogClassification::Ignore;
    }

    if is_proxy_session_storm_payload(lower) || is_chronic_drip_error_payload(lower, None) {
        DialLogClassification::ProxyGroupSessionError {
            group_name: group_name.to_string(),
        }
    } else {
        DialLogClassification::Ignore
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ClientDialMetadata {
    pub src_addr: Option<String>,
    pub process_name: Option<String>,
    pub dest_host: Option<String>,
}

fn strip_trailing_process_paren(before: &str) -> (&str, Option<String>) {
    let trimmed = before.trim_end();
    if !trimmed.ends_with(')') {
        return (trimmed, None);
    }
    let bytes = trimmed.as_bytes();
    let mut depth = 0usize;
    let mut open_idx = None;
    for idx in (0..bytes.len()).rev() {
        match bytes[idx] {
            b')' => depth += 1,
            b'(' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    open_idx = Some(idx);
                    break;
                }
            }
            _ => {}
        }
    }
    let Some(open) = open_idx else {
        return (trimmed, None);
    };
    let inner = trimmed[open + 1..trimmed.len() - 1].trim();
    if inner.is_empty() || inner.to_ascii_lowercase().starts_with("match ") {
        return (trimmed, None);
    }
    let prefix = trimmed[..open].trim_end();
    if prefix.is_empty() {
        return (trimmed, None);
    }
    (prefix, Some(inner.to_ascii_lowercase()))
}

fn parse_host_port_token(raw: &str) -> Option<String> {
    let token = raw.trim_matches(['(', ')', ',', ';', '"', '\'']);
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

fn parse_dest_host_from_after_arrow(after_arrow: &str) -> Option<String> {
    let token = after_arrow
        .trim_start()
        .split_whitespace()
        .next()?
        .trim_matches(['(', ')', ',', ';', '"', '\'']);
    if token.is_empty() || token.eq_ignore_ascii_case("error:") {
        return None;
    }
    let raw_host = if let Some(rest) = token.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else if let Some((h, p)) = token.rsplit_once(':') {
        if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) {
            h
        } else {
            token
        }
    } else {
        token
    };
    let norm = catcloud_core::preaccel::normalize_relay_host_key(raw_host);
    (!norm.is_empty()).then_some(norm)
}

/// Extract structured `(src_addr, process_name, dest_host)` metadata from a Mihomo dial warning
/// line, handling Windows process names containing spaces (e.g. `127.0.0.1:52837(Microsoft Edge.exe)`).
pub(super) fn extract_client_dial_metadata(payload: &str) -> Option<ClientDialMetadata> {
    let lower = payload.to_ascii_lowercase();
    let lower_tail = transport::dial_log_tail(&lower)?;
    let after_dial = &payload[payload.len() - lower_tail.len()..];
    let arrow_pos = after_dial.find(" --> ")?;
    let before_arrow = after_dial[..arrow_pos].trim_end();
    let (before_src, process_name) = strip_trailing_process_paren(before_arrow);
    let src_addr = before_src
        .split_whitespace()
        .next_back()
        .and_then(parse_host_port_token);
    let after_arrow = &after_dial[arrow_pos + " --> ".len()..];
    let dest_host = parse_dest_host_from_after_arrow(after_arrow);
    if src_addr.is_none() && process_name.is_none() && dest_host.is_none() {
        return None;
    }
    Some(ClientDialMetadata {
        src_addr,
        process_name,
        dest_host,
    })
}

/// Extract the client source `host:port` token immediately preceding ` --> ` in a Mihomo dial
/// warning line (e.g. `127.0.0.1:52837`, `127.0.0.1:52837(Microsoft Edge.exe)`, or `[::1]:52837`),
/// allowing early preaccel-suspect detection to deduplicate across distinct client connections.
#[cfg(test)]
pub(super) fn extract_client_source_addr(payload: &str) -> Option<String> {
    extract_client_dial_metadata(payload).and_then(|meta| meta.src_addr)
}

const CHRONIC_DRIP_MAX_MINUTE_BUCKETS: usize = 11;
const CHRONIC_DRIP_MAX_BUCKET_ITEMS: usize = 16;
// Keep the module-level constant referenced after migrating chronic-drip tracking to minute buckets.
const _: usize = WATCHDOG_CHRONIC_DRIP_MAX_RECORDS_PER_GROUP;

#[derive(Debug, Clone)]
struct ChronicMinuteBucket {
    minute_bucket: u64,
    last_ts: Instant,
    count: usize,
    procs: HashSet<String>,
    dests: HashSet<String>,
    src_addrs: HashSet<String>,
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
    /// Separate bounded suppression window armed strictly by Mihomo `[TUN] default interface
    /// lost/changed by monitor` / `get empty name` events (never conflated with
    /// `relay_failover_suppress_until` or `planned_close_started_at`), with a 12s non-sliding hard
    /// cap and 20s re-arm cooldown to prevent DHCP/RA blind-spot DoS.
    interface_grace_started_at: Option<Instant>,
    interface_grace_until: Option<Instant>,
    last_interface_grace_end_at: Option<Instant>,
    /// Monotonic epoch bumped whenever a trusted local interface transition occurs or `DIRECT`
    /// network failures cross the local-outage threshold, invalidating already-drained alerts.
    local_network_epoch: u64,
    planned_close_started_at: Option<Instant>,
    known_relay_endpoints: HashSet<String>,
    relay_dial_errors: HashMap<String, RelayErrorWindow>,
    pending_relay_dial_alerts: HashMap<String, RelayDialAlert>,
    early_suspect_sources: HashMap<String, VecDeque<(Instant, String)>>,
    last_early_suspect_at: HashMap<String, Instant>,
    /// Read-only bounded 15-minute sliding window of sub-storm proxy-group transport errors
    /// (used strictly as corroboration for chronic-degradation evaluation; never emits alerts or
    /// alters existing storm thresholds).
    substorm_group_errors: HashMap<String, VecDeque<Instant>>,
    /// Dedicated 10-minute cross-minute chronic slow-drip tracker (excludes benign local idle closes).
    chronic_drip_epoch_base: Option<Instant>,
    chronic_drip_errors: HashMap<String, VecDeque<ChronicMinuteBucket>>,
    last_chronic_drip_at: HashMap<String, Instant>,
    pending_chronic_drip_alerts: HashMap<String, ChronicDialDripAlert>,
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

    fn prune_chronic_drip_deque(
        deque: &mut VecDeque<ChronicMinuteBucket>,
        now: Instant,
        window: Duration,
    ) {
        while let Some(front) = deque.front() {
            if now.saturating_duration_since(front.last_ts) > window {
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

    fn clear_transient_evidence(&mut self) {
        self.group_errors.clear();
        self.session_create_errors.clear();
        self.sustained_group_errors.clear();
        self.pending_alerts.clear();
        self.relay_dial_errors.clear();
        self.pending_relay_dial_alerts.clear();
        self.early_suspect_sources.clear();
        self.substorm_group_errors.clear();
        self.chronic_drip_errors.clear();
        self.pending_chronic_drip_alerts.clear();
    }

    /// Monotonic local-network transition/outage epoch for consumer-side stale-signal rejection.
    pub fn local_network_epoch(&self) -> u64 {
        self.local_network_epoch
    }

    /// Return `true` while the 15-second local TUN default-interface transition grace window is active.
    pub fn is_in_local_interface_grace(&self, now: Instant) -> bool {
        self.interface_grace_until.is_some_and(|until| now < until)
    }

    /// Return `true` when either a local interface transition grace window OR the `DIRECT` outage
    /// threshold is currently active (suppressing proxy/relay blame without altering `is_in_relay_failover_grace`).
    pub fn local_transition_or_direct_outage(&mut self, now: Instant) -> bool {
        self.is_in_local_interface_grace(now) || self.has_recent_direct_outage(now)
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
        let (storm, relay, early_group, _) = self.observe_log_with_all_signals(level, payload, now);
        (storm, relay, early_group)
    }

    pub fn observe_log_with_all_signals(
        &mut self,
        level: &str,
        payload: &str,
        now: Instant,
    ) -> (
        Option<SessionStormAlert>,
        Option<RelayDialAlert>,
        Option<String>,
        Option<ChronicDialDripAlert>,
    ) {
        Self::prune_deque(
            &mut self.direct_errors,
            now,
            WATCHDOG_STORM_DIRECT_OUTAGE_WINDOW,
        );

        if is_tun_default_interface_transition_any_level(level, payload) {
            if let Some(until) = self.interface_grace_until {
                if now >= until {
                    self.last_interface_grace_end_at = Some(until);
                    self.interface_grace_until = None;
                    self.interface_grace_started_at = None;
                }
            }
            if let Some(started) = self.interface_grace_started_at {
                // Already inside an active window: cap total span at 12s (non-sliding).
                let hard_cap = started + LOCAL_INTERFACE_GRACE_HARD_CAP;
                let next_until = (now + LOCAL_INTERFACE_TRANSITION_GRACE).min(hard_cap);
                self.interface_grace_until = Some(
                    self.interface_grace_until
                        .map_or(next_until, |cur| cur.max(next_until)),
                );
                self.local_network_epoch = self.local_network_epoch.wrapping_add(1);
                self.clear_transient_evidence();
            } else if self
                .last_interface_grace_end_at
                .is_none_or(|ended| now.saturating_duration_since(ended) >= LOCAL_INTERFACE_REARM_COOLDOWN)
            {
                self.interface_grace_started_at = Some(now);
                self.interface_grace_until = Some(now + LOCAL_INTERFACE_TRANSITION_GRACE);
                self.local_network_epoch = self.local_network_epoch.wrapping_add(1);
                self.clear_transient_evidence();
            }
            return (None, None, None, None);
        }

        let Some(lower) = mihomo_warning_payload(level, payload) else {
            return (None, None, None, None);
        };
        let suppress_planned_close = self
            .planned_close_started_at
            .and_then(|started| now.checked_duration_since(started))
            .is_some_and(|elapsed| elapsed < PLANNED_CLOSE_WINDOW);
        let transport_error = transport::innermost_error(&lower);
        if suppress_planned_close && transport::is_planned_io_close(&lower, transport_error) {
            return (None, None, None, None);
        }

        let classification = classify_mihomo_warning(payload, &lower);
        if matches!(classification, DialLogClassification::LocalInterfaceTransition) {
            self.interface_grace_until = Some(now + LOCAL_INTERFACE_TRANSITION_GRACE);
            self.local_network_epoch = self.local_network_epoch.wrapping_add(1);
            self.clear_transient_evidence();
            return (None, None, None, None);
        }
        if matches!(classification, DialLogClassification::DirectNetworkError) {
            let was_outage =
                self.direct_errors.len() >= WATCHDOG_STORM_DIRECT_OUTAGE_SUPPRESS_THRESHOLD;
            if self.direct_errors.len() >= WATCHDOG_STORM_MAX_TIMESTAMPS_PER_GROUP {
                self.direct_errors.pop_front();
            }
            self.direct_errors.push_back(now);
            if self.direct_errors.len() >= WATCHDOG_STORM_DIRECT_OUTAGE_SUPPRESS_THRESHOLD {
                // Physical upstream internet outage detected: suppress proxy-group storm and
                // relay-dial triggers so we never blame healthy relays/nodes for ISP disconnects.
                if !was_outage {
                    self.local_network_epoch = self.local_network_epoch.wrapping_add(1);
                }
                self.clear_transient_evidence();
                return (None, None, None, None);
            }
            if self.is_in_local_interface_grace(now) {
                return (None, None, None, None);
            }
            // Never escalate local `DIRECT` / `[DNS]` network failures into domestic relay dial alerts.
            return (None, None, None, None);
        }

        if self.is_in_local_interface_grace(now) {
            return (None, None, None, None);
        }

        let relay_alert = if is_windows_local_unreachable_error(&lower) {
            None
        } else {
            self.maybe_record_relay_dial_error(transport_error, now)
        };
        let mut early_suspect_group: Option<String> = None;
        let mut chronic_drip_alert: Option<ChronicDialDripAlert> = None;

        let storm_alert = match classification {
            DialLogClassification::Ignore
            | DialLogClassification::LocalInterfaceTransition
            | DialLogClassification::DirectNetworkError => None,
            DialLogClassification::ProxyGroupSessionError { group_name } => {
                if self.direct_errors.len() >= WATCHDOG_STORM_DIRECT_OUTAGE_SUPPRESS_THRESHOLD {
                    return (None, None, None, None);
                }
                if self
                    .relay_failover_suppress_until
                    .is_some_and(|until| now < until)
                {
                    return (None, None, None, None);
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
                    return (None, relay_alert, None, None);
                }

                let hits_known_relay = transport_error
                    .and_then(|err| err.relay_endpoint())
                    .is_some_and(|ep| self.known_relay_endpoints.contains(&ep));

                let is_storm_line = is_proxy_session_storm_payload(&lower);
                let is_chronic_line =
                    is_chronic_drip_error_payload(&lower, transport_error) && !hits_known_relay;

                let mut triggered: Option<(usize, u64)> = None;
                let mut severe_session_create = false;

                if is_storm_line {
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

                    let session_create_count =
                        if is_severe_session_create_payload(&lower) && !hits_known_relay {
                            let sc_deque = self
                                .session_create_errors
                                .entry(group_name.clone())
                                .or_default();
                            Self::prune_deque(
                                sc_deque,
                                now,
                                WATCHDOG_STORM_SESSION_CREATE_WINDOW,
                            );
                            if sc_deque.len() >= WATCHDOG_STORM_MAX_TIMESTAMPS_PER_GROUP {
                                sc_deque.pop_front();
                            }
                            sc_deque.push_back(now);
                            sc_deque.len()
                        } else if let Some(sc_deque) = self.session_create_errors.get_mut(&group_name)
                        {
                            Self::prune_deque(
                                sc_deque,
                                now,
                                WATCHDOG_STORM_SESSION_CREATE_WINDOW,
                            );
                            sc_deque.len()
                        } else {
                            0
                        };
                    severe_session_create =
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

                    if !self.substorm_group_errors.contains_key(&group_name)
                        && self.substorm_group_errors.len() >= WATCHDOG_STORM_MAX_TRACKED_GROUPS
                    {
                        self.substorm_group_errors.retain(|_, q| {
                            Self::prune_deque(q, now, super::WATCHDOG_SUBSTORM_DRIP_WINDOW);
                            !q.is_empty()
                        });
                        if self.substorm_group_errors.len() >= WATCHDOG_STORM_MAX_TRACKED_GROUPS
                            && let Some(oldest_key) = self
                                .substorm_group_errors
                                .iter()
                                .min_by_key(|(_, q)| q.back().copied())
                                .map(|(k, _)| k.clone())
                        {
                            self.substorm_group_errors.remove(&oldest_key);
                        }
                    }
                    let substorm = self
                        .substorm_group_errors
                        .entry(group_name.clone())
                        .or_default();
                    Self::prune_deque(substorm, now, super::WATCHDOG_SUBSTORM_DRIP_WINDOW);
                    if substorm.len() >= WATCHDOG_STORM_MAX_TIMESTAMPS_PER_GROUP {
                        substorm.pop_front();
                    }
                    substorm.push_back(now);

                    triggered = if burst_count >= WATCHDOG_STORM_BURST_THRESHOLD {
                        Some((burst_count, WATCHDOG_STORM_BURST_WINDOW.as_secs()))
                    } else if sustained_count >= WATCHDOG_STORM_SUSTAINED_THRESHOLD {
                        Some((sustained_count, WATCHDOG_STORM_SUSTAINED_WINDOW.as_secs()))
                    } else {
                        None
                    };
                }

                let dial_meta = extract_client_dial_metadata(payload);
                if is_chronic_line {
                    chronic_drip_alert = self.maybe_record_chronic_drip(
                        &group_name,
                        now,
                        dial_meta.as_ref(),
                        triggered.is_none(),
                    );
                }

                let Some((effective_count, window_secs)) = triggered else {
                    // Below the full session-storm threshold: check if >= 4 distinct client
                    // connections (`src:port`) errored on this group within 60s to wake a
                    // rate-limited lightweight global preaccel suspect-E2E check without emitting
                    // any `SessionStormAlert`.
                    if is_storm_line
                        && relay_alert.is_none()
                        && let Some(client_src) = dial_meta.and_then(|m| m.src_addr)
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
                    return (None, relay_alert, early_suspect_group, chronic_drip_alert);
                };

                self.last_triggered_at.insert(group_name.clone(), now);
                if let Some(deque) = self.group_errors.get_mut(&group_name) {
                    deque.clear();
                }
                if let Some(sustained) = self.sustained_group_errors.get_mut(&group_name) {
                    sustained.clear();
                }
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
        (storm_alert, relay_alert, early_suspect_group, chronic_drip_alert)
    }

    fn maybe_record_chronic_drip(
        &mut self,
        group_name: &str,
        now: Instant,
        dial_meta: Option<&ClientDialMetadata>,
        allow_emit: bool,
    ) -> Option<ChronicDialDripAlert> {
        if !self.chronic_drip_errors.contains_key(group_name)
            && self.chronic_drip_errors.len() >= WATCHDOG_STORM_MAX_TRACKED_GROUPS
        {
            self.chronic_drip_errors.retain(|_, q| {
                Self::prune_chronic_drip_deque(q, now, WATCHDOG_CHRONIC_DRIP_WINDOW);
                !q.is_empty()
            });
            if self.chronic_drip_errors.len() >= WATCHDOG_STORM_MAX_TRACKED_GROUPS
                && let Some(oldest_key) = self
                    .chronic_drip_errors
                    .iter()
                    .min_by_key(|(_, q)| q.back().map(|b| b.last_ts))
                    .map(|(k, _)| k.clone())
            {
                self.chronic_drip_errors.remove(&oldest_key);
                self.last_chronic_drip_at.remove(&oldest_key);
            }
        }
        if self.last_chronic_drip_at.len() >= WATCHDOG_STORM_MAX_TRACKED_GROUPS {
            self.last_chronic_drip_at.retain(|_, last| {
                now.saturating_duration_since(*last) < WATCHDOG_CHRONIC_DRIP_COOLDOWN
            });
            if self.last_chronic_drip_at.len() >= WATCHDOG_STORM_MAX_TRACKED_GROUPS
                && let Some(oldest_key) = self
                    .last_chronic_drip_at
                    .iter()
                    .min_by_key(|(_, ts)| **ts)
                    .map(|(k, _)| k.clone())
            {
                self.last_chronic_drip_at.remove(&oldest_key);
            }
        }

        let base = *self.chronic_drip_epoch_base.get_or_insert(now);
        let minute_bucket = now.saturating_duration_since(base).as_secs() / 60;
        let deque = self
            .chronic_drip_errors
            .entry(group_name.to_string())
            .or_default();
        Self::prune_chronic_drip_deque(deque, now, WATCHDOG_CHRONIC_DRIP_WINDOW);
        let insert_bounded = |set: &mut HashSet<String>, value: Option<&str>| {
            if let Some(v) = value
                && set.len() < CHRONIC_DRIP_MAX_BUCKET_ITEMS
            {
                set.insert(v.to_string());
            }
        };
        let proc_name = dial_meta.and_then(|m| m.process_name.as_deref());
        let dest_host = dial_meta.and_then(|m| m.dest_host.as_deref());
        let src_addr = dial_meta.and_then(|m| m.src_addr.as_deref());
        let existing_idx = deque
            .iter()
            .rposition(|b| b.minute_bucket == minute_bucket);
        if let Some(idx) = existing_idx {
            let bucket = &mut deque[idx];
            bucket.last_ts = bucket.last_ts.max(now);
            bucket.count = bucket.count.saturating_add(1);
            insert_bounded(&mut bucket.procs, proc_name);
            insert_bounded(&mut bucket.dests, dest_host);
            insert_bounded(&mut bucket.src_addrs, src_addr);
        } else {
            if deque.len() >= CHRONIC_DRIP_MAX_MINUTE_BUCKETS {
                deque.pop_front();
            }
            let mut procs = HashSet::new();
            let mut dests = HashSet::new();
            let mut src_addrs = HashSet::new();
            insert_bounded(&mut procs, proc_name);
            insert_bounded(&mut dests, dest_host);
            insert_bounded(&mut src_addrs, src_addr);
            deque.push_back(ChronicMinuteBucket {
                minute_bucket,
                last_ts: now,
                count: 1,
                procs,
                dests,
                src_addrs,
            });
        }

        if !allow_emit
            || self.last_chronic_drip_at.get(group_name).is_some_and(|last| {
                now.saturating_duration_since(*last) < WATCHDOG_CHRONIC_DRIP_COOLDOWN
            })
        {
            return None;
        }

        let error_count: usize = deque
            .iter()
            .fold(0usize, |acc, b| acc.saturating_add(b.count));
        if error_count < WATCHDOG_CHRONIC_DRIP_THRESHOLD {
            return None;
        }
        let distinct_minutes = deque.len();
        if distinct_minutes < WATCHDOG_CHRONIC_DRIP_MIN_DISTINCT_MINUTES {
            return None;
        }
        let mut distinct_procs: HashSet<&str> = HashSet::new();
        let mut distinct_dests: HashSet<&str> = HashSet::new();
        let mut distinct_src_addrs: HashSet<&str> = HashSet::new();
        for bucket in deque.iter() {
            for p in &bucket.procs {
                distinct_procs.insert(p.as_str());
            }
            for d in &bucket.dests {
                distinct_dests.insert(d.as_str());
            }
            for s in &bucket.src_addrs {
                distinct_src_addrs.insert(s.as_str());
            }
        }
        let multi_source_ok = if !distinct_procs.is_empty() {
            distinct_procs.len() >= 2 || distinct_dests.len() >= 2
        } else {
            distinct_dests.len() >= 2
                && (distinct_src_addrs.is_empty() || distinct_src_addrs.len() >= 2)
        };
        if !multi_source_ok {
            return None;
        }

        deque.clear();
        self.last_chronic_drip_at
            .insert(group_name.to_string(), now);
        let alert = ChronicDialDripAlert {
            group_name: group_name.to_string(),
            error_count,
            distinct_minutes,
            window_secs: WATCHDOG_CHRONIC_DRIP_WINDOW.as_secs(),
            triggered_at: now,
        };
        self.pending_chronic_drip_alerts
            .entry(group_name.to_string())
            .and_modify(|existing| {
                if alert.error_count >= existing.error_count {
                    existing.error_count = alert.error_count;
                }
                if alert.distinct_minutes >= existing.distinct_minutes {
                    existing.distinct_minutes = alert.distinct_minutes;
                }
                existing.triggered_at = alert.triggered_at;
            })
            .or_insert_with(|| alert.clone());
        Some(alert)
    }

    fn maybe_record_relay_dial_error(
        &mut self,
        transport_error: Option<TransportError<'_>>,
        now: Instant,
    ) -> Option<RelayDialAlert> {
        if self.known_relay_endpoints.is_empty()
            || self.is_in_local_interface_grace(now)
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

    /// Drain unexpired pending 10-minute chronic slow-drip alerts for watchdog consumption.
    pub fn drain_pending_chronic_drip_alerts(
        &mut self,
        now: Instant,
    ) -> HashMap<String, ChronicDialDripAlert> {
        let mut drained = std::mem::take(&mut self.pending_chronic_drip_alerts);
        drained.retain(|_, alert| {
            now.saturating_duration_since(alert.triggered_at) <= WATCHDOG_CHRONIC_DRIP_ALERT_TTL
        });
        drained
    }

    /// Clear buffered chronic slow-drip records and pending alerts for a single proxy group.
    pub fn clear_chronic_drip_for_group(&mut self, group_name: &str) {
        let key = group_name.trim();
        if key.is_empty() {
            return;
        }
        self.chronic_drip_errors.remove(key);
        self.pending_chronic_drip_alerts.remove(key);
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
        self.substorm_group_errors.remove(key);
        self.chronic_drip_errors.remove(key);
        self.pending_chronic_drip_alerts.remove(key);
        self.last_triggered_at.insert(key.to_string(), now);
    }

    /// Read-only count of sub-storm proxy-group transport errors observed within `window`.
    pub fn recent_substorm_error_count(
        &self,
        group_name: &str,
        window: Duration,
        now: Instant,
    ) -> usize {
        let key = group_name.trim();
        if key.is_empty() {
            return 0;
        }
        self.substorm_group_errors
            .get(key)
            .map(|q| {
                q.iter()
                    .filter(|&&ts| now.saturating_duration_since(ts) <= window)
                    .count()
            })
            .unwrap_or(0)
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
        self.substorm_group_errors.clear();
        self.chronic_drip_errors.clear();
        self.pending_chronic_drip_alerts.clear();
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

#[cfg(test)]
mod local_transition_tests {
    use super::*;

    #[test]
    fn windows_direct_and_dns_connectex_unreachable_suppress_without_relay_blame() {
        let mut tracker = SessionStormTracker::new();
        tracker.set_known_relay_endpoints(HashSet::from(["198.51.100.10:443".to_string()]));
        let t0 = Instant::now();

        let direct_line = "[TCP] dial DIRECT (match DomainSuffix/example.cn) 127.0.0.1:51001 --> 223.5.5.5:443 error: connectex: A socket operation was attempted to an unreachable host.";
        let dns_line = "[DNS] resolve example.com failed: dial udp 192.168.1.5:52011->223.5.5.5:53: connectex: A socket operation was attempted to an unreachable network.";
        let proxy_unreachable = "[TCP] dial 台湾多选组 (match Match/) 127.0.0.1:51002 --> google.com:443 error: dial tcp 198.51.100.10:443: connectex: A socket operation was attempted to an unreachable network.";

        // First 2 local unreachable lines must NOT trigger any relay dial alert.
        let (s1, r1) = tracker.observe_log_with_relay("warning", direct_line, t0);
        assert!(s1.is_none() && r1.is_none());
        let (s2, r2) = tracker.observe_log_with_relay("warning", dns_line, t0 + Duration::from_millis(50));
        assert!(s2.is_none() && r2.is_none());
        let (s_p, r_p) = tracker.observe_log_with_relay("warning", proxy_unreachable, t0 + Duration::from_millis(80));
        assert!(s_p.is_none() && r_p.is_none(), "Windows local unreachable on proxy dial must NEVER blame domestic relay");

        // 3rd local unreachable crosses DIRECT outage threshold and bumps local_network_epoch.
        let epoch_before = tracker.local_network_epoch();
        let (s3, r3) = tracker.observe_log_with_relay("warning", direct_line, t0 + Duration::from_millis(100));
        assert!(s3.is_none() && r3.is_none());
        assert!(tracker.has_recent_direct_outage(t0 + Duration::from_millis(120)));
        assert_eq!(tracker.local_network_epoch(), epoch_before + 1);
    }

    #[test]
    fn tun_interface_info_level_arms_bounded_grace_and_filters_same_nic_or_virtual() {
        let mut tracker = SessionStormTracker::new();
        let t0 = Instant::now();

        // Benign DHCP same-NIC re-announcement and virtual adapter changes MUST NOT arm grace.
        tracker.observe_log_with_relay(
            "info",
            "[TUN] default interface changed by monitor, WLAN => WLAN",
            t0,
        );
        tracker.observe_log_with_relay(
            "info",
            "[TUN] default interface changed by monitor, WLAN => vEthernet (WSL)",
            t0 + Duration::from_millis(50),
        );
        assert!(!tracker.is_in_local_interface_grace(t0 + Duration::from_millis(100)));
        assert_eq!(tracker.local_network_epoch(), 0);

        // Real physical NIC switch at `info` level arms 10s grace, bumps epoch, and suppresses 6 teardowns.
        tracker.observe_log_with_relay(
            "info",
            "[TUN] default interface changed by monitor, Hotspot => WLAN",
            t0 + Duration::from_millis(200),
        );
        assert!(tracker.is_in_local_interface_grace(t0 + Duration::from_secs(5)));
        assert_eq!(tracker.local_network_epoch(), 1);
        for i in 0..8 {
            let (s, r) = tracker.observe_log_with_relay(
                "warning",
                "[TCP] dial 台湾多选组 (match Match/) 127.0.0.1:52000 --> google.com:443 error: use of closed network connection",
                t0 + Duration::from_secs(1) + Duration::from_millis(i * 30),
            );
            assert!(s.is_none() && r.is_none());
        }

        // Repeated flips during active grace cannot slide past the 12s hard cap from start.
        tracker.observe_log_with_relay(
            "warning",
            "[TUN] default interface lost by monitor",
            t0 + Duration::from_secs(8),
        );
        assert!(tracker.is_in_local_interface_grace(t0 + Duration::from_secs(11)));
        assert!(!tracker.is_in_local_interface_grace(t0 + Duration::from_secs(13)));
    }

    #[test]
    fn extract_client_dial_metadata_parses_spaced_windows_process_name_and_dest_host() {
        let line = "[TCP] dial 台湾多选组 (match Match/) 127.0.0.1:52837(Microsoft Edge.exe) --> API.Example.Test.:443 error: dial tcp 198.51.100.20:443: i/o timeout";
        let meta = extract_client_dial_metadata(line).expect("metadata");
        assert_eq!(meta.src_addr.as_deref(), Some("127.0.0.1:52837"));
        assert_eq!(meta.process_name.as_deref(), Some("microsoft edge.exe"));
        assert_eq!(meta.dest_host.as_deref(), Some("api.example.test"));
        assert_eq!(
            extract_client_source_addr(line).as_deref(),
            Some("127.0.0.1:52837")
        );

        let ipv6_line = "[TCP] dial 台湾多选组 (match RuleSet/ai) [::1]:60123 (Code Helper (Renderer).exe) --> [2001:db8::9]:443 error: context deadline exceeded";
        let meta6 = extract_client_dial_metadata(ipv6_line).expect("ipv6 metadata");
        assert_eq!(meta6.src_addr.as_deref(), Some("[::1]:60123"));
        assert_eq!(
            meta6.process_name.as_deref(),
            Some("code helper (renderer).exe")
        );
        assert_eq!(meta6.dest_host.as_deref(), Some("2001:db8::9"));

        let no_proc_line = "[TCP] dial 台湾多选组 (match Match/) 127.0.0.1:53000 --> service.example.test:443 error: broken pipe";
        let meta_np = extract_client_dial_metadata(no_proc_line).expect("no proc metadata");
        assert_eq!(meta_np.src_addr.as_deref(), Some("127.0.0.1:53000"));
        assert_eq!(meta_np.process_name, None);
        assert_eq!(meta_np.dest_host.as_deref(), Some("service.example.test"));
    }

    #[test]
    fn chronic_drip_filters_benign_idle_closes_and_single_proc_single_dest_loops() {
        let mut tracker = SessionStormTracker::new();
        let t0 = Instant::now();

        // 1. Benign local idle connection closes MUST NEVER accumulate or trigger chronic drip.
        for i in 0..24u64 {
            let host = if i % 2 == 0 { "a.example.test" } else { "b.example.test" };
            let proc_name = if i % 2 == 0 { "Microsoft Edge.exe" } else { "curl.exe" };
            let line = format!(
                "[TCP] dial 台湾多选组 (match Match/) 127.0.0.1:{}({proc_name}) --> {host}:443 error: use of closed network connection",
                50000 + i
            );
            let (_, _, _, drip) =
                tracker.observe_log_with_all_signals("warning", &line, t0 + Duration::from_secs(i * 25));
            assert!(drip.is_none(), "benign idle close must never trigger chronic drip");
        }
        assert!(tracker.drain_pending_chronic_drip_alerts(t0 + Duration::from_secs(600)).is_empty());

        // 2. Single process looping on a SINGLE destination host across 6 minutes MUST NOT trigger.
        let mut tracker_loop = SessionStormTracker::new();
        for i in 0..24u64 {
            let line = format!(
                "[TCP] dial 台湾多选组 (match Match/) 127.0.0.1:{}(Updater.exe) --> stuck.example.test:443 error: i/o timeout",
                51000 + i
            );
            let (_, _, _, drip) = tracker_loop.observe_log_with_all_signals(
                "warning",
                &line,
                t0 + Duration::from_secs(i * 25),
            );
            assert!(drip.is_none(), "single-proc single-dest retry loop must not false-trigger");
        }

        // 3. Same single process hitting >= 2 distinct destination hosts across >= 5 distinct minute
        //    buckets with >= 18 real transport errors MUST trigger ChronicDialDripAlert without
        //    crossing the 180s/8 sustained storm threshold (spaced 30s apart => <= 6 per 180s).
        let mut tracker_ok = SessionStormTracker::new();
        let mut fired = None;
        for i in 0..20u64 {
            let host = if i % 2 == 0 { "api1.example.test" } else { "api2.example.test" };
            let line = format!(
                "[TCP] dial 台湾多选组 (match Match/) 127.0.0.1:{}(Microsoft Edge.exe) --> {host}:443 error: dial tcp 198.51.100.30:443: i/o timeout",
                52000 + i
            );
            let (storm, _, _, drip) = tracker_ok.observe_log_with_all_signals(
                "warning",
                &line,
                t0 + Duration::from_secs(i * 30),
            );
            assert!(storm.is_none(), "30s drip must remain below 180s/8 storm threshold");
            if let Some(alert) = drip {
                fired = Some(alert);
                break;
            }
        }
        let alert = fired.expect("expected chronic drip alert at 18th error across >= 5 minutes");
        assert_eq!(alert.group_name, "台湾多选组");
        assert_eq!(alert.error_count, WATCHDOG_CHRONIC_DRIP_THRESHOLD);
        assert!(alert.distinct_minutes >= WATCHDOG_CHRONIC_DRIP_MIN_DISTINCT_MINUTES);
        assert_eq!(alert.window_secs, WATCHDOG_CHRONIC_DRIP_WINDOW.as_secs());

        // 4. Independent 300s cooldown blocks immediate re-fire, and clear_chronic_drip_for_group clears pending.
        let drained = tracker_ok.drain_pending_chronic_drip_alerts(alert.triggered_at + Duration::from_secs(10));
        assert!(drained.contains_key("台湾多选组"));
        tracker_ok.clear_chronic_drip_for_group("台湾多选组");
        assert!(tracker_ok.chronic_drip_errors.get("台湾多选组").is_none());
    }

    #[test]
    fn chronic_drip_minute_buckets_survive_high_rate_remote_close_burst_across_five_minutes() {
        let mut tracker = SessionStormTracker::new();
        let t0 = Instant::now();
        let mut fired = None;

        // 60 remote-forced-close errors per minute across 5 distinct minutes = 300 total errors
        // (> legacy 192-record cap). Minute bucketing must preserve early minute buckets so the
        // 5th distinct minute triggers ChronicDialDripAlert immediately.
        'outer: for minute in 0..5u64 {
            for seq in 0..60u64 {
                let host = if seq % 2 == 0 {
                    "api-a.example.test"
                } else {
                    "api-b.example.test"
                };
                let proc_name = if seq % 2 == 0 {
                    "Microsoft Edge.exe"
                } else {
                    "curl.exe"
                };
                let line = format!(
                    "[TCP] dial 台湾多选组 (match Match/) 127.0.0.1:{}({proc_name}) --> {host}:443 error: wsarecv: An existing connection was forcibly closed by the remote host.",
                    53000 + minute * 100 + seq
                );
                let ts = t0 + Duration::from_secs(minute * 60 + seq);
                let (storm, _, _, drip) =
                    tracker.observe_log_with_all_signals("warning", &line, ts);
                assert!(
                    storm.is_none(),
                    "forcibly closed remote host line should route via chronic drip without firing storm"
                );
                if let Some(alert) = drip {
                    fired = Some(alert);
                    break 'outer;
                }
            }
        }

        let alert = fired.expect(
            "expected chronic drip alert at 5th minute despite 60 errors/min exceeding legacy 192 cap",
        );
        assert_eq!(alert.group_name, "台湾多选组");
        assert_eq!(
            alert.distinct_minutes,
            WATCHDOG_CHRONIC_DRIP_MIN_DISTINCT_MINUTES
        );
        assert_eq!(alert.error_count, 4 * 60 + 1);
        assert_eq!(alert.window_secs, WATCHDOG_CHRONIC_DRIP_WINDOW.as_secs());
    }

    #[test]
    fn chronic_drip_without_process_name_blocks_single_source_port_and_allows_distinct_sources() {
        let t0 = Instant::now();

        // 1. No process name + 2 distinct dest hosts, but ALL errors share the same src_addr:
        //    must be blocked to avoid false-triggering on a single broken client socket/loop.
        let mut tracker_same_src = SessionStormTracker::new();
        for i in 0..20u64 {
            let host = if i % 2 == 0 {
                "api1.example.test"
            } else {
                "api2.example.test"
            };
            let line = format!(
                "[TCP] dial 台湾多选组 (match Match/) 127.0.0.1:54000 --> {host}:443 error: dial tcp 198.51.100.30:443: i/o timeout"
            );
            let (_, _, _, drip) = tracker_same_src.observe_log_with_all_signals(
                "warning",
                &line,
                t0 + Duration::from_secs(i * 30),
            );
            assert!(
                drip.is_none(),
                "no-process errors from a single src_addr must NOT trigger chronic drip"
            );
        }

        // 2. No process name + >= 2 distinct dest hosts + >= 2 distinct src_addrs:
        //    must trigger ChronicDialDripAlert normally.
        let mut tracker_multi_src = SessionStormTracker::new();
        let mut fired = None;
        for i in 0..20u64 {
            let host = if i % 2 == 0 {
                "api1.example.test"
            } else {
                "api2.example.test"
            };
            let line = format!(
                "[TCP] dial 台湾多选组 (match Match/) 127.0.0.1:{} --> {host}:443 error: dial tcp 198.51.100.30:443: i/o timeout",
                54100 + i
            );
            let (_, _, _, drip) = tracker_multi_src.observe_log_with_all_signals(
                "warning",
                &line,
                t0 + Duration::from_secs(i * 30),
            );
            if let Some(alert) = drip {
                fired = Some(alert);
                break;
            }
        }
        let alert = fired.expect(
            "expected no-process errors across distinct dest hosts and distinct src_addrs to trigger",
        );
        assert_eq!(alert.error_count, WATCHDOG_CHRONIC_DRIP_THRESHOLD);
        assert!(alert.distinct_minutes >= WATCHDOG_CHRONIC_DRIP_MIN_DISTINCT_MINUTES);
    }
}
