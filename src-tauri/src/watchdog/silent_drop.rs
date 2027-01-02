//! Active-connection silent-drop (0-RTT / post-handshake reset) detector for the multi-group
//! strategy watchdog.
//!
//! Zero-RTT protocols such as Shadowsocks (`type: ss`) and some chained tunnels report `dial`
//! success immediately on first packet, so upstream mid-stream TCP resets / silent connection
//! purges produce ZERO Mihomo `[warning]` dial logs while repeatedly terminating live AI/HTTPS
//! streams.
//!
//! This module observes lightweight periodic `/connections` snapshots and distinguishes true
//! unplanned multi-process TCP mass drops on an active node from benign local events via strict
//! safeguards:
//! 1. Only TCP connections (excluding natural short-lived UDP session rotation) are tracked;
//! 2. Connection age is measured strictly via RFC3339 `start` (or monotonic `first_seen` fallback
//!    when `start` is absent) and NEVER promoted merely because an ID appeared in a 1s-apart frame;
//! 3. Reconnect churn requires `>= 2` new connections with process/host overlap against dropped
//!    established flows so unrelated background traffic cannot fabricate reconnect churn;
//! 4. Topology/route changes, planned close windows, relay-failover grace windows, sleep/resume
//!    gaps (`> SILENT_DROP_MAX_SAMPLE_GAP`), and concurrent `DIRECT` mass drops reset/suppress
//!    attribution;
//! 5. Per-target topology-aware `Inner` tunnel correlation separates global pre-acceleration,
//!    affinity pre-acceleration, multi-member LB, and explicit chain-front collapses (`SuspectDomesticRelay`
//!    / `SuspectChainFront`) so innocent overseas exits are never blamed;
//! 6. Strikes and dedup windows are bound to `(group_id, node_id, route_fingerprint)` with a 45s
//!    same-wave cooldown and 15-minute 2-strike confirmation so old-topology strikes never bridge
//!    across route/front changes.

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use catcloud_core::core_adapter::ActiveConnection;
use chrono::{DateTime, Utc};

use crate::commands::TopologyVersion;

/// Periodic `/connections` sampling cadence inside the watchdog loop (low-overhead loopback GET).
pub(super) const SILENT_DROP_POLL_INTERVAL: Duration = Duration::from_secs(12);

/// Maximum elapsed gap between consecutive samples; larger jumps indicate sleep/resume or stall
/// and cleanly reset baselines instead of comparing stale pre-sleep connections.
pub(super) const SILENT_DROP_MAX_SAMPLE_GAP: Duration = Duration::from_secs(35);

/// Maximum lifetime of an enqueued `SilentDropHit` before it expires unconsumed.
pub(super) const SILENT_DROP_HIT_MAX_AGE: Duration = Duration::from_secs(90);

/// Minimum connection lifetime before it counts as an established long-lived flow (filtering out
/// short-lived 1–2s HTTP probes/API calls that close naturally between samples).
pub(super) const SILENT_DROP_MIN_CONN_AGE_SECS: i64 = 8;

/// Grace window after any planned connection close or route switch during which drops are ignored.
pub(super) const SILENT_DROP_PLANNED_CLOSE_GRACE: Duration = Duration::from_secs(30);

/// Minimum established baseline connections required on an active node before mass-drop evaluation.
pub(super) const SILENT_DROP_MIN_ESTABLISHED_BASELINE: usize = 6;

/// Minimum established connections dropped in one sampling interval to suspect a silent purge.
pub(super) const SILENT_DROP_MIN_DROPPED_COUNT: usize = 5;

/// Minimum percentage (`0..=100`) of established connections dropped in one sampling interval.
pub(super) const SILENT_DROP_MIN_DROP_RATIO_PCT: usize = 50;

/// Minimum distinct client process names across dropped connections (when process metadata exists)
/// to rule out closing a single browser or restarting one IDE.
pub(super) const SILENT_DROP_MIN_DISTINCT_PROCS: usize = 2;

/// Fallback minimum distinct remote hosts when process names are unavailable (`find-process-mode: off`)
/// or when >= 3 dropped connections carry no process metadata.
pub(super) const SILENT_DROP_MIN_DISTINCT_HOSTS_NO_PROC: usize = 3;

/// Minimum new connections simultaneously established on the active node, distinguishing active
/// mid-session reset+reconnect churn from idle lock-screen expiry.
pub(super) const SILENT_DROP_MIN_RECONNECT_NEW_CONNS: usize = 2;

/// Minimum established `DIRECT` baseline connections before applying concurrent `DIRECT` mass-drop
/// suppression (local ISP / NIC disconnect guard).
pub(super) const SILENT_DROP_DIRECT_GUARD_MIN_BASELINE: usize = 4;

/// Minimum established `Inner` domestic-relay tunnel baseline before attributing a concurrent
/// `>= 50%` tunnel collapse to the domestic pre-acceleration relay.
pub(super) const SILENT_DROP_RELAY_INNER_MIN_BASELINE: usize = 3;

/// Minimum established `Inner` chain-front tunnel baseline before attributing a concurrent
/// `>= 50%` tunnel collapse to the explicit chain-front node/group.
pub(super) const SILENT_DROP_CHAIN_FRONT_INNER_MIN_BASELINE: usize = 2;

/// Minimum gap between two independent silent-drop strikes for the same `(group, node, route)` so
/// one 15-second drop wave spanning two 12s samples cannot double-count into an immediate 2nd strike.
pub(super) const SILENT_DROP_WAVE_DEDUP_COOLDOWN: Duration = Duration::from_secs(45);

/// Sliding window for accumulating independent silent-drop waves toward failover confirmation.
pub(super) const SILENT_DROP_STRIKE_WINDOW: Duration = Duration::from_secs(900);

/// Number of independent silent-drop waves within `SILENT_DROP_STRIKE_WINDOW` required to confirm
/// persistent mid-stream reset behavior and trigger active failover.
pub(super) const SILENT_DROP_STRIKE_THRESHOLD: u32 = 2;

/// Extended sliding window (75 minutes) for catching chronic periodic mid-stream resets spaced
/// slightly beyond the 15-minute short window (e.g. every ~19m).
pub(super) const SILENT_DROP_LONG_STRIKE_WINDOW: Duration = Duration::from_secs(75 * 60);

/// Number of independent silent-drop waves within `SILENT_DROP_LONG_STRIKE_WINDOW` required to
/// confirm chronic instability and trigger active failover.
pub(super) const SILENT_DROP_LONG_STRIKE_THRESHOLD: u32 = 3;

/// Descriptor of one failover-capable business multi-group monitored for silent drops.
#[derive(Debug, Clone)]
pub(super) struct MonitoredGroupTarget {
    pub group_id: String,
    pub group_proxy_name: String,
    pub active_node_id: String,
    pub active_node_proxy_name: String,
    /// Stable routing-path fingerprint for this group+node (encoding preaccel/affinity/chain-front
    /// topology) so strikes never carry over across path or front changes.
    pub route_fingerprint: String,
    /// True when the active node (or chain front) currently traverses domestic pre-acceleration.
    pub uses_domestic_preaccel: bool,
    /// True when domestic pre-acceleration uses multi-member LB/affinity without a unique single tunnel.
    pub preaccel_is_multi_member: bool,
    /// True when explicit chain-front uses a multi-member non-select ChainGroup (e.g. LB/url-test).
    pub chain_front_is_multi_member: bool,
    /// True ONLY when the explicit chain-front path contains at least one switchable multi-member
    /// `ChainGroup` (`>= 2` compiled members). Fixed single-node fronts (`ChainNode`) cannot be
    /// switched independently, so concurrent front-tunnel collapse must be attributable to the
    /// bound chained member rather than deadlocking in indefinite `SuspectChainFront` exemption.
    pub chain_front_has_switchable_group: bool,
    /// True when non-LB domestic pre-acceleration active concrete relay cannot be confirmed right now.
    pub preaccel_identity_uncertain: bool,
    /// Exact Mihomo `Inner` chain tokens for THIS target's domestic pre-acceleration path.
    pub preaccel_inner_tokens: Vec<String>,
    /// Exact Mihomo `Inner` chain tokens for THIS target's explicit chain-front node/group.
    pub chain_front_inner_tokens: Vec<String>,
}

#[derive(Debug, Clone)]
struct TrackedConn {
    process_key: String,
    host_key: String,
    first_seen: Instant,
    established: bool,
}

#[derive(Debug, Clone)]
struct TrackedTunnel {
    first_seen: Instant,
    established: bool,
}

#[derive(Debug, Clone)]
struct GroupConnBaseline {
    active_node_id: String,
    route_fingerprint: String,
    conns: HashMap<String, TrackedConn>,
    preaccel_inners: HashMap<String, TrackedTunnel>,
    chain_front_inners: HashMap<String, TrackedTunnel>,
}

type StrikeKey = (String, String, String);

/// Actionable verdict emitted by [`SilentDropDetector::observe_snapshot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SilentDropVerdict {
    /// Active business connections dropped simultaneously with `>= 50%` of this path's domestic
    /// pre-acceleration `Inner` tunnels (or under ambiguous multi-member LB where domestic relay
    /// stability cannot be proven): escalate domestic relay E2E check without blaming exits.
    SuspectDomesticRelay {
        group_id: String,
        node_id: String,
        route_key: String,
        routing_version: TopologyVersion,
        sampled_at: Instant,
        dropped_app_count: usize,
        prev_app_established: usize,
        distinct_procs: usize,
        distinct_hosts: usize,
        new_conn_count: usize,
        correlated_new_conn_count: usize,
        dropped_relay_inner_count: usize,
        prev_relay_inner_established: usize,
        dropped_front_inner_count: usize,
        prev_front_inner_established: usize,
        uses_domestic_preaccel: bool,
        preaccel_is_multi_member: bool,
        preaccel_identity_uncertain: bool,
        has_chain_front: bool,
    },
    /// Active business connections dropped simultaneously with `>= 50%` of this path's explicit
    /// chain-front `Inner` tunnels while domestic pre-acceleration stayed intact: do NOT blame the
    /// innocent landing exit node with SessionStorm / 900s strong cooldown.
    SuspectChainFront {
        group_id: String,
        node_id: String,
        route_key: String,
        dropped_app_count: usize,
        prev_app_established: usize,
        dropped_front_inner_count: usize,
        prev_front_inner_established: usize,
    },
    /// Confirmed unplanned cross-process TCP mass drop on an active business node while domestic
    /// `DIRECT`, underlying domestic relay `Inner`, and chain-front `Inner` stayed intact.
    ActiveNodeSilentDrop(SilentDropHit),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SilentDropHit {
    pub group_id: String,
    pub node_id: String,
    pub route_fingerprint: String,
    pub uses_domestic_preaccel: bool,
    pub routing_version: TopologyVersion,
    pub sampled_at: Instant,
    pub dropped_count: usize,
    pub prev_established: usize,
    pub distinct_procs: usize,
    pub distinct_hosts: usize,
    pub new_conn_count: usize,
    pub correlated_new_conn_count: usize,
    pub strikes_in_window: u32,
    /// Number of independent waves accumulated within the 75-minute long window
    /// (`SILENT_DROP_LONG_STRIKE_WINDOW`) for this exact `(group_id, node_id, route_fingerprint)`.
    pub long_window_strikes: u32,
    pub confirmed_for_failover: bool,
    /// Non-zero when the active chained node's bound chain-front `Inner` tunnels dropped
    /// concurrently with application flows (diagnostic metadata for logs).
    pub chain_front_dropped_count: usize,
    pub chain_front_prev_established: usize,
    /// True when this failover trigger escalated from repeated unhealed `SuspectChainFront`
    /// collapses on an unchanged switchable `ChainGroup` path (anti-deadlock escape).
    pub escalated_from_chain_front: bool,
    /// True when this hit was promoted from domestic-relay-accompanied silent drops after isolated
    /// cross-cloud A/B review cleared the domestic relay; defaults strictly to `RecoveryOnly`
    /// (never writes persistent SQLite taint, 900s strong cooldown, or strict REJECT by itself).
    pub relay_reviewed: bool,
}

#[derive(Debug, Default)]
pub(super) struct SilentDropDetector {
    last_version: Option<TopologyVersion>,
    last_sample_at: Option<Instant>,
    group_baselines: HashMap<String, GroupConnBaseline>,
    direct_tunnels: HashMap<String, TrackedTunnel>,
    strikes: HashMap<StrikeKey, VecDeque<Instant>>,
    last_wave_at: HashMap<StrikeKey, Instant>,
    chain_front_strikes: HashMap<StrikeKey, VecDeque<Instant>>,
    last_chain_front_wave_at: HashMap<StrikeKey, Instant>,
}

impl SilentDropDetector {
    pub(super) fn new() -> Self {
        Self::default()
    }

    /// Fully reset connection baselines AND accumulated strike history (e.g. core stopped / direct mode).
    pub(super) fn reset_all(&mut self) {
        self.last_version = None;
        self.last_sample_at = None;
        self.group_baselines.clear();
        self.direct_tunnels.clear();
        self.strikes.clear();
        self.last_wave_at.clear();
        self.chain_front_strikes.clear();
        self.last_chain_front_wave_at.clear();
    }

    /// Reset transient connection baselines while preserving valid in-window strikes (e.g. during
    /// short background `probe_running` intervals so a real wave-1 memory is not wiped out).
    pub(super) fn reset_baselines_preserving_strikes(&mut self) {
        self.last_sample_at = None;
        self.group_baselines.clear();
        self.direct_tunnels.clear();
    }

    /// Clear accumulated silent-drop strikes for all path fingerprints of `(group_id, node_id)`.
    pub(super) fn clear_strikes_for(&mut self, group_id: &str, node_id: &str) {
        self.strikes
            .retain(|(gid, nid, _), _| !(gid == group_id && nid == node_id));
        self.last_wave_at
            .retain(|(gid, nid, _), _| !(gid == group_id && nid == node_id));
        self.chain_front_strikes
            .retain(|(gid, nid, _), _| !(gid == group_id && nid == node_id));
        self.last_chain_front_wave_at
            .retain(|(gid, nid, _), _| !(gid == group_id && nid == node_id));
    }

    /// Clear baseline AND accumulated strikes strictly for `group_id` (e.g. after an external live
    /// kernel selector reconciliation) without touching sibling groups.
    pub(super) fn clear_group_state(&mut self, group_id: &str) {
        self.group_baselines.remove(group_id);
        self.strikes.retain(|(gid, _, _), _| gid != group_id);
        self.last_wave_at.retain(|(gid, _, _), _| gid != group_id);
        self.chain_front_strikes
            .retain(|(gid, _, _), _| gid != group_id);
        self.last_chain_front_wave_at
            .retain(|(gid, _, _), _| gid != group_id);
    }

    /// Clear accumulated strikes belonging to paths that traverse `GlobalPreAccel` (leaving bare
    /// direct groups AND independent `AffinityPreAccel` `pool:[...]` carriers intact) when
    /// `preaccel_guard` mitigates or observes a global domestic relay fault.
    pub(super) fn clear_preaccel_strikes(&mut self) {
        self.strikes
            .retain(|(_, _, fp), _| !super::policy::route_fingerprint_is_global_preaccel(fp));
        self.last_wave_at
            .retain(|(_, _, fp), _| !super::policy::route_fingerprint_is_global_preaccel(fp));
        self.chain_front_strikes
            .retain(|(_, _, fp), _| !super::policy::route_fingerprint_is_global_preaccel(fp));
        self.last_chain_front_wave_at
            .retain(|(_, _, fp), _| !super::policy::route_fingerprint_is_global_preaccel(fp));
    }

    /// Clear accumulated strikes belonging ONLY to paths structurally riding on concrete domestic
    /// relay `relay_name` (leaving unrelated carriers and independent affinity pools intact).
    pub(super) fn clear_strikes_for_relay(&mut self, relay_name: &str) {
        let matches =
            |fp: &str| super::policy::route_fingerprint_uses_concrete_relay(fp, relay_name, None);
        self.strikes.retain(|(_, _, fp), _| !matches(fp));
        self.last_wave_at.retain(|(_, _, fp), _| !matches(fp));
        self.chain_front_strikes
            .retain(|(_, _, fp), _| !matches(fp));
        self.last_chain_front_wave_at
            .retain(|(_, _, fp), _| !matches(fp));
    }

    /// Retain ONLY the latest valid in-window strike for an exact `(group_id, node_id, route_fp)`
    /// (and origin queue) when a confirmed silent-drop review kept the active node because no
    /// backup passed dual-origin + cleanliness verification. Preserves the original `sampled_at`
    /// and `last_wave_at` without fabricating timestamps or touching other paths.
    pub(super) fn retain_latest_strike_for(
        &mut self,
        group_id: &str,
        node_id: &str,
        route_fp: &str,
        escalated_from_chain_front: bool,
        now: Instant,
    ) {
        let key: StrikeKey = (
            group_id.to_string(),
            node_id.to_string(),
            route_fp.to_string(),
        );
        let map = if escalated_from_chain_front {
            &mut self.chain_front_strikes
        } else {
            &mut self.strikes
        };
        if let Some(deque) = map.get_mut(&key) {
            while let Some(&front) = deque.front() {
                if now.saturating_duration_since(front) > SILENT_DROP_LONG_STRIKE_WINDOW {
                    deque.pop_front();
                } else {
                    break;
                }
            }
            while deque.len() > 1 {
                deque.pop_front();
            }
            if deque.is_empty() {
                map.remove(&key);
            }
        }
    }

    fn reset_baselines_only(&mut self, version: TopologyVersion, now: Instant) {
        self.last_version = Some(version);
        self.last_sample_at = Some(now);
        self.group_baselines.clear();
        self.direct_tunnels.clear();
    }

    /// Only track TCP (or unspecified network) connections; exclude UDP so natural short-lived
    /// QUIC / DNS / STUN session expiry never contaminates established baselines.
    fn is_tracked_tcp_transport(conn: &ActiveConnection) -> bool {
        let net = conn.network.trim();
        net.is_empty() || net.eq_ignore_ascii_case("tcp")
    }

    fn normalize_process_key(conn: &ActiveConnection) -> String {
        let raw = conn.process.trim();
        if !raw.is_empty() {
            return raw.to_ascii_lowercase();
        }
        let path = conn.process_path.trim();
        if !path.is_empty() {
            let file_name = path
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(path)
                .trim();
            if !file_name.is_empty() {
                return file_name.to_ascii_lowercase();
            }
        }
        String::new()
    }

    fn normalize_host_key(conn: &ActiveConnection) -> String {
        let host = conn.host.trim();
        if !host.is_empty() {
            return host.to_ascii_lowercase();
        }
        let ip = conn.destination_ip.trim();
        if !ip.is_empty() {
            return ip.to_ascii_lowercase();
        }
        String::new()
    }

    fn is_reject_conn(conn: &ActiveConnection) -> bool {
        conn.chains.iter().any(|c| {
            c.eq_ignore_ascii_case("REJECT") || c.eq_ignore_ascii_case("REJECT-DROP")
        }) || conn.rule.eq_ignore_ascii_case("REJECT")
            || conn.rule.eq_ignore_ascii_case("REJECT-DROP")
    }

    fn is_direct_app_conn(conn: &ActiveConnection) -> bool {
        if !Self::is_tracked_tcp_transport(conn)
            || conn.conn_type.eq_ignore_ascii_case("Inner")
            || Self::is_reject_conn(conn)
        {
            return false;
        }
        conn.chains
            .iter()
            .any(|c| c.eq_ignore_ascii_case("DIRECT"))
            || conn.rule.eq_ignore_ascii_case("DIRECT")
    }

    /// Determine whether `conn` is truly established (`>= 8s` old):
    /// - When a valid RFC3339 `conn.start` timestamp exists, ALWAYS enforce true wall age
    ///   `now_utc - start >= 8s` (a 1s-old short request seen in two adjacent samples can NEVER
    ///   be promoted to established);
    /// - Only when `conn.start` is missing or unparseable, fall back to monotonic age
    ///   `now - first_seen >= 8s`.
    fn is_established_conn(
        conn: &ActiveConnection,
        first_seen: Instant,
        now: Instant,
        now_utc: DateTime<Utc>,
    ) -> bool {
        let start_str = conn.start.trim();
        if !start_str.is_empty()
            && let Ok(dt) = DateTime::parse_from_rfc3339(start_str)
        {
            return now_utc
                .signed_duration_since(dt.with_timezone(&Utc))
                .num_seconds()
                >= SILENT_DROP_MIN_CONN_AGE_SECS;
        }
        now.saturating_duration_since(first_seen)
            >= Duration::from_secs(SILENT_DROP_MIN_CONN_AGE_SECS as u64)
    }

    fn extract_direct_tunnels(
        conns: &[ActiveConnection],
        prev_direct: &HashMap<String, TrackedTunnel>,
        now: Instant,
        now_utc: DateTime<Utc>,
    ) -> HashMap<String, TrackedTunnel> {
        let mut map = HashMap::new();
        for conn in conns {
            let id = conn.id.trim();
            if id.is_empty() || !Self::is_direct_app_conn(conn) {
                continue;
            }
            let first_seen = prev_direct.get(id).map_or(now, |t| t.first_seen);
            let established = Self::is_established_conn(conn, first_seen, now, now_utc);
            map.insert(
                id.to_string(),
                TrackedTunnel {
                    first_seen,
                    established,
                },
            );
        }
        map
    }

    fn extract_inner_tunnels_for_tokens(
        conns: &[ActiveConnection],
        tokens: &[String],
        prev_tunnels: Option<&HashMap<String, TrackedTunnel>>,
        now: Instant,
        now_utc: DateTime<Utc>,
    ) -> HashMap<String, TrackedTunnel> {
        let mut map = HashMap::new();
        if tokens.is_empty() {
            return map;
        }
        for conn in conns {
            let id = conn.id.trim();
            // Include BOTH TCP (e.g. AnyTLS/Trojan/SS) and UDP (e.g. Hysteria2/TUIC) `Inner`
            // outer carrier tunnels so multiplexed single-UDP-tunnel domestic relays are tracked
            // accurately when dozens of inner app TCP streams collapse simultaneously.
            let net = conn.network.trim();
            let supported_inner_net = net.is_empty()
                || net.eq_ignore_ascii_case("tcp")
                || net.eq_ignore_ascii_case("udp");
            if id.is_empty()
                || !supported_inner_net
                || !conn.conn_type.eq_ignore_ascii_case("Inner")
                || Self::is_reject_conn(conn)
            {
                continue;
            }
            let matches_token = conn
                .chains
                .iter()
                .any(|c| {
                    let ct = c.trim();
                    tokens.iter().any(|tok| tok == ct)
                });
            if matches_token {
                let first_seen = prev_tunnels
                    .and_then(|p| p.get(id))
                    .map_or(now, |t| t.first_seen);
                let established = Self::is_established_conn(conn, first_seen, now, now_utc);
                map.insert(
                    id.to_string(),
                    TrackedTunnel {
                        first_seen,
                        established,
                    },
                );
            }
        }
        map
    }

    fn extract_group_conns(
        conns: &[ActiveConnection],
        target: &MonitoredGroupTarget,
        prev_conns: Option<&HashMap<String, TrackedConn>>,
        now: Instant,
        now_utc: DateTime<Utc>,
    ) -> HashMap<String, TrackedConn> {
        let mut map = HashMap::new();
        for conn in conns {
            let id = conn.id.trim();
            if id.is_empty()
                || !Self::is_tracked_tcp_transport(conn)
                || conn.conn_type.eq_ignore_ascii_case("Inner")
                || Self::is_reject_conn(conn)
            {
                continue;
            }
            if conn.matches_group_or_node(
                Some(&target.group_proxy_name),
                Some(&target.active_node_proxy_name),
            ) {
                let first_seen = prev_conns
                    .and_then(|p| p.get(id))
                    .map_or(now, |c| c.first_seen);
                map.insert(
                    id.to_string(),
                    TrackedConn {
                        process_key: Self::normalize_process_key(conn),
                        host_key: Self::normalize_host_key(conn),
                        first_seen,
                        established: Self::is_established_conn(conn, first_seen, now, now_utc),
                    },
                );
            }
        }
        map
    }

    fn count_established_dropped_excluding(
        prev: &HashMap<String, TrackedTunnel>,
        curr: &HashMap<String, TrackedTunnel>,
        excluded_ids: &HashSet<String>,
    ) -> (usize, usize) {
        let mut prev_est = 0usize;
        let mut dropped = 0usize;
        for (id, tunnel) in prev {
            if tunnel.established && !excluded_ids.contains(id.as_str()) {
                prev_est += 1;
                if !curr.contains_key(id) {
                    dropped += 1;
                }
            }
        }
        (prev_est, dropped)
    }

    /// Observe one `/connections` snapshot and return any detected silent-drop verdicts.
    ///
    /// Never mutates external state; caller decides whether to wake `preaccel_guard` or trigger
    /// active-node probing and failover through `route_guard`.
    #[allow(clippy::too_many_arguments)]
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn observe_snapshot(
        &mut self,
        version: TopologyVersion,
        targets: &[MonitoredGroupTarget],
        conns: &[ActiveConnection],
        suppress_planned_close: bool,
        in_relay_failover_grace: bool,
        has_recent_direct_outage: bool,
        now: Instant,
        now_utc: DateTime<Utc>,
    ) -> Vec<SilentDropVerdict> {
        let no_targeted = crate::commands::ActiveTargetedManualCloses::default();
        self.observe_snapshot_with_targeted_closes(
            version,
            targets,
            conns,
            suppress_planned_close,
            in_relay_failover_grace,
            has_recent_direct_outage,
            &no_targeted,
            now,
            now_utc,
        )
    }

    /// Targeted-close-aware variant of [`Self::observe_snapshot`]: discounts explicitly closed
    /// connection IDs and resets ONLY explicitly targeted group baselines without globally blinding
    /// sibling groups (especially the primary group).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn observe_snapshot_with_targeted_closes(
        &mut self,
        version: TopologyVersion,
        targets: &[MonitoredGroupTarget],
        conns: &[ActiveConnection],
        suppress_planned_close: bool,
        in_relay_failover_grace: bool,
        has_recent_direct_outage: bool,
        targeted_closes: &crate::commands::ActiveTargetedManualCloses,
        now: Instant,
        now_utc: DateTime<Utc>,
    ) -> Vec<SilentDropVerdict> {
        // Prune expired or path-obsolete strike entries across all groups so old-topology strikes
        // can never combine with a new route/front path.
        let valid_keys: HashSet<(&str, &str, &str)> = targets
            .iter()
            .map(|t| {
                (
                    t.group_id.as_str(),
                    t.active_node_id.as_str(),
                    t.route_fingerprint.as_str(),
                )
            })
            .collect();
        self.strikes.retain(|(gid, nid, fp), deque| {
            while let Some(&front) = deque.front() {
                if now.saturating_duration_since(front) > SILENT_DROP_LONG_STRIKE_WINDOW {
                    deque.pop_front();
                } else {
                    break;
                }
            }
            !deque.is_empty() && valid_keys.contains(&(gid.as_str(), nid.as_str(), fp.as_str()))
        });
        self.last_wave_at.retain(|(gid, nid, fp), ts| {
            now.saturating_duration_since(*ts) <= SILENT_DROP_LONG_STRIKE_WINDOW
                && valid_keys.contains(&(gid.as_str(), nid.as_str(), fp.as_str()))
        });
        self.chain_front_strikes.retain(|(gid, nid, fp), deque| {
            while let Some(&front) = deque.front() {
                if now.saturating_duration_since(front) > SILENT_DROP_LONG_STRIKE_WINDOW {
                    deque.pop_front();
                } else {
                    break;
                }
            }
            !deque.is_empty() && valid_keys.contains(&(gid.as_str(), nid.as_str(), fp.as_str()))
        });
        self.last_chain_front_wave_at.retain(|(gid, nid, fp), ts| {
            now.saturating_duration_since(*ts) <= SILENT_DROP_LONG_STRIKE_WINDOW
                && valid_keys.contains(&(gid.as_str(), nid.as_str(), fp.as_str()))
        });

        // Guard A & B: version change, planned close / failover grace, direct outage, or sleep jump.
        let version_changed = self.last_version != Some(version);
        let gap_too_large = self
            .last_sample_at
            .is_some_and(|prev| now.saturating_duration_since(prev) > SILENT_DROP_MAX_SAMPLE_GAP);
        let first_sample = self.last_sample_at.is_none();

        if version_changed
            || gap_too_large
            || suppress_planned_close
            || in_relay_failover_grace
            || has_recent_direct_outage
        {
            self.reset_baselines_only(version, now);
            self.direct_tunnels =
                Self::extract_direct_tunnels(conns, &HashMap::new(), now, now_utc);
            for target in targets {
                let current_map = Self::extract_group_conns(conns, target, None, now, now_utc);
                let preaccel_inners = Self::extract_inner_tunnels_for_tokens(
                    conns,
                    &target.preaccel_inner_tokens,
                    None,
                    now,
                    now_utc,
                );
                let chain_front_inners = Self::extract_inner_tunnels_for_tokens(
                    conns,
                    &target.chain_front_inner_tokens,
                    None,
                    now,
                    now_utc,
                );
                self.group_baselines.insert(
                    target.group_id.clone(),
                    GroupConnBaseline {
                        active_node_id: target.active_node_id.clone(),
                        route_fingerprint: target.route_fingerprint.clone(),
                        conns: current_map,
                        preaccel_inners,
                        chain_front_inners,
                    },
                );
            }
            return Vec::new();
        }

        // Compute current DIRECT snapshot before overwriting baselines.
        let curr_direct =
            Self::extract_direct_tunnels(conns, &self.direct_tunnels, now, now_utc);
        let (prev_direct_est_len, dropped_direct_est) = Self::count_established_dropped_excluding(
            &self.direct_tunnels,
            &curr_direct,
            &targeted_closes.connection_ids,
        );
        let direct_mass_dropped = prev_direct_est_len >= SILENT_DROP_DIRECT_GUARD_MIN_BASELINE
            && dropped_direct_est * 100 >= prev_direct_est_len * SILENT_DROP_MIN_DROP_RATIO_PCT;

        let mut verdicts: Vec<SilentDropVerdict> = Vec::new();
        let mut next_group_baselines: HashMap<String, GroupConnBaseline> =
            HashMap::with_capacity(targets.len());

        for target in targets {
            let group_targeted_close =
                targeted_closes.matches_group(&target.group_id, &target.group_proxy_name);
            let prev_entry = (!group_targeted_close)
                .then(|| {
                    self.group_baselines.get(&target.group_id).filter(|b| {
                        b.active_node_id == target.active_node_id
                            && b.route_fingerprint == target.route_fingerprint
                    })
                })
                .flatten();
            let current_map = Self::extract_group_conns(
                conns,
                target,
                prev_entry.map(|b| &b.conns),
                now,
                now_utc,
            );
            let curr_preaccel_inners = Self::extract_inner_tunnels_for_tokens(
                conns,
                &target.preaccel_inner_tokens,
                prev_entry.map(|b| &b.preaccel_inners),
                now,
                now_utc,
            );
            let curr_chain_front_inners = Self::extract_inner_tunnels_for_tokens(
                conns,
                &target.chain_front_inner_tokens,
                prev_entry.map(|b| &b.chain_front_inners),
                now,
                now_utc,
            );

            if !first_sample && !direct_mass_dropped && !group_targeted_close {
                if let Some(prev) = prev_entry {
                    let prev_established: Vec<(&String, &TrackedConn)> = prev
                        .conns
                        .iter()
                        .filter(|(id, c)| {
                            c.established && !targeted_closes.connection_ids.contains(id.as_str())
                        })
                        .collect();
                    let prev_est_len = prev_established.len();
                    if prev_est_len >= SILENT_DROP_MIN_ESTABLISHED_BASELINE {
                        let dropped: Vec<&TrackedConn> = prev_established
                            .iter()
                            .filter(|(id, _)| !current_map.contains_key(*id))
                            .map(|(_, c)| *c)
                            .collect();
                        let dropped_count = dropped.len();
                        let new_conns: Vec<&TrackedConn> = current_map
                            .iter()
                            .filter(|(id, _)| !prev.conns.contains_key(*id))
                            .map(|(_, c)| c)
                            .collect();
                        let new_conn_count = new_conns.len();

                        if dropped_count >= SILENT_DROP_MIN_DROPPED_COUNT
                            && dropped_count * 100
                                >= prev_est_len * SILENT_DROP_MIN_DROP_RATIO_PCT
                            && new_conn_count >= SILENT_DROP_MIN_RECONNECT_NEW_CONNS
                        {
                            let mut procs: HashSet<&str> = HashSet::new();
                            let mut dropped_proc_counts: HashMap<&str, usize> = HashMap::new();
                            let mut prev_proc_counts: HashMap<&str, usize> = HashMap::new();
                            let mut hosts: HashSet<&str> = HashSet::new();
                            let mut no_proc_count = 0usize;
                            let mut no_proc_hosts: HashSet<&str> = HashSet::new();
                            for (_, c) in &prev_established {
                                if !c.process_key.is_empty() {
                                    *prev_proc_counts
                                        .entry(c.process_key.as_str())
                                        .or_insert(0) += 1;
                                }
                            }
                            for c in &dropped {
                                if !c.process_key.is_empty() {
                                    procs.insert(c.process_key.as_str());
                                    *dropped_proc_counts
                                        .entry(c.process_key.as_str())
                                        .or_insert(0) += 1;
                                } else {
                                    no_proc_count += 1;
                                    if !c.host_key.is_empty() {
                                        no_proc_hosts.insert(c.host_key.as_str());
                                    }
                                }
                                if !c.host_key.is_empty() {
                                    hosts.insert(c.host_key.as_str());
                                }
                            }
                            let (top_proc_key, dropped_top_proc) = dropped_proc_counts
                                .iter()
                                .max_by(|(ka, va), (kb, vb)| va.cmp(vb).then_with(|| kb.cmp(ka)))
                                .map(|(k, v)| (Some(*k), *v))
                                .unwrap_or((None, 0));
                            let prev_top_proc = top_proc_key
                                .and_then(|k| prev_proc_counts.get(k).copied())
                                .unwrap_or(0);
                            let named_peer_drops: Vec<usize> = dropped_proc_counts
                                .iter()
                                .filter(|(k, _)| Some(**k) != top_proc_key)
                                .map(|(_, v)| *v)
                                .collect();
                            // Cross-app check: either >= 2 distinct named processes dropped, OR
                            // >= 3 unnamed-process connections spanning >= 3 distinct remote hosts,
                            // PLUS dominance protection so a single process's keep-alive pool
                            // churn (e.g. Chrome recycling 40 short-lived flows + 1 stray close in
                            // another app) cannot forge a cross-app silent drop without robust
                            // corroborating peer losses or near-total (>=95%) outage.
                            let raw_cross_app = procs.len() >= SILENT_DROP_MIN_DISTINCT_PROCS
                                || (no_proc_count >= SILENT_DROP_MIN_DISTINCT_HOSTS_NO_PROC
                                    && no_proc_hosts.len()
                                        >= SILENT_DROP_MIN_DISTINCT_HOSTS_NO_PROC);
                            let cross_app_confirmed = raw_cross_app
                                && passes_cross_app_dominance_guard(
                                    prev_est_len,
                                    dropped_count,
                                    prev_top_proc,
                                    dropped_top_proc,
                                    &named_peer_drops,
                                    procs.len(),
                                );

                            // Strict reconnect correlation: match BEFORE counting so unrelated
                            // background bursts or a different known process touching the same
                            // host can NEVER pad the reconnect count. When both the new flow and
                            // dropped flows carry process names, match strictly by process name;
                            // fall back to destination host ONLY when either side lacks process
                            // metadata (e.g. `find-process-mode: off` / unnamed flows).
                            let correlated_new_conn_count = new_conns
                                .iter()
                                .filter(|nc| {
                                    if !nc.process_key.is_empty() {
                                        procs.contains(nc.process_key.as_str())
                                            || (!nc.host_key.is_empty()
                                                && no_proc_hosts.contains(nc.host_key.as_str()))
                                    } else {
                                        !nc.host_key.is_empty()
                                            && hosts.contains(nc.host_key.as_str())
                                    }
                                })
                                .count();
                            let has_reconnect_overlap =
                                correlated_new_conn_count >= SILENT_DROP_MIN_RECONNECT_NEW_CONNS;

                            if cross_app_confirmed && has_reconnect_overlap {
                                let (prev_preaccel_est, dropped_preaccel_est) =
                                    Self::count_established_dropped_excluding(
                                        &prev.preaccel_inners,
                                        &curr_preaccel_inners,
                                        &targeted_closes.connection_ids,
                                    );
                                // Single-tunnel multiplexed carrier protection (RL-08): an AnyTLS /
                                // Hysteria2 / TUIC domestic relay frequently carries dozens of app
                                // TCP streams inside 1–2 multiplexed `Inner` tunnels. When ALL
                                // established inner tunnels (1/1 or 2/2) collapse concurrently with
                                // cross-app TCP mass drops, escalate to `SuspectDomesticRelay`
                                // instead of misblaming the overseas exit node.
                                let multiplexed_single_relay_collapsed = target.uses_domestic_preaccel
                                    && prev_preaccel_est >= 1
                                    && prev_preaccel_est < SILENT_DROP_RELAY_INNER_MIN_BASELINE
                                    && dropped_preaccel_est == prev_preaccel_est;
                                let relay_inner_mass_dropped = target.uses_domestic_preaccel
                                    && ((prev_preaccel_est >= SILENT_DROP_RELAY_INNER_MIN_BASELINE
                                        && dropped_preaccel_est * 100
                                            >= prev_preaccel_est * SILENT_DROP_MIN_DROP_RATIO_PCT)
                                        || multiplexed_single_relay_collapsed);
                                // Under multi-member LB/affinity (where a single member failure may
                                // drop even 1 multiplexed Inner tunnel without hitting 50% of the
                                // union baseline) OR when the active domestic relay identity cannot
                                // be confirmed, conservatively escalate domestic relay E2E checks
                                // instead of blaming overseas exits or bridging strikes across swaps.
                                let ambiguous_multi_member_preaccel = target.uses_domestic_preaccel
                                    && (target.preaccel_identity_uncertain
                                        || (target.preaccel_is_multi_member
                                            && (prev_preaccel_est
                                                < SILENT_DROP_RELAY_INNER_MIN_BASELINE
                                                || dropped_preaccel_est >= 1)));

                                let (prev_front_est, dropped_front_est) =
                                    Self::count_established_dropped_excluding(
                                        &prev.chain_front_inners,
                                        &curr_chain_front_inners,
                                        &targeted_closes.connection_ids,
                                    );
                                let chain_front_mass_dropped = !target
                                    .chain_front_inner_tokens
                                    .is_empty()
                                    && prev_front_est >= SILENT_DROP_CHAIN_FRONT_INNER_MIN_BASELINE
                                    && dropped_front_est * 100
                                        >= prev_front_est * SILENT_DROP_MIN_DROP_RATIO_PCT;
                                // Symmetric conservative protection for multi-member non-select
                                // ChainGroup fronts (even without domestic pre-acceleration):
                                // when one front member dies while another stays up, the union ratio
                                // can sit below 50%; treat >= 1 dropped front tunnel (or low baseline)
                                // as `SuspectChainFront` so innocent landing exits are never blamed.
                                let ambiguous_multi_member_chain_front = !target
                                    .chain_front_inner_tokens
                                    .is_empty()
                                    && target.chain_front_is_multi_member
                                    && (prev_front_est < SILENT_DROP_CHAIN_FRONT_INNER_MIN_BASELINE
                                        || dropped_front_est >= 1);

                                let key: StrikeKey = (
                                    target.group_id.clone(),
                                    target.active_node_id.clone(),
                                    target.route_fingerprint.clone(),
                                );

                                if relay_inner_mass_dropped || ambiguous_multi_member_preaccel {
                                    // Do NOT wipe prior independent strikes here; `runner` clears
                                    // preaccel-coupled strikes atomically if `preaccel_guard`
                                    // confirms a real domestic relay outage/switch, or promotes
                                    // this raw wave through `RelayWaveBook` if A/B clears the relay.
                                    verdicts.push(SilentDropVerdict::SuspectDomesticRelay {
                                        group_id: target.group_id.clone(),
                                        node_id: target.active_node_id.clone(),
                                        route_key: target.route_fingerprint.clone(),
                                        routing_version: version,
                                        sampled_at: now,
                                        dropped_app_count: dropped_count,
                                        prev_app_established: prev_est_len,
                                        distinct_procs: procs.len(),
                                        distinct_hosts: hosts.len(),
                                        new_conn_count,
                                        correlated_new_conn_count,
                                        dropped_relay_inner_count: dropped_preaccel_est,
                                        prev_relay_inner_established: prev_preaccel_est,
                                        dropped_front_inner_count: dropped_front_est,
                                        prev_front_inner_established: prev_front_est,
                                        uses_domestic_preaccel: target.uses_domestic_preaccel,
                                        preaccel_is_multi_member: target.preaccel_is_multi_member,
                                        preaccel_identity_uncertain: target
                                            .preaccel_identity_uncertain,
                                        has_chain_front: !target.chain_front_inner_tokens.is_empty(),
                                    });
                                } else if target.chain_front_has_switchable_group
                                    && (chain_front_mass_dropped
                                        || ambiguous_multi_member_chain_front)
                                {
                                    // Switchable multi-member ChainGroup front: protect the shared
                                    // overseas landing on the 1st wave (`SuspectChainFront`), but
                                    // if the SAME unchanged `route_fingerprint` collapses again
                                    // within 15m (the front group failed to heal or swap fronts),
                                    // escalate to `ActiveNodeSilentDrop` so the business group is
                                    // never deadlocked on a repeatedly resetting chain front.
                                    self.strikes.remove(&key);
                                    self.last_wave_at.remove(&key);
                                    let in_cf_wave_dedup = self
                                        .last_chain_front_wave_at
                                        .get(&key)
                                        .is_some_and(|last| {
                                            now.saturating_duration_since(*last)
                                                < SILENT_DROP_WAVE_DEDUP_COOLDOWN
                                        });
                                    if !in_cf_wave_dedup {
                                        self.last_chain_front_wave_at.insert(key.clone(), now);
                                        let entry =
                                            self.chain_front_strikes.entry(key).or_default();
                                        while let Some(&front) = entry.front() {
                                            if now.saturating_duration_since(front)
                                                > SILENT_DROP_LONG_STRIKE_WINDOW
                                            {
                                                entry.pop_front();
                                            } else {
                                                break;
                                            }
                                        }
                                        if entry.len() >= 16 {
                                            entry.pop_front();
                                        }
                                        entry.push_back(now);
                                        let cf_strikes_15m = entry
                                            .iter()
                                            .filter(|&&ts| {
                                                now.saturating_duration_since(ts)
                                                    <= SILENT_DROP_STRIKE_WINDOW
                                            })
                                            .count()
                                            as u32;
                                        let cf_strikes_75m = entry.len() as u32;
                                        if cf_strikes_15m >= SILENT_DROP_STRIKE_THRESHOLD
                                            || cf_strikes_75m >= SILENT_DROP_LONG_STRIKE_THRESHOLD
                                        {
                                            verdicts.push(
                                                SilentDropVerdict::ActiveNodeSilentDrop(
                                                    SilentDropHit {
                                                        group_id: target.group_id.clone(),
                                                        node_id: target.active_node_id.clone(),
                                                        route_fingerprint: target
                                                            .route_fingerprint
                                                            .clone(),
                                                        uses_domestic_preaccel: target
                                                            .uses_domestic_preaccel,
                                                        routing_version: version,
                                                        sampled_at: now,
                                                        dropped_count,
                                                        prev_established: prev_est_len,
                                                        distinct_procs: procs.len(),
                                                        distinct_hosts: hosts.len(),
                                                        new_conn_count,
                                                        correlated_new_conn_count,
                                                        strikes_in_window: cf_strikes_15m,
                                                        long_window_strikes: cf_strikes_75m,
                                                        confirmed_for_failover: true,
                                                        chain_front_dropped_count: dropped_front_est,
                                                        chain_front_prev_established: prev_front_est,
                                                        escalated_from_chain_front: true,
                                                        relay_reviewed: false,
                                                    },
                                                ),
                                            );
                                        } else {
                                            verdicts.push(SilentDropVerdict::SuspectChainFront {
                                                group_id: target.group_id.clone(),
                                                node_id: target.active_node_id.clone(),
                                                route_key: target.route_fingerprint.clone(),
                                                dropped_app_count: dropped_count,
                                                prev_app_established: prev_est_len,
                                                dropped_front_inner_count: dropped_front_est,
                                                prev_front_inner_established: prev_front_est,
                                            });
                                        }
                                    }
                                } else {
                                    // Direct outbound OR fixed single-node chain front (no
                                    // switchable front group exists, e.g. `ChainNode` clones):
                                    // attribute silent drops directly to this bound business
                                    // member so 1-to-1 SS/VLESS chained clones never deadlock.
                                    let in_wave_dedup =
                                        self.last_wave_at.get(&key).is_some_and(|last| {
                                            now.saturating_duration_since(*last)
                                                < SILENT_DROP_WAVE_DEDUP_COOLDOWN
                                        });
                                    if !in_wave_dedup {
                                        self.last_wave_at.insert(key.clone(), now);
                                        let entry = self.strikes.entry(key).or_default();
                                        while let Some(&front) = entry.front() {
                                            if now.saturating_duration_since(front)
                                                > SILENT_DROP_LONG_STRIKE_WINDOW
                                            {
                                                entry.pop_front();
                                            } else {
                                                break;
                                            }
                                        }
                                        if entry.len() >= 16 {
                                            entry.pop_front();
                                        }
                                        entry.push_back(now);
                                        let strikes_in_window = entry
                                            .iter()
                                            .filter(|&&ts| {
                                                now.saturating_duration_since(ts)
                                                    <= SILENT_DROP_STRIKE_WINDOW
                                            })
                                            .count()
                                            as u32;
                                        let long_window_strikes = entry.len() as u32;
                                        let confirmed_for_failover =
                                            strikes_in_window >= SILENT_DROP_STRIKE_THRESHOLD
                                                || long_window_strikes
                                                    >= SILENT_DROP_LONG_STRIKE_THRESHOLD;
                                        verdicts.push(SilentDropVerdict::ActiveNodeSilentDrop(
                                            SilentDropHit {
                                                group_id: target.group_id.clone(),
                                                node_id: target.active_node_id.clone(),
                                                route_fingerprint: target.route_fingerprint.clone(),
                                                uses_domestic_preaccel: target.uses_domestic_preaccel,
                                                routing_version: version,
                                                sampled_at: now,
                                                dropped_count,
                                                prev_established: prev_est_len,
                                                distinct_procs: procs.len(),
                                                distinct_hosts: hosts.len(),
                                                new_conn_count,
                                                correlated_new_conn_count,
                                                strikes_in_window,
                                                long_window_strikes,
                                                confirmed_for_failover,
                                                chain_front_dropped_count: if chain_front_mass_dropped {
                                                    dropped_front_est
                                                } else {
                                                    0
                                                },
                                                chain_front_prev_established: if chain_front_mass_dropped {
                                                    prev_front_est
                                                } else {
                                                    0
                                                },
                                                escalated_from_chain_front: false,
                                                relay_reviewed: false,
                                            },
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
            }

            next_group_baselines.insert(
                target.group_id.clone(),
                GroupConnBaseline {
                    active_node_id: target.active_node_id.clone(),
                    route_fingerprint: target.route_fingerprint.clone(),
                    conns: current_map,
                    preaccel_inners: curr_preaccel_inners,
                    chain_front_inners: curr_chain_front_inners,
                },
            );
        }

        self.last_version = Some(version);
        self.last_sample_at = Some(now);
        self.group_baselines = next_group_baselines;
        self.direct_tunnels = curr_direct;

        verdicts
    }
}

/// Guard against single-process keep-alive tidal churn (such as a browser closing 40 idle pools
/// while 1-2 unrelated apps close a single socket) impersonating a genuine cross-app silent drop:
/// - When no single named process dominates (`<70%` of drops, `<70%` of baseline, and peers lost
///   more than trivial 1-2 stray sockets), returns `true` immediately.
/// - When one named process dominates, requires EITHER robust independent peer losses
///   (`>=2` named peer processes losing `>=3` sockets each, OR `>=1` named peer losing `>=3`
///   sockets with total named peer drops `>=20%` of total drops), OR a near-total multi-process
///   collapse (`>=95%` of established sockets vanished across `>=2` named processes).
pub(super) fn passes_cross_app_dominance_guard(
    prev_est_len: usize,
    dropped_count: usize,
    prev_top_proc: usize,
    dropped_top_proc: usize,
    named_peer_drops: &[usize],
    distinct_named_procs: usize,
) -> bool {
    if dropped_top_proc == 0 || dropped_count == 0 || prev_est_len == 0 {
        return true;
    }
    let at_least_pct = |num: usize, den: usize, pct: u128| -> bool {
        den != 0 && (num as u128) * 100 >= (den as u128) * pct
    };
    let rest_all = dropped_count.saturating_sub(dropped_top_proc);
    let rest_named: usize = named_peer_drops.iter().sum();
    let strong_peer_witnesses = named_peer_drops.iter().filter(|&&n| n >= 3).count();

    let single_proc_concentrated = at_least_pct(dropped_top_proc, dropped_count, 70)
        || (at_least_pct(prev_top_proc, prev_est_len, 70)
            && at_least_pct(dropped_top_proc, dropped_count, 50))
        || (rest_all <= 2 && (rest_all as u128) * 100 <= (dropped_count as u128) * 10);

    if !single_proc_concentrated {
        return true;
    }
    let robust_peers = strong_peer_witnesses >= 2
        || (strong_peer_witnesses >= 1 && at_least_pct(rest_named, dropped_count, 20));
    let near_total_multi_proc = distinct_named_procs >= SILENT_DROP_MIN_DISTINCT_PROCS
        && at_least_pct(dropped_count, prev_est_len, 95);

    robust_peers || near_total_multi_proc
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_version(sel_gen: u64) -> TopologyVersion {
        TopologyVersion {
            core_session_id: 1,
            topology_gen: 1,
            route_selection_gen: sel_gen,
        }
    }

    fn mk_target(uses_preaccel: bool) -> MonitoredGroupTarget {
        MonitoredGroupTarget {
            group_id: "grp-tw".to_string(),
            group_proxy_name: "台湾多选组".to_string(),
            active_node_id: "node-ss-ip4".to_string(),
            active_node_proxy_name: "TW-Residential-SS-04".to_string(),
            route_fingerprint: if uses_preaccel {
                "pa:⚡ 国内预加速入口|🔄 预加速自动双活:lb:0:cf:".to_string()
            } else {
                "pa::lb:0:cf:".to_string()
            },
            uses_domestic_preaccel: uses_preaccel,
            preaccel_is_multi_member: false,
            chain_front_is_multi_member: false,
            chain_front_has_switchable_group: false,
            preaccel_identity_uncertain: false,
            preaccel_inner_tokens: if uses_preaccel {
                vec![
                    "⚡ 国内预加速入口".to_string(),
                    "🔄 预加速自动双活".to_string(),
                ]
            } else {
                Vec::new()
            },
            chain_front_inner_tokens: Vec::new(),
        }
    }

    fn mk_app_conn(
        id: &str,
        process: &str,
        host: &str,
        start_utc: DateTime<Utc>,
        chains: &[&str],
    ) -> ActiveConnection {
        ActiveConnection {
            id: id.to_string(),
            start: start_utc.to_rfc3339(),
            chains: chains.iter().map(|s| (*s).to_string()).collect(),
            conn_type: "TUN".to_string(),
            network: "tcp".to_string(),
            process: process.to_string(),
            host: host.to_string(),
            ..Default::default()
        }
    }

    fn mk_inner_conn(
        id: &str,
        chains: &[&str],
        start_utc: DateTime<Utc>,
    ) -> ActiveConnection {
        ActiveConnection {
            id: id.to_string(),
            start: start_utc.to_rfc3339(),
            chains: chains.iter().map(|s| (*s).to_string()).collect(),
            conn_type: "Inner".to_string(),
            network: "tcp".to_string(),
            ..Default::default()
        }
    }

    fn mk_baseline_batch(
        prefix: &str,
        start_utc: DateTime<Utc>,
        count: usize,
        single_proc: bool,
    ) -> Vec<ActiveConnection> {
        let procs = ["language_server.exe", "agy.exe", "chrome.exe"];
        let hosts = [
            "daily-cloudcode-pa.googleapis.com",
            "play.googleapis.com",
            "api.github.com",
            "chatgpt.com",
        ];
        (0..count)
            .map(|i| {
                let proc_name = if single_proc {
                    "chrome.exe"
                } else {
                    procs[i % procs.len()]
                };
                mk_app_conn(
                    &format!("{prefix}-{i}"),
                    proc_name,
                    hosts[i % hosts.len()],
                    start_utc,
                    &["TW-Residential-SS-04", "台湾多选组"],
                )
            })
            .collect()
    }

    #[test]
    fn two_separated_cross_process_silent_drop_waves_confirm_failover_while_single_wave_observes() {
        let mut det = SilentDropDetector::new();
        let ver = mk_version(1);
        let targets = vec![mk_target(true)];
        let t0 = Instant::now();
        let utc0 = Utc::now();
        let old_start = utc0 - chrono::Duration::seconds(30);

        // Initial baseline: 8 established cross-process app conns + 4 stable domestic relay Inner tunnels.
        let mut s0 = mk_baseline_batch("w0", old_start, 8, false);
        for i in 0..4 {
            s0.push(mk_inner_conn(
                &format!("rel-{i}"),
                &["Ali-HZ-443", "🔄 预加速自动双活", "⚡ 国内预加速入口"],
                old_start,
            ));
        }
        assert!(det
            .observe_snapshot(ver, &targets, &s0, false, false, false, t0, utc0)
            .is_empty());

        // Wave 1 at t0+12s: 6 of 8 established conns vanish, 3 overlapping new conns reconnect; relay Inner stays 4/4 intact!
        let t1 = t0 + Duration::from_secs(12);
        let utc1 = utc0 + chrono::Duration::seconds(12);
        let mut s1: Vec<ActiveConnection> = s0
            .iter()
            .filter(|c| c.id == "w0-0" || c.id == "w0-1" || c.id.starts_with("rel-"))
            .cloned()
            .collect();
        s1.extend(mk_baseline_batch("w1", utc1, 3, false));
        let v1 = det.observe_snapshot(ver, &targets, &s1, false, false, false, t1, utc1);
        assert_eq!(v1.len(), 1);
        match &v1[0] {
            SilentDropVerdict::ActiveNodeSilentDrop(hit) => {
                assert_eq!(hit.dropped_count, 6);
                assert_eq!(hit.prev_established, 8);
                assert!(hit.distinct_procs >= 2);
                assert_eq!(hit.new_conn_count, 3);
                assert_eq!(hit.strikes_in_window, 1);
                assert_eq!(hit.routing_version, ver);
                assert!(!hit.confirmed_for_failover, "1st strike must observe only");
            }
            other => panic!("expected ActiveNodeSilentDrop, got {other:?}"),
        }

        // Same wave spill at t1+24s (within 45s dedup cooldown) MUST NOT double-count to strike 2.
        let t_mid_base = t1 + Duration::from_secs(12);
        let utc_mid_base = utc1 + chrono::Duration::seconds(12);
        let mut s_mid =
            mk_baseline_batch("w2", utc_mid_base - chrono::Duration::seconds(20), 8, false);
        for i in 0..4 {
            s_mid.push(mk_inner_conn(
                &format!("rel-{i}"),
                &["Ali-HZ-443", "🔄 预加速自动双活", "⚡ 国内预加速入口"],
                old_start,
            ));
        }
        assert!(det
            .observe_snapshot(ver, &targets, &s_mid, false, false, false, t_mid_base, utc_mid_base)
            .is_empty());

        let t_dup = t_mid_base + Duration::from_secs(12);
        let utc_dup = utc_mid_base + chrono::Duration::seconds(12);
        let mut s_dup: Vec<ActiveConnection> = s_mid
            .iter()
            .filter(|c| c.id.starts_with("rel-"))
            .cloned()
            .collect();
        s_dup.extend(mk_baseline_batch("w3", utc_dup, 6, false));
        assert!(
            det.observe_snapshot(ver, &targets, &s_dup, false, false, false, t_dup, utc_dup)
                .is_empty(),
            "drop within 45s same-wave dedup window must not double-count"
        );

        // Rebuild established baseline at t_dup+12s, then Wave 2 at t1+48s (>= 45s dedup) -> confirmed!
        let t_b2 = t_dup + Duration::from_secs(12);
        let utc_b2 = utc_dup + chrono::Duration::seconds(12);
        let mut s_b2 = mk_baseline_batch("w4", utc_b2 - chrono::Duration::seconds(20), 8, false);
        for i in 0..4 {
            s_b2.push(mk_inner_conn(
                &format!("rel-{i}"),
                &["Ali-HZ-443", "🔄 预加速自动双活", "⚡ 国内预加速入口"],
                old_start,
            ));
        }
        assert!(det
            .observe_snapshot(ver, &targets, &s_b2, false, false, false, t_b2, utc_b2)
            .is_empty());

        let t2 = t_b2 + Duration::from_secs(12);
        let utc2 = utc_b2 + chrono::Duration::seconds(12);
        let mut s2: Vec<ActiveConnection> = s_b2
            .iter()
            .filter(|c| c.id == "w4-0" || c.id.starts_with("rel-"))
            .cloned()
            .collect();
        s2.extend(mk_baseline_batch("w5", utc2, 4, false));
        let v2 = det.observe_snapshot(ver, &targets, &s2, false, false, false, t2, utc2);
        assert_eq!(v2.len(), 1);
        match &v2[0] {
            SilentDropVerdict::ActiveNodeSilentDrop(hit) => {
                assert_eq!(hit.strikes_in_window, 2);
                assert!(
                    hit.confirmed_for_failover,
                    "2nd separated wave must confirm failover"
                );
            }
            other => panic!("expected confirmed ActiveNodeSilentDrop, got {other:?}"),
        }
    }

    #[test]
    fn short_lived_1s_and_4s_flows_udp_rotation_and_unrelated_new_flows_never_trigger() {
        let ver = mk_version(1);
        let targets = vec![mk_target(false)];
        let t0 = Instant::now();
        let utc0 = Utc::now();

        // 1. Short-lived 1.1s HTTP flows seen across 1s-apart samples MUST NOT promote to established.
        {
            let mut det = SilentDropDetector::new();
            let s_24 = mk_baseline_batch("short", utc0, 6, false);
            assert!(det
                .observe_snapshot(ver, &targets, &s_24, false, false, false, t0, utc0)
                .is_empty());
            // 1s later: still only 1s old (< 8s) -> MUST remain unestablished!
            let t_25 = t0 + Duration::from_secs(1);
            let utc_25 = utc0 + chrono::Duration::seconds(1);
            assert!(det
                .observe_snapshot(ver, &targets, &s_24, false, false, false, t_25, utc_25)
                .is_empty());
            // 4s later: still only 5s old (< 8s) -> MUST remain unestablished!
            let t_29 = t_25 + Duration::from_secs(4);
            let utc_29 = utc_25 + chrono::Duration::seconds(4);
            assert!(det
                .observe_snapshot(ver, &targets, &s_24, false, false, false, t_29, utc_29)
                .is_empty());
            // Next sample: all 6 short requests finished naturally + 3 new flows -> MUST NOT trigger!
            let t_37 = t_29 + Duration::from_secs(8);
            let utc_37 = utc_29 + chrono::Duration::seconds(8);
            let s_37 = mk_baseline_batch("fresh", utc_37, 3, false);
            assert!(
                det.observe_snapshot(ver, &targets, &s_37, false, false, false, t_37, utc_37)
                    .is_empty(),
                "1s/4s adjacent samples must never promote short-lived requests to established"
            );
        }

        // 2. UDP session rotation (even > 30s old) MUST NOT count toward TCP silent-drop baselines.
        {
            let mut det = SilentDropDetector::new();
            let old_start = utc0 - chrono::Duration::seconds(30);
            let mut s0 = mk_baseline_batch("udp", old_start, 8, false);
            for c in &mut s0 {
                c.network = "udp".to_string();
            }
            det.observe_snapshot(ver, &targets, &s0, false, false, false, t0, utc0);
            let t1 = t0 + Duration::from_secs(12);
            let utc1 = utc0 + chrono::Duration::seconds(12);
            let mut s1 = mk_baseline_batch("udp-new", utc1, 4, false);
            for c in &mut s1 {
                c.network = "udp".to_string();
            }
            assert!(
                det.observe_snapshot(ver, &targets, &s1, false, false, false, t1, utc1)
                    .is_empty(),
                "UDP session expiry/rotation must never trigger TCP silent-drop detection"
            );
        }

        // 3. Unrelated background new connections (zero process/host overlap with dropped flows)
        //    MUST NOT pass as reconnect churn.
        {
            let mut det = SilentDropDetector::new();
            let old_start = utc0 - chrono::Duration::seconds(30);
            let s0 = mk_baseline_batch("drop", old_start, 8, false);
            det.observe_snapshot(ver, &targets, &s0, false, false, false, t0, utc0);
            let t1 = t0 + Duration::from_secs(12);
            let utc1 = utc0 + chrono::Duration::seconds(12);
            let s1 = vec![
                mk_app_conn(
                    "unrel-0",
                    "spotify.exe",
                    "audio.spotify.com",
                    utc1,
                    &["TW-Residential-SS-04", "台湾多选组"],
                ),
                mk_app_conn(
                    "unrel-1",
                    "steam.exe",
                    "cdn.steampowered.com",
                    utc1,
                    &["TW-Residential-SS-04", "台湾多选组"],
                ),
            ];
            assert!(
                det.observe_snapshot(ver, &targets, &s1, false, false, false, t1, utc1)
                    .is_empty(),
                "unrelated new flows with zero process/host overlap must not confirm reconnect churn"
            );
        }
    }

    #[test]
    fn topology_aware_inner_attribution_handles_affinity_chain_front_lb_and_path_change() {
        let ver = mk_version(1);
        let t0 = Instant::now();
        let utc0 = Utc::now();
        let old_start = utc0 - chrono::Duration::seconds(30);

        // 1. Switchable ChainGroup front Inner tunnel collapse -> 1st wave SuspectChainFront (NOT overseas exit strike).
        {
            let mut det = SilentDropDetector::new();
            let mut target = mk_target(true);
            target.chain_front_has_switchable_group = true;
            target.chain_front_inner_tokens = vec!["HK-Front-01".to_string()];
            target.route_fingerprint = "pa:⚡ 国内预加速入口:lb:0:cf:HK-Front-01".to_string();
            let targets = vec![target];

            let mut s0 = mk_baseline_batch("cf", old_start, 8, false);
            for i in 0..4 {
                s0.push(mk_inner_conn(
                    &format!("pa-{i}"),
                    &["Ali-HZ-443", "⚡ 国内预加速入口"],
                    old_start,
                ));
            }
            for i in 0..3 {
                s0.push(mk_inner_conn(
                    &format!("front-{i}"),
                    &["HK-Front-01"],
                    old_start,
                ));
            }
            det.observe_snapshot(ver, &targets, &s0, false, false, false, t0, utc0);

            // Domestic preaccel stays 4/4 intact, while 2/3 chain-front Inner tunnels vanish!
            let t1 = t0 + Duration::from_secs(12);
            let utc1 = utc0 + chrono::Duration::seconds(12);
            let mut s1 = mk_baseline_batch("re", utc1, 3, false);
            for i in 0..4 {
                s1.push(mk_inner_conn(
                    &format!("pa-{i}"),
                    &["Ali-HZ-443", "⚡ 国内预加速入口"],
                    old_start,
                ));
            }
            s1.push(mk_inner_conn("front-0", &["HK-Front-01"], old_start));
            let verdicts = det.observe_snapshot(ver, &targets, &s1, false, false, false, t1, utc1);
            assert_eq!(verdicts.len(), 1);
            assert!(
                matches!(
                    verdicts[0],
                    SilentDropVerdict::SuspectChainFront {
                        dropped_front_inner_count: 2,
                        prev_front_inner_established: 3,
                        ..
                    }
                ),
                "chain-front collapse must yield SuspectChainFront, got {:?}",
                verdicts[0]
            );
        }

        // 2. Affinity preaccel Inner collapse only affects the affinity group (never confused by global relay).
        {
            let mut det = SilentDropDetector::new();
            let mut target = mk_target(true);
            target.preaccel_inner_tokens = vec!["🎯 亲和中转组-B".to_string()];
            target.route_fingerprint = "pa:🎯 亲和中转组-B:lb:0:cf:".to_string();
            let targets = vec![target];

            let mut s0 = mk_baseline_batch("af", old_start, 8, false);
            for i in 0..4 {
                s0.push(mk_inner_conn(
                    &format!("glob-{i}"),
                    &["Ali-SH-443", "⚡ 国内预加速入口"],
                    old_start,
                ));
                s0.push(mk_inner_conn(
                    &format!("aff-{i}"),
                    &["Ali-HZ-443", "🎯 亲和中转组-B"],
                    old_start,
                ));
            }
            det.observe_snapshot(ver, &targets, &s0, false, false, false, t0, utc0);

            // Global relay stays 4/4 intact, affinity group B loses 4/4 -> MUST attribute to domestic relay!
            let t1 = t0 + Duration::from_secs(12);
            let utc1 = utc0 + chrono::Duration::seconds(12);
            let mut s1 = mk_baseline_batch("re", utc1, 3, false);
            for i in 0..4 {
                s1.push(mk_inner_conn(
                    &format!("glob-{i}"),
                    &["Ali-SH-443", "⚡ 国内预加速入口"],
                    old_start,
                ));
            }
            let verdicts = det.observe_snapshot(ver, &targets, &s1, false, false, false, t1, utc1);
            assert_eq!(verdicts.len(), 1);
            assert!(matches!(
                verdicts[0],
                SilentDropVerdict::SuspectDomesticRelay {
                    dropped_relay_inner_count: 4,
                    ..
                }
            ));
        }

        // 3. Path/front change on the same landing node invalidates old strike (never bridges to strike 2).
        {
            let mut det = SilentDropDetector::new();
            let mut target_a = mk_target(false);
            target_a.route_fingerprint = "pa::lb:0:cf:Front-A".to_string();
            let s0 = mk_baseline_batch("p1", old_start, 8, false);
            det.observe_snapshot(ver, &[target_a.clone()], &s0, false, false, false, t0, utc0);
            let t1 = t0 + Duration::from_secs(12);
            let utc1 = utc0 + chrono::Duration::seconds(12);
            let s1 = mk_baseline_batch("p1-re", utc1, 3, false);
            let v1 = det.observe_snapshot(ver, &[target_a], &s1, false, false, false, t1, utc1);
            assert!(matches!(
                v1.first(),
                Some(SilentDropVerdict::ActiveNodeSilentDrop(SilentDropHit {
                    strikes_in_window: 1,
                    ..
                }))
            ));

            // Switch front from Front-A to Front-B while keeping the same landing node ID.
            let mut target_b = mk_target(false);
            target_b.route_fingerprint = "pa::lb:0:cf:Front-B".to_string();
            let t2 = t1 + Duration::from_secs(50);
            let utc2 = utc1 + chrono::Duration::seconds(50);
            let s2 = mk_baseline_batch("p2", utc2 - chrono::Duration::seconds(20), 8, false);
            det.observe_snapshot(ver, &[target_b.clone()], &s2, false, false, false, t2, utc2);
            let t3 = t2 + Duration::from_secs(12);
            let utc3 = utc2 + chrono::Duration::seconds(12);
            let s3 = mk_baseline_batch("p2-re", utc3, 3, false);
            let v2 = det.observe_snapshot(ver, &[target_b], &s3, false, false, false, t3, utc3);
            assert!(
                matches!(
                    v2.first(),
                    Some(SilentDropVerdict::ActiveNodeSilentDrop(SilentDropHit {
                        strikes_in_window: 1,
                        confirmed_for_failover: false,
                        ..
                    }))
                ),
                "old-topology strike from Front-A must NOT combine with Front-B into strike 2"
            );
        }
    }

    #[test]
    fn single_process_close_idle_expiry_planned_close_direct_drop_and_sleep_never_trigger() {
        let ver = mk_version(1);
        let targets = vec![mk_target(false)];
        let t0 = Instant::now();
        let utc0 = Utc::now();
        let old_start = utc0 - chrono::Duration::seconds(30);

        // 1. Single process close (e.g. closing Chrome with 8 tabs) -> MUST NOT trigger.
        {
            let mut det = SilentDropDetector::new();
            let s0 = mk_baseline_batch("ch", old_start, 8, true);
            det.observe_snapshot(ver, &targets, &s0, false, false, false, t0, utc0);
            let s1 = mk_baseline_batch("new", utc0 + chrono::Duration::seconds(12), 3, false);
            assert!(det
                .observe_snapshot(
                    ver,
                    &targets,
                    &s1,
                    false,
                    false,
                    false,
                    t0 + Duration::from_secs(12),
                    utc0 + chrono::Duration::seconds(12)
                )
                .is_empty());
        }

        // 2. Idle expiry (8 conns expire with 0..1 new conns) -> MUST NOT trigger.
        {
            let mut det = SilentDropDetector::new();
            let s0 = mk_baseline_batch("id", old_start, 8, false);
            det.observe_snapshot(ver, &targets, &s0, false, false, false, t0, utc0);
            let s1 = mk_baseline_batch("one", utc0 + chrono::Duration::seconds(12), 1, false);
            assert!(det
                .observe_snapshot(
                    ver,
                    &targets,
                    &s1,
                    false,
                    false,
                    false,
                    t0 + Duration::from_secs(12),
                    utc0 + chrono::Duration::seconds(12)
                )
                .is_empty());
        }

        // 3. Planned close window -> MUST NOT trigger.
        {
            let mut det = SilentDropDetector::new();
            let s0 = mk_baseline_batch("pl", old_start, 8, false);
            det.observe_snapshot(ver, &targets, &s0, false, false, false, t0, utc0);
            let s1 = mk_baseline_batch("re", utc0 + chrono::Duration::seconds(12), 4, false);
            assert!(det
                .observe_snapshot(
                    ver,
                    &targets,
                    &s1,
                    true,
                    false,
                    false,
                    t0 + Duration::from_secs(12),
                    utc0 + chrono::Duration::seconds(12)
                )
                .is_empty());
        }

        // 4. Sleep/resume clock jump (> 35s gap) -> MUST NOT trigger.
        {
            let mut det = SilentDropDetector::new();
            let s0 = mk_baseline_batch("sl", old_start, 8, false);
            det.observe_snapshot(ver, &targets, &s0, false, false, false, t0, utc0);
            let s1 = mk_baseline_batch("wk", utc0 + chrono::Duration::seconds(90), 4, false);
            assert!(det
                .observe_snapshot(
                    ver,
                    &targets,
                    &s1,
                    false,
                    false,
                    false,
                    t0 + Duration::from_secs(90),
                    utc0 + chrono::Duration::seconds(90)
                )
                .is_empty());
        }

        // 5. Concurrent DIRECT mass drop (local ISP / NIC disconnect) -> MUST NOT blame proxy.
        {
            let mut det = SilentDropDetector::new();
            let mut s0 = mk_baseline_batch("px", old_start, 8, false);
            for i in 0..4 {
                s0.push(mk_app_conn(
                    &format!("dir-{i}"),
                    "qq.exe",
                    "qq.com",
                    old_start,
                    &["DIRECT"],
                ));
            }
            det.observe_snapshot(ver, &targets, &s0, false, false, false, t0, utc0);
            let s1 = mk_baseline_batch("re", utc0 + chrono::Duration::seconds(12), 4, false);
            assert!(det
                .observe_snapshot(
                    ver,
                    &targets,
                    &s1,
                    false,
                    false,
                    false,
                    t0 + Duration::from_secs(12),
                    utc0 + chrono::Duration::seconds(12)
                )
                .is_empty());
        }
    }

    #[test]
    fn no_process_metadata_and_mixed_metadata_fallback_to_distinct_remote_hosts_guard() {
        let mut det = SilentDropDetector::new();
        let ver = mk_version(1);
        let targets = vec![mk_target(false)];
        let t0 = Instant::now();
        let utc0 = Utc::now();
        let old_start = utc0 - chrono::Duration::seconds(30);

        // Mixed metadata: 1 named process + 5 unnamed-process connections spanning 3 distinct hosts.
        let hosts = ["a.googleapis.com", "b.cloudflare.com", "c.github.com"];
        let mut s0: Vec<ActiveConnection> = (0..5)
            .map(|i| {
                mk_app_conn(
                    &format!("np-{i}"),
                    "",
                    hosts[i % hosts.len()],
                    old_start,
                    &["TW-Residential-SS-04", "台湾多选组"],
                )
            })
            .collect();
        s0.push(mk_app_conn(
            "named-0",
            "chrome.exe",
            "d.openai.com",
            old_start,
            &["TW-Residential-SS-04", "台湾多选组"],
        ));
        det.observe_snapshot(ver, &targets, &s0, false, false, false, t0, utc0);

        let t1 = t0 + Duration::from_secs(12);
        let utc1 = utc0 + chrono::Duration::seconds(12);
        let s1: Vec<ActiveConnection> = (0..3)
            .map(|i| {
                mk_app_conn(
                    &format!("new-{i}"),
                    "",
                    hosts[i % hosts.len()],
                    utc1,
                    &["TW-Residential-SS-04", "台湾多选组"],
                )
            })
            .collect();
        let v = det.observe_snapshot(ver, &targets, &s1, false, false, false, t1, utc1);
        assert_eq!(v.len(), 1);
        assert!(matches!(
            v[0],
            SilentDropVerdict::ActiveNodeSilentDrop(SilentDropHit {
                distinct_procs: 1,
                distinct_hosts: 4,
                strikes_in_window: 1,
                confirmed_for_failover: false,
                ..
            })
        ));
    }

    #[test]
    fn s1_strict_reconnect_correlation_rejects_unrelated_or_cross_process_padding() {
        let ver = mk_version(1);
        let targets = vec![mk_target(false)];
        let t0 = Instant::now();
        let utc0 = Utc::now();
        let old_start = utc0 - chrono::Duration::seconds(30);

        // Case A: 1 correlated proc + 1 unrelated proc -> correlated_new_conn_count == 1 (< 2) -> reject.
        {
            let mut det = SilentDropDetector::new();
            let s0 = mk_baseline_batch("a", old_start, 6, false);
            det.observe_snapshot(ver, &targets, &s0, false, false, false, t0, utc0);

            let t1 = t0 + Duration::from_secs(12);
            let utc1 = utc0 + chrono::Duration::seconds(12);
            let s1 = vec![
                s0[0].clone(),
                mk_app_conn(
                    "new-rel",
                    "agy.exe",
                    "daily-cloudcode-pa.googleapis.com",
                    utc1,
                    &["TW-Residential-SS-04", "台湾多选组"],
                ),
                mk_app_conn(
                    "new-unrel",
                    "spotify.exe",
                    "audio.spotify.com",
                    utc1,
                    &["TW-Residential-SS-04", "台湾多选组"],
                ),
            ];
            assert!(
                det.observe_snapshot(ver, &targets, &s1, false, false, false, t1, utc1)
                    .is_empty(),
                "1 correlated + 1 unrelated new flow must NOT pass reconnect threshold"
            );
        }

        // Case B: Different KNOWN process C hitting dropped process A's host + unrelated D -> reject.
        {
            let mut det = SilentDropDetector::new();
            let s0 = mk_baseline_batch("b", old_start, 6, false);
            det.observe_snapshot(ver, &targets, &s0, false, false, false, t0, utc0);

            let t1 = t0 + Duration::from_secs(12);
            let utc1 = utc0 + chrono::Duration::seconds(12);
            let s1 = vec![
                s0[0].clone(),
                mk_app_conn(
                    "new-diff-proc-same-host",
                    "curl.exe",
                    "daily-cloudcode-pa.googleapis.com",
                    utc1,
                    &["TW-Residential-SS-04", "台湾多选组"],
                ),
                mk_app_conn(
                    "new-diff-proc-other-host",
                    "wget.exe",
                    "example.org",
                    utc1,
                    &["TW-Residential-SS-04", "台湾多选组"],
                ),
            ];
            assert!(
                det.observe_snapshot(ver, &targets, &s1, false, false, false, t1, utc1)
                    .is_empty(),
                "different known process hitting same host must NOT count as correlated reconnect"
            );
        }

        // Case C: 2 genuinely correlated process reconnects -> accepted with correlated_new_conn_count == 2.
        {
            let mut det = SilentDropDetector::new();
            let s0 = mk_baseline_batch("c", old_start, 6, false);
            det.observe_snapshot(ver, &targets, &s0, false, false, false, t0, utc0);

            let t1 = t0 + Duration::from_secs(12);
            let utc1 = utc0 + chrono::Duration::seconds(12);
            let s1 = vec![
                s0[0].clone(),
                mk_app_conn(
                    "new-c1",
                    "agy.exe",
                    "daily-cloudcode-pa.googleapis.com",
                    utc1,
                    &["TW-Residential-SS-04", "台湾多选组"],
                ),
                mk_app_conn(
                    "new-c2",
                    "chrome.exe",
                    "api.github.com",
                    utc1,
                    &["TW-Residential-SS-04", "台湾多选组"],
                ),
                mk_app_conn(
                    "new-c3-unrel",
                    "spotify.exe",
                    "audio.spotify.com",
                    utc1,
                    &["TW-Residential-SS-04", "台湾多选组"],
                ),
            ];
            let v = det.observe_snapshot(ver, &targets, &s1, false, false, false, t1, utc1);
            assert!(matches!(
                v.first(),
                Some(SilentDropVerdict::ActiveNodeSilentDrop(SilentDropHit {
                    new_conn_count: 3,
                    correlated_new_conn_count: 2,
                    ..
                }))
            ));
        }
    }

    #[test]
    fn s3_multi_member_chain_group_partial_front_drop_yields_suspect_chain_front() {
        let mut det = SilentDropDetector::new();
        let ver = mk_version(1);
        let mut target = mk_target(false);
        target.chain_front_is_multi_member = true;
        target.chain_front_has_switchable_group = true;
        target.chain_front_inner_tokens = vec![
            "Front-LB-Group".to_string(),
            "Front-A".to_string(),
            "Front-B".to_string(),
        ];
        let targets = vec![target];
        let t0 = Instant::now();
        let utc0 = Utc::now();
        let old_start = utc0 - chrono::Duration::seconds(30);

        let mut s0 = mk_baseline_batch("mf", old_start, 8, false);
        // 6 established tunnels on Front-A + 8 established tunnels on Front-B (union = 14).
        for i in 0..6 {
            s0.push(mk_inner_conn(
                &format!("fa-{i}"),
                &["Front-A", "Front-LB-Group"],
                old_start,
            ));
        }
        for i in 0..8 {
            s0.push(mk_inner_conn(
                &format!("fb-{i}"),
                &["Front-B", "Front-LB-Group"],
                old_start,
            ));
        }
        det.observe_snapshot(ver, &targets, &s0, false, false, false, t0, utc0);

        // Front-A loses all 6 while Front-B keeps all 8 (6/14 = 42.8% < 50% union):
        // MUST attribute to `SuspectChainFront` instead of blaming innocent landing exit!
        let t1 = t0 + Duration::from_secs(12);
        let utc1 = utc0 + chrono::Duration::seconds(12);
        let mut s1 = mk_baseline_batch("mf-re", utc1, 3, false);
        for i in 0..8 {
            s1.push(mk_inner_conn(
                &format!("fb-{i}"),
                &["Front-B", "Front-LB-Group"],
                old_start,
            ));
        }
        let v = det.observe_snapshot(ver, &targets, &s1, false, false, false, t1, utc1);
        assert!(matches!(
            v.first(),
            Some(SilentDropVerdict::SuspectChainFront {
                dropped_front_inner_count: 6,
                prev_front_inner_established: 14,
                ..
            })
        ));
    }

    #[test]
    fn fixed_single_front_chain_node_mass_drop_never_deadlocks_in_suspect_chain_front() {
        let mut det = SilentDropDetector::new();
        let ver = mk_version(1);
        let mut target = mk_target(true);
        // Fixed `ChainNode` single-front binding (e.g. `SS · HK-iP4` bound to one HK residential
        // front): `chain_front_has_switchable_group = false`, while domestic preaccel stays intact.
        target.chain_front_has_switchable_group = false;
        target.chain_front_inner_tokens = vec!["HK-Residential-iP4".to_string()];
        target.route_fingerprint = "sess:1:pa:⚡ 国内预加速入口:ri:sh:cf:n:hk4=HK-Residential-iP4".to_string();
        let targets = vec![target];

        let t0 = Instant::now();
        let utc0 = Utc::now();
        let old0 = utc0 - chrono::Duration::seconds(40);
        let mut s0 = mk_baseline_batch("w1", old0, 10, false);
        for i in 0..4 {
            s0.push(mk_inner_conn(&format!("pa-{i}"), &["Ali-SH-443", "⚡ 国内预加速入口"], old0));
        }
        for i in 0..10 {
            s0.push(mk_inner_conn(&format!("hk-{i}"), &["HK-Residential-iP4"], old0));
        }
        assert!(det.observe_snapshot(ver, &targets, &s0, false, false, false, t0, utc0).is_empty());

        // Wave 1: all 10 app flows AND all 10 bound HK front tunnels drop 100% while domestic
        // preaccel stays 4/4 intact -> MUST count as ActiveNodeSilentDrop (1st strike, NOT SuspectChainFront).
        let t1 = t0 + Duration::from_secs(12);
        let utc1 = utc0 + chrono::Duration::seconds(12);
        let mut s1 = mk_baseline_batch("w1-re", utc1, 4, false);
        for i in 0..4 {
            s1.push(mk_inner_conn(&format!("pa-{i}"), &["Ali-SH-443", "⚡ 国内预加速入口"], old0));
        }
        let v1 = det.observe_snapshot(ver, &targets, &s1, false, false, false, t1, utc1);
        assert!(
            matches!(
                v1.first(),
                Some(SilentDropVerdict::ActiveNodeSilentDrop(SilentDropHit {
                    strikes_in_window: 1,
                    confirmed_for_failover: false,
                    chain_front_dropped_count: 10,
                    chain_front_prev_established: 10,
                    escalated_from_chain_front: false,
                    ..
                }))
            ),
            "fixed-front chain node wave 1 must yield 1st ActiveNodeSilentDrop strike, got {:?}",
            v1
        );

        // Rebuild established flows and hit Wave 2 after > 45s wave dedup -> MUST confirm failover!
        let t2 = t1 + Duration::from_secs(60);
        let utc2 = utc1 + chrono::Duration::seconds(60);
        let old2 = utc2 - chrono::Duration::seconds(30);
        let mut s2 = mk_baseline_batch("w2", old2, 10, false);
        for i in 0..4 {
            s2.push(mk_inner_conn(&format!("pa-{i}"), &["Ali-SH-443", "⚡ 国内预加速入口"], old0));
        }
        for i in 0..10 {
            s2.push(mk_inner_conn(&format!("hk2-{i}"), &["HK-Residential-iP4"], old2));
        }
        det.observe_snapshot(ver, &targets, &s2, false, false, false, t2, utc2);

        let t3 = t2 + Duration::from_secs(12);
        let utc3 = utc2 + chrono::Duration::seconds(12);
        let mut s3 = mk_baseline_batch("w2-re", utc3, 4, false);
        for i in 0..4 {
            s3.push(mk_inner_conn(&format!("pa-{i}"), &["Ali-SH-443", "⚡ 国内预加速入口"], old0));
        }
        let v2 = det.observe_snapshot(ver, &targets, &s3, false, false, false, t3, utc3);
        assert!(
            matches!(
                v2.first(),
                Some(SilentDropVerdict::ActiveNodeSilentDrop(SilentDropHit {
                    strikes_in_window: 2,
                    confirmed_for_failover: true,
                    chain_front_dropped_count: 10,
                    chain_front_prev_established: 10,
                    escalated_from_chain_front: false,
                    ..
                }))
            ),
            "fixed-front chain node wave 2 must confirm failover, got {:?}",
            v2
        );
    }

    #[test]
    fn switchable_chain_group_repeated_collapse_escalates_only_when_route_unchanged() {
        let mut det = SilentDropDetector::new();
        let ver = mk_version(1);
        let mut target = mk_target(true);
        target.chain_front_has_switchable_group = true;
        target.chain_front_inner_tokens = vec!["Front-Group".to_string(), "HK-Front-A".to_string()];
        target.route_fingerprint = "sess:1:pa:⚡ 国内预加速入口:ri:sh:cf:gs:fg:a=HK-Front-A".to_string();
        let targets = vec![target.clone()];

        let t0 = Instant::now();
        let utc0 = Utc::now();
        let old0 = utc0 - chrono::Duration::seconds(40);
        let mut s0 = mk_baseline_batch("cg1", old0, 8, false);
        for i in 0..4 {
            s0.push(mk_inner_conn(&format!("pa-{i}"), &["Ali-SH-443", "⚡ 国内预加速入口"], old0));
        }
        for i in 0..4 {
            s0.push(mk_inner_conn(&format!("cf-{i}"), &["HK-Front-A", "Front-Group"], old0));
        }
        det.observe_snapshot(ver, &targets, &s0, false, false, false, t0, utc0);

        // Wave 1: yields SuspectChainFront to protect shared landing on first collapse.
        let t1 = t0 + Duration::from_secs(12);
        let utc1 = utc0 + chrono::Duration::seconds(12);
        let mut s1 = mk_baseline_batch("cg1-re", utc1, 3, false);
        for i in 0..4 {
            s1.push(mk_inner_conn(&format!("pa-{i}"), &["Ali-SH-443", "⚡ 国内预加速入口"], old0));
        }
        let v1 = det.observe_snapshot(ver, &targets, &s1, false, false, false, t1, utc1);
        assert!(matches!(v1.first(), Some(SilentDropVerdict::SuspectChainFront { .. })));

        // Rebuild on SAME unchanged front route -> Wave 2 after 60s MUST escape deadlock!
        let t2 = t1 + Duration::from_secs(60);
        let utc2 = utc1 + chrono::Duration::seconds(60);
        let old2 = utc2 - chrono::Duration::seconds(30);
        let mut s2 = mk_baseline_batch("cg2", old2, 8, false);
        for i in 0..4 {
            s2.push(mk_inner_conn(&format!("pa-{i}"), &["Ali-SH-443", "⚡ 国内预加速入口"], old0));
        }
        for i in 0..4 {
            s2.push(mk_inner_conn(&format!("cf2-{i}"), &["HK-Front-A", "Front-Group"], old2));
        }
        det.observe_snapshot(ver, &targets, &s2, false, false, false, t2, utc2);

        let t3 = t2 + Duration::from_secs(12);
        let utc3 = utc2 + chrono::Duration::seconds(12);
        let mut s3 = mk_baseline_batch("cg2-re", utc3, 3, false);
        for i in 0..4 {
            s3.push(mk_inner_conn(&format!("pa-{i}"), &["Ali-SH-443", "⚡ 国内预加速入口"], old0));
        }
        let v2 = det.observe_snapshot(ver, &targets, &s3, false, false, false, t3, utc3);
        assert!(
            matches!(
                v2.first(),
                Some(SilentDropVerdict::ActiveNodeSilentDrop(SilentDropHit {
                    strikes_in_window: 2,
                    confirmed_for_failover: true,
                    escalated_from_chain_front: true,
                    chain_front_dropped_count: 4,
                    chain_front_prev_established: 4,
                    ..
                }))
            ),
            "unchanged switchable ChainGroup wave 2 must escape deadlock, got {:?}",
            v2
        );
    }

    #[test]
    fn retain_latest_strike_prevents_77s_reset_to_wave1_and_clear_preaccel_spares_direct() {
        let mut det = SilentDropDetector::new();
        let ver = mk_version(1);
        let t_direct = mk_target(false);
        let t_pre = mk_target(true);
        let t0 = Instant::now();
        let utc0 = Utc::now();
        let old0 = utc0 - chrono::Duration::seconds(30);

        // Two independent waves on direct node at t0+12 and t0+72 -> confirms 2nd strike.
        let s0 = mk_baseline_batch("r0", old0, 8, false);
        det.observe_snapshot(ver, &[t_direct.clone()], &s0, false, false, false, t0, utc0);
        let t1 = t0 + Duration::from_secs(12);
        let utc1 = utc0 + chrono::Duration::seconds(12);
        let s1 = mk_baseline_batch("r1", utc1, 3, false);
        let v1 = det.observe_snapshot(ver, &[t_direct.clone()], &s1, false, false, false, t1, utc1);
        assert!(matches!(
            v1.first(),
            Some(SilentDropVerdict::ActiveNodeSilentDrop(SilentDropHit {
                strikes_in_window: 1,
                confirmed_for_failover: false,
                ..
            }))
        ));

        let t2 = t1 + Duration::from_secs(50);
        let utc2 = utc1 + chrono::Duration::seconds(50);
        let s2 = mk_baseline_batch("r2", utc2 - chrono::Duration::seconds(20), 8, false);
        det.observe_snapshot(ver, &[t_direct.clone()], &s2, false, false, false, t2, utc2);
        let t3 = t2 + Duration::from_secs(12);
        let utc3 = utc2 + chrono::Duration::seconds(12);
        let s3 = mk_baseline_batch("r3", utc3, 3, false);
        let v2 = det.observe_snapshot(ver, &[t_direct.clone()], &s3, false, false, false, t3, utc3);
        assert!(matches!(
            v2.first(),
            Some(SilentDropVerdict::ActiveNodeSilentDrop(SilentDropHit {
                strikes_in_window: 2,
                confirmed_for_failover: true,
                ..
            }))
        ));

        // Simulate "kept active because no backup qualified": retain latest strike (t3).
        det.retain_latest_strike_for(
            &t_direct.group_id,
            &t_direct.active_node_id,
            &t_direct.route_fingerprint,
            false,
            t3 + Duration::from_secs(3),
        );

        // `clear_preaccel_strikes()` must NOT wipe the direct group's retained strike!
        det.clear_preaccel_strikes();

        // 77s later (t3 + 77s): next independent drop immediately hits strike 2 (not wave 1!).
        let t4 = t3 + Duration::from_secs(65);
        let utc4 = utc3 + chrono::Duration::seconds(65);
        let s4 = mk_baseline_batch("r4", utc4 - chrono::Duration::seconds(20), 8, false);
        det.observe_snapshot(ver, &[t_direct.clone()], &s4, false, false, false, t4, utc4);
        let t5 = t4 + Duration::from_secs(12);
        let utc5 = utc4 + chrono::Duration::seconds(12);
        let s5 = mk_baseline_batch("r5", utc5, 3, false);
        let v3 = det.observe_snapshot(ver, &[t_direct], &s5, false, false, false, t5, utc5);
        assert!(
            matches!(
                v3.first(),
                Some(SilentDropVerdict::ActiveNodeSilentDrop(SilentDropHit {
                    strikes_in_window: 2,
                    confirmed_for_failover: true,
                    ..
                }))
            ),
            "77s later collapse after retain_latest_strike_for must confirm strike 2 immediately, got {:?}",
            v3
        );

        // Confirm `clear_preaccel_strikes()` wipes strikes on BOTH production `sess:<id>:pa:...`
        // and legacy `pa:...` global fingerprints while leaving direct `:pa::` AND independent
        // affinity `pool:[...]` strikes intact.
        let mut t_pre_prod = t_pre.clone();
        t_pre_prod.route_fingerprint =
            "sess:1:pa:global:ri:live:r1@anytls:443:abc#10=Ali-HZ-443:palb:0:cflb:0:cf:".to_string();
        for target_case in [t_pre, t_pre_prod] {
            let mut det_pre = SilentDropDetector::new();
            let mut p0 = mk_baseline_batch("p0", old0, 8, false);
            for i in 0..4 {
                p0.push(mk_inner_conn(
                    &format!("rel-{i}"),
                    &["Ali-HZ-443", "🔄 预加速自动双活", "⚡ 国内预加速入口"],
                    old0,
                ));
            }
            det_pre.observe_snapshot(
                ver,
                &[target_case.clone()],
                &p0,
                false,
                false,
                false,
                t0,
                utc0,
            );
            let mut p1: Vec<ActiveConnection> = p0
                .iter()
                .filter(|c| c.id.starts_with("rel-"))
                .cloned()
                .collect();
            p1.extend(mk_baseline_batch("p1", utc1, 3, false));
            let vp1 = det_pre.observe_snapshot(
                ver,
                &[target_case],
                &p1,
                false,
                false,
                false,
                t1,
                utc1,
            );
            assert!(matches!(
                vp1.first(),
                Some(SilentDropVerdict::ActiveNodeSilentDrop(SilentDropHit {
                    strikes_in_window: 1,
                    ..
                }))
            ));
            det_pre.clear_preaccel_strikes();
            assert!(det_pre.strikes.is_empty());
        }
    }

    #[test]
    fn browser_keepalive_tidal_churn_is_filtered_while_true_cross_app_and_total_outage_trigger() {
        let ver = mk_version(1);
        let target = MonitoredGroupTarget {
            group_id: "grp-tw".into(),
            group_proxy_name: "台湾多选组".into(),
            active_node_id: "tw-07".into(),
            active_node_proxy_name: "台湾 07".into(),
            route_fingerprint: "sess:1:pa:global:ri:live:r1@sh:palb:0:cflb:0:cf:".into(),
            uses_domestic_preaccel: true,
            preaccel_is_multi_member: false,
            chain_front_is_multi_member: false,
            chain_front_has_switchable_group: false,
            preaccel_identity_uncertain: false,
            preaccel_inner_tokens: vec!["Ali-SH-443".into()],
            chain_front_inner_tokens: vec![],
        };
        let utc0 = Utc::now();
        let old0 = utc0 - chrono::Duration::seconds(45);
        let t0 = Instant::now();

        // 1. Reproduce 12-22 04:17 training machine tidal churn: 81 established sockets (60 chrome
        //    + 21 other apps). Chrome recycles 40 keep-alive pools, 1 stray app closes 1 socket
        //    (41/81 = 50.6%), plus paired preaccel inner drops and Chrome reconnects.
        //    MUST be filtered (0 verdicts, 0 SuspectDomesticRelay, 0 strikes) across repeated waves!
        let mut det = SilentDropDetector::new();
        let mut snap0: Vec<ActiveConnection> = Vec::new();
        for i in 0..60 {
            snap0.push(mk_app_conn(
                &format!("chr-{i}"),
                "chrome.exe",
                "www.google.com",
                old0,
                &["Ali-SH-443", "台湾 07", "台湾多选组"],
            ));
        }
        for i in 0..10 {
            snap0.push(mk_app_conn(
                &format!("agy-{i}"),
                "agy.exe",
                "daily-cloudcode-pa.googleapis.com",
                old0,
                &["Ali-SH-443", "台湾 07", "台湾多选组"],
            ));
        }
        for i in 0..11 {
            snap0.push(mk_app_conn(
                &format!("cdx-{i}"),
                "codex.exe",
                "api.openai.com",
                old0,
                &["Ali-SH-443", "台湾 07", "台湾多选组"],
            ));
        }
        for i in 0..20 {
            snap0.push(mk_inner_conn(
                &format!("rel-{i}"),
                &["Ali-SH-443", "🔄 预加速自动双活", "⚡ 国内预加速入口"],
                old0,
            ));
        }
        assert!(det
            .observe_snapshot(ver, &[target.clone()], &snap0, false, false, false, t0, utc0)
            .is_empty());

        let t1 = t0 + Duration::from_secs(12);
        let utc1 = utc0 + chrono::Duration::seconds(12);
        // Drop chrome 0..40 + codex 0 (1 stray socket) + 12 inner tunnels, keep agy/other codex alive.
        let mut snap1: Vec<ActiveConnection> = snap0
            .iter()
            .filter(|c| {
                !c.id.starts_with("chr-")
                    || c.id[4..].parse::<usize>().unwrap_or(99) >= 40
            })
            .filter(|c| c.id != "cdx-0")
            .filter(|c| {
                !c.id.starts_with("rel-")
                    || c.id[4..].parse::<usize>().unwrap_or(99) >= 12
            })
            .cloned()
            .collect();
        for i in 0..8 {
            snap1.push(mk_app_conn(
                &format!("chr-new-{i}"),
                "chrome.exe",
                "www.google.com",
                utc1,
                &["Ali-SH-443", "台湾 07", "台湾多选组"],
            ));
        }
        let v1 = det.observe_snapshot(ver, &[target.clone()], &snap1, false, false, false, t1, utc1);
        assert!(
            v1.is_empty(),
            "Chrome 40 + 1 stray app drop MUST be filtered as tidal churn, got {v1:?}"
        );

        // 2. True cross-app mass drop (Chrome 30 + agy 8 + codex 6 = 44/50) MUST still trigger!
        assert!(passes_cross_app_dominance_guard(50, 44, 34, 30, &[8, 6], 3));
        assert!(passes_cross_app_dominance_guard(100, 84, 72, 70, &[8, 6], 3));
        // Upgrade anti-case: Chrome 38 + B 1 + C 1 = 40/70 MUST still be blocked!
        assert!(!passes_cross_app_dominance_guard(70, 40, 50, 38, &[1, 1], 3));
        // Near-total (>=95%) multi-process outage (59 + 1 / 60) MUST still trigger!
        assert!(passes_cross_app_dominance_guard(60, 60, 59, 59, &[1], 2));

        // 3. Per-group external reconciliation reset clears ONLY target group baseline/strikes
        //    so same-second old-node closes never emit a spurious silent drop while sibling groups
        //    stay untouched.
        det.clear_group_state("grp-tw");
        assert!(!det.group_baselines.contains_key("grp-tw"));
    }

    #[test]
    fn targeted_manual_close_discounts_only_target_group_or_conn_without_blinding_primary() {
        let mut det = SilentDropDetector::default();
        let ver = TopologyVersion {
            core_session_id: 2,
            topology_gen: 1,
            route_selection_gen: 1,
        };
        let primary = MonitoredGroupTarget {
            group_id: "grp-main".into(),
            group_proxy_name: "主力台湾".into(),
            active_node_id: "n-tw".into(),
            active_node_proxy_name: "TW-01".into(),
            route_fingerprint: "direct".into(),
            uses_domestic_preaccel: false,
            preaccel_is_multi_member: false,
            chain_front_is_multi_member: false,
            chain_front_has_switchable_group: false,
            preaccel_identity_uncertain: false,
            preaccel_inner_tokens: Vec::new(),
            chain_front_inner_tokens: Vec::new(),
        };
        let indep = MonitoredGroupTarget {
            group_id: "grp-indep".into(),
            group_proxy_name: "独立组A".into(),
            active_node_id: "n-indep".into(),
            active_node_proxy_name: "Indep-01".into(),
            route_fingerprint: "direct".into(),
            uses_domestic_preaccel: false,
            preaccel_is_multi_member: false,
            chain_front_is_multi_member: false,
            chain_front_has_switchable_group: false,
            preaccel_identity_uncertain: false,
            preaccel_inner_tokens: Vec::new(),
            chain_front_inner_tokens: Vec::new(),
        };
        let targets = vec![primary.clone(), indep.clone()];

        let t0 = Instant::now();
        let utc0 = Utc::now();
        let old0 = utc0 - chrono::Duration::seconds(30);

        let mut snap0: Vec<ActiveConnection> = Vec::new();
        for i in 0..4 {
            snap0.push(mk_app_conn(
                &format!("main-chr-{i}"),
                "chrome.exe",
                "www.example.invalid",
                old0,
                &["TW-01", "主力台湾"],
            ));
            snap0.push(mk_app_conn(
                &format!("main-ide-{i}"),
                "code.exe",
                "api.example.invalid",
                old0,
                &["TW-01", "主力台湾"],
            ));
            snap0.push(mk_app_conn(
                &format!("indep-chr-{i}"),
                "chrome.exe",
                "indep.example.invalid",
                old0,
                &["Indep-01", "独立组A"],
            ));
            snap0.push(mk_app_conn(
                &format!("indep-ide-{i}"),
                "code.exe",
                "indep2.example.invalid",
                old0,
                &["Indep-01", "独立组A"],
            ));
        }
        assert!(det
            .observe_snapshot(ver, &targets, &snap0, false, false, false, t0, utc0)
            .is_empty());

        // Scenario 1: Independent group `独立组A` is manually closed (targeted group ticket),
        // while the primary group suffers a real unplanned mass silent drop at the exact same time.
        let t1 = t0 + Duration::from_secs(12);
        let utc1 = utc0 + chrono::Duration::seconds(12);
        let mut snap1: Vec<ActiveConnection> = Vec::new();
        // Both groups drop all established flows and show reconnects, but ONLY `独立组A` is targeted.
        for i in 0..3 {
            snap1.push(mk_app_conn(
                &format!("main-new-{i}"),
                if i % 2 == 0 { "chrome.exe" } else { "code.exe" },
                "www.example.invalid",
                utc1,
                &["TW-01", "主力台湾"],
            ));
            snap1.push(mk_app_conn(
                &format!("indep-new-{i}"),
                if i % 2 == 0 { "chrome.exe" } else { "code.exe" },
                "indep.example.invalid",
                utc1,
                &["Indep-01", "独立组A"],
            ));
        }
        let mut targeted_indep = crate::commands::ActiveTargetedManualCloses::default();
        targeted_indep.group_proxy_names.insert("独立组A".into());

        let v1 = det.observe_snapshot_with_targeted_closes(
            ver,
            &targets,
            &snap1,
            false,
            false,
            false,
            &targeted_indep,
            t1,
            utc1,
        );
        assert!(
            v1.iter().any(|v| matches!(
                v,
                SilentDropVerdict::ActiveNodeSilentDrop(hit) if hit.group_id == "grp-main"
            )),
            "targeted manual close of independent group MUST NOT blind primary group silent-drop detection, got {v1:?}"
        );
        assert!(
            !v1.iter().any(|v| matches!(
                v,
                SilentDropVerdict::ActiveNodeSilentDrop(hit)
                if hit.group_id == "grp-indep"
            )),
            "targeted independent group itself must be discounted without spurious drop verdict, got {v1:?}"
        );

        // Scenario 2: Single connection ID targeted close discounts ONLY that connection ID:
        // closing 1 connection on primary does not trigger a false drop AND closing an unrelated
        // single connection ID does not hide a real 6-connection drop on primary.
        let mut det2 = SilentDropDetector::default();
        let mut base2: Vec<ActiveConnection> = Vec::new();
        for i in 0..3 {
            base2.push(mk_app_conn(
                &format!("p-a-{i}"),
                "chrome.exe",
                "a.example.invalid",
                old0,
                &["TW-01", "主力台湾"],
            ));
            base2.push(mk_app_conn(
                &format!("p-b-{i}"),
                "code.exe",
                "b.example.invalid",
                old0,
                &["TW-01", "主力台湾"],
            ));
        }
        base2.push(mk_app_conn(
            "manual-single-1",
            "curl.exe",
            "c.example.invalid",
            old0,
            &["TW-01", "主力台湾"],
        ));
        assert!(det2
            .observe_snapshot(ver, &[primary.clone()], &base2, false, false, false, t0, utc0)
            .is_empty());

        let mut drop_all_plus_manual = Vec::new();
        for i in 0..3 {
            drop_all_plus_manual.push(mk_app_conn(
                &format!("p-reconn-{i}"),
                if i % 2 == 0 { "chrome.exe" } else { "code.exe" },
                "a.example.invalid",
                utc1,
                &["TW-01", "主力台湾"],
            ));
        }
        let mut targeted_conn = crate::commands::ActiveTargetedManualCloses::default();
        targeted_conn.connection_ids.insert("manual-single-1".into());
        let v2 = det2.observe_snapshot_with_targeted_closes(
            ver,
            &[primary],
            &drop_all_plus_manual,
            false,
            false,
            false,
            &targeted_conn,
            t1,
            utc1,
        );
        assert!(
            v2.iter().any(|v| matches!(
                v,
                SilentDropVerdict::ActiveNodeSilentDrop(hit) if hit.group_id == "grp-main" && hit.prev_established == 6 && hit.dropped_count == 6
            )),
            "discounting 1 manually closed connection must still detect the remaining 6/6 real drops, got {v2:?}"
        );
    }

    #[test]
    fn long_window_75m_chronic_silent_drops_confirm_on_third_19m_spaced_wave_and_reset_cleanly() {
        let ver = mk_version(1);
        let t0 = Instant::now();
        let utc0 = Utc::now();

        let fire_wave = |det: &mut SilentDropDetector,
                         targets: &[MonitoredGroupTarget],
                         base_t: Instant,
                         base_utc: DateTime<Utc>,
                         tag: &str| {
            let old_start = base_utc - chrono::Duration::seconds(30);
            let s0 = mk_baseline_batch(&format!("{tag}-b"), old_start, 8, false);
            assert!(det
                .observe_snapshot(ver, targets, &s0, false, false, false, base_t, base_utc)
                .is_empty());
            let t_drop = base_t + Duration::from_secs(12);
            let utc_drop = base_utc + chrono::Duration::seconds(12);
            let s1 = mk_baseline_batch(&format!("{tag}-r"), utc_drop, 4, false);
            det.observe_snapshot(ver, targets, &s1, false, false, false, t_drop, utc_drop)
        };

        // 1. Reproduce 19-minute periodic full-drop waves (0m -> 19m -> 38m):
        //    - Wave 1 (0m): 15m=1, 75m=1 -> observe only.
        //    - Wave 2 (+19m > 15m): 15m=1, 75m=2 -> still observe only (15m guard intact!).
        //    - Wave 3 (+38m <= 75m): 15m=1, 75m=3 -> CONFIRMED via 75m long window!
        {
            let mut det = SilentDropDetector::new();
            let targets = vec![mk_target(false)];

            let v1 = fire_wave(&mut det, &targets, t0, utc0, "w1");
            assert!(matches!(
                v1.first(),
                Some(SilentDropVerdict::ActiveNodeSilentDrop(SilentDropHit {
                    strikes_in_window: 1,
                    long_window_strikes: 1,
                    confirmed_for_failover: false,
                    ..
                }))
            ));

            let t_w2 = t0 + Duration::from_secs(19 * 60);
            let utc_w2 = utc0 + chrono::Duration::minutes(19);
            let v2 = fire_wave(&mut det, &targets, t_w2, utc_w2, "w2");
            assert!(
                matches!(
                    v2.first(),
                    Some(SilentDropVerdict::ActiveNodeSilentDrop(SilentDropHit {
                        strikes_in_window: 1,
                        long_window_strikes: 2,
                        confirmed_for_failover: false,
                        ..
                    }))
                ),
                "2nd wave after 19m (>15m) must still hold at 2/3 long-window strikes, got {v2:?}"
            );

            let t_w3 = t0 + Duration::from_secs(38 * 60);
            let utc_w3 = utc0 + chrono::Duration::minutes(38);
            let v3 = fire_wave(&mut det, &targets, t_w3, utc_w3, "w3");
            assert!(
                matches!(
                    v3.first(),
                    Some(SilentDropVerdict::ActiveNodeSilentDrop(SilentDropHit {
                        strikes_in_window: 1,
                        long_window_strikes: 3,
                        confirmed_for_failover: true,
                        ..
                    }))
                ),
                "3rd wave within 75m must confirm failover via long window, got {v3:?}"
            );

            // `retain_latest_strike_for` retains only the single most recent strike so keeping the
            // active node when no backup exists does NOT immediately confirm on the next wave 19m later.
            det.retain_latest_strike_for(
                &targets[0].group_id,
                &targets[0].active_node_id,
                &targets[0].route_fingerprint,
                false,
                t_w3 + Duration::from_secs(15),
            );
            let t_w4 = t_w3 + Duration::from_secs(19 * 60);
            let utc_w4 = utc_w3 + chrono::Duration::minutes(19);
            let v4 = fire_wave(&mut det, &targets, t_w4, utc_w4, "w4");
            assert!(
                matches!(
                    v4.first(),
                    Some(SilentDropVerdict::ActiveNodeSilentDrop(SilentDropHit {
                        strikes_in_window: 1,
                        long_window_strikes: 2,
                        confirmed_for_failover: false,
                        ..
                    }))
                ),
                "after retain_latest_strike_for, next 19m wave must count as 2/3 (not tight-loop confirm), got {v4:?}"
            );
        }

        // 2. When wave 1 expires past 75 minutes before wave 3 arrives (0m -> 40m -> 78m),
        //    wave 1 is pruned and wave 3 sees only 2 strikes in 75m -> still holds!
        {
            let mut det = SilentDropDetector::new();
            let targets = vec![mk_target(false)];
            let _ = fire_wave(&mut det, &targets, t0, utc0, "exp1");
            let t_w2 = t0 + Duration::from_secs(40 * 60);
            let utc_w2 = utc0 + chrono::Duration::minutes(40);
            let _ = fire_wave(&mut det, &targets, t_w2, utc_w2, "exp2");
            let t_w3 = t0 + Duration::from_secs(78 * 60);
            let utc_w3 = utc0 + chrono::Duration::minutes(78);
            let v3 = fire_wave(&mut det, &targets, t_w3, utc_w3, "exp3");
            assert!(
                matches!(
                    v3.first(),
                    Some(SilentDropVerdict::ActiveNodeSilentDrop(SilentDropHit {
                        strikes_in_window: 1,
                        long_window_strikes: 2,
                        confirmed_for_failover: false,
                        ..
                    }))
                ),
                "expired >75m wave 1 must be pruned so wave 3 only has 2/3 long-window strikes, got {v3:?}"
            );
        }

        // 3. Route fingerprint change / explicit clear helpers wipe 75m history cleanly.
        {
            let mut det = SilentDropDetector::new();
            let mut target_a = mk_target(false);
            target_a.route_fingerprint = "fp-A".into();
            let _ = fire_wave(&mut det, &[target_a.clone()], t0, utc0, "fp1");
            let t_w2 = t0 + Duration::from_secs(19 * 60);
            let utc_w2 = utc0 + chrono::Duration::minutes(19);
            let _ = fire_wave(&mut det, &[target_a], t_w2, utc_w2, "fp2");

            let mut target_b = mk_target(false);
            target_b.route_fingerprint = "fp-B".into();
            let t_w3 = t0 + Duration::from_secs(38 * 60);
            let utc_w3 = utc0 + chrono::Duration::minutes(38);
            let v3 = fire_wave(&mut det, &[target_b], t_w3, utc_w3, "fp3");
            assert!(
                matches!(
                    v3.first(),
                    Some(SilentDropVerdict::ActiveNodeSilentDrop(SilentDropHit {
                        strikes_in_window: 1,
                        long_window_strikes: 1,
                        confirmed_for_failover: false,
                        ..
                    }))
                ),
                "route fingerprint change must reset 75m strike history, got {v3:?}"
            );
        }
    }
}
