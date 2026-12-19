use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use catcloud_core::CatError;
use catcloud_core::core_adapter::ActiveConnection;
use catcloud_core::models::ProxyNode;
use chrono::{DateTime, Utc};
use tokio::time::timeout;

use super::cross_cloud::{Controller, global_drain_chain};
use crate::commands::{AppState, TopologyVersion};

#[derive(Default)]
pub(super) struct FrozenGlobal {
    old: HashMap<String, ActiveConnection>,
    sampled_at: Option<Instant>,
    capture_ok: bool,
}

/// Structured outcome of stale-tunnel cleanup so read/snapshot errors, unexcludable peer
/// ambiguities (e.g. domain exit with IP-only Mihomo record or unparseable start timestamp), or
/// partial closes can NEVER be misconstrued as proof that zero stale tunnels remain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct PostSwitchDrainResult {
    pub closed: usize,
    pub aborted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StaleDrainOutcome {
    ConfirmedNone,
    Closed(usize),
    PartialClosed { closed: usize },
    GraceDeferred,
    UnavailableOrIncomplete,
}

/// Returns `true` when any live connection (excluding already-settled `NotFound` IDs) on
/// `old_relay` could share `(host, port)` yet cannot be positively excluded as either (a) an
/// exact peer connection opened at or after `reported_utc`, or (b) an exact peer connection that
/// made live download progress.
fn has_unexcluded_peer_connection(
    old: &HashMap<String, ActiveConnection>,
    live: &[ActiveConnection],
    settled_ids: &HashSet<String>,
    old_relay: &str,
    host: &str,
    port: u16,
    reported_utc: DateTime<Utc>,
) -> bool {
    let positively_excluded_live = |conn: &ActiveConnection| -> bool {
        // Any connection proven by RFC3339 timestamp to have opened at or after `reported_utc`
        // cannot be a pre-existing stale tunnel regardless of hostname vs IP representation.
        if DateTime::parse_from_rfc3339(&conn.start).is_ok_and(|start| start >= reported_utc) {
            return true;
        }
        if !exact_peer(conn, host, port) {
            return false;
        }
        old.get(&conn.id).is_some_and(|before| {
            before.start == conn.start
                && before.chains == conn.chains
                && exact_peer(before, host, port)
                && conn.download > before.download
        })
    };
    for conn in live.iter().filter(|c| belongs(c, old_relay)) {
        if settled_ids.contains(&conn.id) {
            continue;
        }
        if could_share_peer(conn, host, port) && !positively_excluded_live(conn) {
            return true;
        }
    }
    false
}

fn belongs(connection: &ActiveConnection, relay: &str) -> bool {
    !connection.id.trim().is_empty()
        && global_drain_chain(&connection.chains)
        && connection.chains.iter().any(|name| name.trim() == relay)
        && !connection
            .chains
            .iter()
            .any(|name| matches!(name.trim(), "DIRECT" | "REJECT"))
}

fn could_share_peer(connection: &ActiveConnection, host: &str, port: u16) -> bool {
    if !connection.conn_type.eq_ignore_ascii_case("Inner") {
        return false;
    }
    if connection
        .destination_port
        .parse::<u16>()
        .is_ok_and(|value| value != port)
    {
        return false;
    }
    let target = host.trim().trim_matches(['[', ']']);
    let reported = connection.host.trim().trim_matches(['[', ']']);
    if target.eq_ignore_ascii_case(reported) {
        return true;
    }
    if let Ok(address) = target.parse::<std::net::IpAddr>() {
        return connection
            .destination_ip
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .or_else(|_| reported.parse())
            .ok()
            .is_none_or(|observed| observed == address);
    }
    reported.is_empty() || reported.parse::<std::net::IpAddr>().is_ok()
}

fn exact_peer(connection: &ActiveConnection, host: &str, port: u16) -> bool {
    let hostname = if connection.host.trim().is_empty() {
        &connection.destination_ip
    } else {
        &connection.host
    };
    !host.trim().is_empty()
        && port > 0
        && connection.conn_type.eq_ignore_ascii_case("Inner")
        && connection.destination_port.parse::<u16>().ok() == Some(port)
        && hostname
            .trim()
            .trim_matches(['[', ']'])
            .eq_ignore_ascii_case(host.trim().trim_matches(['[', ']']))
}

const CAPTURE_TIMEOUT: Duration = Duration::from_millis(350);
const STALE_CAPTURE_LIMIT: usize = 256;
const STALE_MUX_MAX_CLOSE: usize = 16;
const DRAIN_SNAPSHOT_TIMEOUT: Duration = Duration::from_millis(350);
const DRAIN_CONFIRM_TIMEOUT: Duration = Duration::from_millis(250);
const DRAIN_CLOSE_BUDGET: Duration = Duration::from_millis(1500);
const SWITCH_SECOND_PASS_DELAY: Duration = Duration::from_millis(250);
const SWITCH_CUTOFF_CLOCK_GRACE_MS: i64 = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SingleBarrierRecheckVerdict {
    StillFrozenUnique,
    AlreadyGone,
    VerifiedDownloadProgress,
    UploadOnlyOrChangedOrAmbiguous,
}

struct StrictSingleReverify<'a> {
    captured_at: Instant,
    before: &'a ActiveConnection,
    host: &'a str,
    port: u16,
    reported_utc: DateTime<Utc>,
}

struct CloseIdsOutcome {
    closed: usize,
    settled: HashSet<String>,
    grace_deferred: bool,
    aborted_by_version_or_timeout: bool,
    latest_snapshot: Option<Vec<ActiveConnection>>,
    single_recheck_verdict: Option<SingleBarrierRecheckVerdict>,
}

/// Evaluates an in-barrier fresh connection snapshot for the strict single-connection stale-tunnel
/// path, strictly separating:
/// - `StillFrozenUnique`: same identity, same chain, exact peer, zero upload/download delta, and
///   still the sole unexcluded pre-report peer connection in the fresh snapshot (authorized to close);
/// - `AlreadyGone`: original connection ID is no longer present in the fresh snapshot (caller MUST
///   still run `has_unexcluded_peer_connection` over the fresh snapshot before certifying None);
/// - `VerifiedDownloadProgress`: same identity, same chain, exact peer, and positive download growth
///   (never close; caller MUST still check `has_unexcluded_peer_connection` over the fresh snapshot);
/// - `UploadOnlyOrChangedOrAmbiguous`: upload-only movement without download progress, route/identity
///   mutation, or newly appeared ambiguous peer companion (never close AND never certify None).
fn evaluate_single_barrier_recheck(
    fresh_connections: &[ActiveConnection],
    relay_name: &str,
    before: &ActiveConnection,
    host: &str,
    port: u16,
    reported_utc: DateTime<Utc>,
) -> SingleBarrierRecheckVerdict {
    let is_definite_newborn = |start: &str| {
        DateTime::parse_from_rfc3339(start).is_ok_and(|ts| ts >= reported_utc)
    };
    let Some(live) = fresh_connections.iter().find(|c| c.id == before.id) else {
        return SingleBarrierRecheckVerdict::AlreadyGone;
    };
    if !belongs(live, relay_name)
        || live.start != before.start
        || live.chains != before.chains
        || !exact_peer(live, host, port)
    {
        return SingleBarrierRecheckVerdict::UploadOnlyOrChangedOrAmbiguous;
    }
    if live.download > before.download {
        return SingleBarrierRecheckVerdict::VerifiedDownloadProgress;
    }
    if live.upload != before.upload || live.download != before.download {
        return SingleBarrierRecheckVerdict::UploadOnlyOrChangedOrAmbiguous;
    }
    let fresh_peer_count = fresh_connections
        .iter()
        .filter(|c| {
            belongs(c, relay_name)
                && could_share_peer(c, host, port)
                && !is_definite_newborn(&c.start)
        })
        .count();
    if fresh_peer_count != 1 {
        return SingleBarrierRecheckVerdict::UploadOnlyOrChangedOrAmbiguous;
    }
    SingleBarrierRecheckVerdict::StillFrozenUnique
}

impl FrozenGlobal {
    pub(super) async fn capture(st: &AppState, relay: &str) -> Self {
        let Ok(Ok(snapshot)) = timeout(CAPTURE_TIMEOUT, st.adapter.list_connections()).await else {
            return Self::default();
        };
        let old = snapshot
            .connections
            .into_iter()
            .filter(|connection| belongs(connection, relay))
            .take(STALE_CAPTURE_LIMIT)
            .map(|connection| (connection.id.clone(), connection))
            .collect();
        Self {
            old,
            sampled_at: Some(Instant::now()),
            capture_ok: true,
        }
    }

    fn candidates(
        &self,
        connections: &[ActiveConnection],
        old_relay: &str,
        new_relay: Option<&str>,
        stale_peer: Option<(&str, u16, DateTime<Utc>)>,
    ) -> Vec<String> {
        self.candidates_with_switch_cutoff(connections, old_relay, new_relay, stale_peer, None)
    }

    /// Selects stalled `Inner` tunnels routed through `old_relay` toward `(host, port)` when
    /// isolated probing confirmed fresh connections succeed while live probing failed. Unlike the
    /// strict single-connection `candidates()` path, this handles AnyTLS multiplexed pools where
    /// multiple concurrent tunnels share the same exit peer and live probes may bump `upload`
    /// while `download` remains completely stalled (`download == before.download`).
    #[cfg(test)]
    fn candidates_for_stale_multiplexed_tunnels(
        &self,
        connections: &[ActiveConnection],
        old_relay: &str,
        host: &str,
        port: u16,
        reported: DateTime<Utc>,
    ) -> Vec<String> {
        self.candidates_for_stale_multiplexed_tunnels_checked(
            connections,
            old_relay,
            host,
            port,
            reported,
        )
        .0
    }

    fn candidates_for_stale_multiplexed_tunnels_checked(
        &self,
        connections: &[ActiveConnection],
        old_relay: &str,
        host: &str,
        port: u16,
        reported: DateTime<Utc>,
    ) -> (Vec<String>, bool) {
        if host.trim().is_empty() || port == 0 {
            return (Vec::new(), false);
        }
        let mut ids = Vec::new();
        let mut truncated = false;
        for connection in connections {
            let Some(before) = self.old.get(&connection.id) else {
                continue;
            };
            if before.start != connection.start
                || before.chains != connection.chains
                || !belongs(connection, old_relay)
                || !exact_peer(connection, host, port)
                || !exact_peer(before, host, port)
                || connection.download != before.download
                || !DateTime::parse_from_rfc3339(&connection.start)
                    .is_ok_and(|start| start < reported)
            {
                continue;
            }
            if ids.len() >= STALE_MUX_MAX_CLOSE {
                truncated = true;
                break;
            }
            ids.push(connection.id.clone());
        }
        (ids, truncated)
    }

    fn candidates_with_switch_cutoff(
        &self,
        connections: &[ActiveConnection],
        old_relay: &str,
        new_relay: Option<&str>,
        stale_peer: Option<(&str, u16, DateTime<Utc>)>,
        switch_cutoff: Option<DateTime<Utc>>,
    ) -> Vec<String> {
        if new_relay.is_none() && stale_peer.is_none() {
            return Vec::new();
        }
        if let Some((host, port, reported)) = stale_peer {
            let is_definite_newborn = |start: &str| {
                DateTime::parse_from_rfc3339(start).is_ok_and(|ts| ts >= reported)
            };
            if self.old.len() >= STALE_CAPTURE_LIMIT
                || self
                    .old
                    .values()
                    .filter(|before| {
                        could_share_peer(before, host, port) && !is_definite_newborn(&before.start)
                    })
                    .count()
                    != 1
                || connections
                    .iter()
                    .filter(|live| {
                        belongs(live, old_relay)
                            && could_share_peer(live, host, port)
                            && !is_definite_newborn(&live.start)
                    })
                    .count()
                    != 1
            {
                return Vec::new();
            }
        }
        let mut ids = Vec::new();
        for connection in connections {
            if !belongs(connection, old_relay)
                || new_relay
                    .is_some_and(|new| connection.chains.iter().any(|name| name.trim() == new))
            {
                continue;
            }
            if let Some(before) = self.old.get(&connection.id) {
                if before.start != connection.start || before.chains != connection.chains {
                    continue;
                }
                if let Some((host, port, reported)) = stale_peer {
                    if !exact_peer(connection, host, port)
                        || !exact_peer(before, host, port)
                        || connection.upload != before.upload
                        || connection.download != before.download
                        || !DateTime::parse_from_rfc3339(&connection.start)
                            .is_ok_and(|start| start < reported)
                    {
                        continue;
                    }
                }
                ids.push(connection.id.clone());
                continue;
            }
            if stale_peer.is_none()
                && new_relay.is_some()
                && switch_cutoff.is_some_and(|cutoff| {
                    DateTime::parse_from_rfc3339(&connection.start)
                        .is_ok_and(|start| start <= cutoff)
                })
            {
                ids.push(connection.id.clone());
            }
        }
        if stale_peer.is_some() && ids.len() != 1 {
            return Vec::new();
        }
        ids
    }

    async fn close_ids(
        st: &AppState,
        version: TopologyVersion,
        expected_transition_seq: u64,
        ids: &[String],
        smooth_grace_relay: Option<&str>,
        strict_single_reverify: Option<StrictSingleReverify<'_>>,
    ) -> CloseIdsOutcome {
        if !st.is_routing_version_with_transition_seq(version, expected_transition_seq) {
            return CloseIdsOutcome {
                closed: 0,
                settled: HashSet::new(),
                grace_deferred: false,
                aborted_by_version_or_timeout: true,
                latest_snapshot: None,
                single_recheck_verdict: None,
            };
        }
        if ids.is_empty() {
            return CloseIdsOutcome {
                closed: 0,
                settled: HashSet::new(),
                grace_deferred: false,
                aborted_by_version_or_timeout: false,
                latest_snapshot: None,
                single_recheck_verdict: None,
            };
        }
        st.suppress_planned_closes();
        let mut closed = 0;
        let mut settled = HashSet::new();
        let mut grace_deferred = false;
        let mut aborted_by_version_or_timeout = false;
        let mut latest_snapshot: Option<Vec<ActiveConnection>> = None;
        let mut single_recheck_verdict: Option<SingleBarrierRecheckVerdict> = None;
        let budget_res = timeout(DRAIN_CLOSE_BUDGET, async {
            for chunk in ids.chunks(8) {
                // Participate in `preaccel_hold_drain_barrier` and check routing version + grace
                // right before every DELETE chunk.
                // - Multiplexed fallback (`strict_single_reverify == None`) NEVER bypasses active grace.
                // - A strictly unique, bidirectionally-frozen single peer tunnel
                //   (`Some(reverify)`) may bypass ONLY an earlier *confirmed* historical grace
                //   predating `captured_at`, MUST re-verify inside the barrier read lock that the
                //   exact connection is still frozen and unique, AND MUST re-check routing version
                //   and grace AGAIN immediately after the async snapshot read right before DELETE!
                let _barrier_guard = if smooth_grace_relay.is_some() {
                    Some(st.preaccel_hold_drain_barrier.read().await)
                } else {
                    None
                };
                if !st.is_routing_version_with_transition_seq(version, expected_transition_seq) {
                    aborted_by_version_or_timeout = true;
                    break;
                }
                let check_grace_blocked = |relay_name: &str| {
                    let now = Instant::now();
                    match strict_single_reverify.as_ref() {
                        Some(reverify) => st.has_concurrent_or_unconfirmed_grace_for_relay(
                            version.core_session_id,
                            relay_name,
                            reverify.captured_at,
                            now,
                        ),
                        None => st.is_relay_protected_by_smooth_return_grace(
                            version.core_session_id,
                            relay_name,
                            now,
                        ),
                    }
                };
                if let Some(relay_name) = smooth_grace_relay {
                    if check_grace_blocked(relay_name) {
                        grace_deferred = true;
                        break;
                    }
                    if let Some(reverify) = strict_single_reverify.as_ref() {
                        let Ok(Ok(fresh_snap)) =
                            timeout(Duration::from_millis(250), st.adapter.list_connections()).await
                        else {
                            // Fail closed on barrier recheck read failure rather than closing blind
                            // or treating incomplete view as healthy evidence.
                            single_recheck_verdict =
                                Some(SingleBarrierRecheckVerdict::UploadOnlyOrChangedOrAmbiguous);
                            break;
                        };
                        let verdict = evaluate_single_barrier_recheck(
                            &fresh_snap.connections,
                            relay_name,
                            reverify.before,
                            reverify.host,
                            reverify.port,
                            reverify.reported_utc,
                        );
                        latest_snapshot = Some(fresh_snap.connections);
                        if !st.is_routing_version_with_transition_seq(
                            version,
                            expected_transition_seq,
                        ) {
                            aborted_by_version_or_timeout = true;
                            single_recheck_verdict =
                                Some(SingleBarrierRecheckVerdict::UploadOnlyOrChangedOrAmbiguous);
                            break;
                        }
                        single_recheck_verdict = Some(verdict);
                        match verdict {
                            SingleBarrierRecheckVerdict::AlreadyGone => {
                                settled.insert(reverify.before.id.clone());
                                break;
                            }
                            SingleBarrierRecheckVerdict::VerifiedDownloadProgress
                            | SingleBarrierRecheckVerdict::UploadOnlyOrChangedOrAmbiguous => {
                                break;
                            }
                            SingleBarrierRecheckVerdict::StillFrozenUnique => {
                                // Re-verify grace immediately before DELETE because a concurrent
                                // reservation could have landed during `list_connections()`.
                                if check_grace_blocked(relay_name) {
                                    grace_deferred = true;
                                    break;
                                }
                            }
                        }
                    }
                }
                let mut pending = tokio::task::JoinSet::new();
                for id in chunk {
                    let adapter = st.adapter.clone();
                    let id = id.clone();
                    pending.spawn(async move {
                        let res = adapter
                            .close_connection_with_timeout(&id, Duration::from_millis(250))
                            .await;
                        (id, res)
                    });
                }
                while let Some(result) = pending.join_next().await {
                    match result {
                        Ok((id, Ok(()))) => {
                            if settled.insert(id) {
                                closed += 1;
                            }
                        }
                        Ok((id, Err(CatError::NotFound(_)))) => {
                            settled.insert(id);
                        }
                        _ => {}
                    }
                }
                drop(_barrier_guard);
            }
        })
        .await;
        if budget_res.is_err() {
            aborted_by_version_or_timeout = true;
        }
        CloseIdsOutcome {
            closed,
            settled,
            grace_deferred,
            aborted_by_version_or_timeout,
            latest_snapshot,
            single_recheck_verdict,
        }
    }

    pub(super) async fn drain_stale_for_peer_detailed(
        self,
        st: &AppState,
        version: TopologyVersion,
        old_relay: &str,
        node: &ProxyNode,
        reported_at: Instant,
        allow_multiplexed_fallback: bool,
    ) -> StaleDrainOutcome {
        let Some(start_transition_seq) = st.routing_transition_seq_if_current(version) else {
            return StaleDrainOutcome::UnavailableOrIncomplete;
        };
        if !self.capture_ok {
            return StaleDrainOutcome::UnavailableOrIncomplete;
        }
        if self.old.len() >= STALE_CAPTURE_LIMIT {
            return StaleDrainOutcome::UnavailableOrIncomplete;
        }
        let Some(sampled_at) = self.sampled_at else {
            return StaleDrainOutcome::UnavailableOrIncomplete;
        };
        if self.old.is_empty() {
            return StaleDrainOutcome::ConfirmedNone;
        }
        let elapsed = sampled_at.elapsed();
        if elapsed < Duration::from_millis(500) {
            tokio::time::sleep(Duration::from_millis(500) - elapsed).await;
        }
        if !st.is_routing_version_with_transition_seq(version, start_transition_seq)
            || st.shutting_down.load(Ordering::SeqCst)
        {
            return StaleDrainOutcome::UnavailableOrIncomplete;
        }
        let Ok(age) = chrono::Duration::from_std(reported_at.elapsed()) else {
            return StaleDrainOutcome::UnavailableOrIncomplete;
        };
        let reported_utc = Utc::now() - age;
        let Ok(Ok(snapshot)) =
            timeout(DRAIN_SNAPSHOT_TIMEOUT, st.adapter.list_connections()).await
        else {
            return StaleDrainOutcome::UnavailableOrIncomplete;
        };
        if !st.is_routing_version_with_transition_seq(version, start_transition_seq)
            || st.shutting_down.load(Ordering::SeqCst)
        {
            return StaleDrainOutcome::UnavailableOrIncomplete;
        }
        let mut truncated = false;
        let mut used_multiplexed_fallback = false;
        let mut ids = self.candidates(
            &snapshot.connections,
            old_relay,
            None,
            Some((node.server.as_str(), node.port, reported_utc)),
        );
        if ids.is_empty() && allow_multiplexed_fallback {
            let (mux_ids, mux_truncated) = self.candidates_for_stale_multiplexed_tunnels_checked(
                &snapshot.connections,
                old_relay,
                node.server.as_str(),
                node.port,
                reported_utc,
            );
            ids = mux_ids;
            truncated = mux_truncated;
            used_multiplexed_fallback = !ids.is_empty();
        }
        let empty_settled = HashSet::new();
        if ids.is_empty() {
            // In BOTH single and multiplexed modes: if ANY live connection on `old_relay` could
            // share `(node.server, node.port)` yet cannot be positively excluded (e.g. domain exit
            // with IP-only Mihomo record, unparseable `start`, or multi-connection ambiguity),
            // refuse to close AND refuse to certify `ConfirmedNone`!
            if has_unexcluded_peer_connection(
                &self.old,
                &snapshot.connections,
                &empty_settled,
                old_relay,
                node.server.as_str(),
                node.port,
                reported_utc,
            ) {
                return StaleDrainOutcome::UnavailableOrIncomplete;
            }
            if !st.is_routing_version_with_transition_seq(version, start_transition_seq)
                || st.shutting_down.load(Ordering::SeqCst)
            {
                return StaleDrainOutcome::UnavailableOrIncomplete;
            }
            return StaleDrainOutcome::ConfirmedNone;
        }
        // Only a strictly unique, bidirectionally-frozen single tunnel (`!used_multiplexed_fallback
        // && ids.len() == 1`) may narrow-bypass an *earlier confirmed* grace predating capture, AND
        // must pass an in-barrier fresh progress/uniqueness/version/grace recheck right before DELETE;
        // multiplexed tunnels ALWAYS defer to active grace windows.
        let strict_single_reverify = if !used_multiplexed_fallback && ids.len() == 1 {
            self.sampled_at.and_then(|captured_at| {
                self.old.get(&ids[0]).map(|before| StrictSingleReverify {
                    captured_at,
                    before,
                    host: node.server.as_str(),
                    port: node.port,
                    reported_utc,
                })
            })
        } else {
            None
        };
        let close_res = Self::close_ids(
            st,
            version,
            start_transition_seq,
            &ids,
            Some(old_relay),
            strict_single_reverify,
        )
        .await;
        let eval_connections = close_res
            .latest_snapshot
            .as_deref()
            .unwrap_or(&snapshot.connections);
        let all_settled = ids.iter().all(|id| close_res.settled.contains(id));
        let has_remaining_unexcluded = has_unexcluded_peer_connection(
            &self.old,
            eval_connections,
            &close_res.settled,
            old_relay,
            node.server.as_str(),
            node.port,
            reported_utc,
        );
        if close_res.grace_deferred {
            StaleDrainOutcome::GraceDeferred
        } else if !st.is_routing_version_with_transition_seq(version, start_transition_seq)
            || st.shutting_down.load(Ordering::SeqCst)
        {
            if close_res.closed > 0 {
                StaleDrainOutcome::PartialClosed {
                    closed: close_res.closed,
                }
            } else {
                StaleDrainOutcome::UnavailableOrIncomplete
            }
        } else if close_res.closed > 0 && all_settled && !truncated && !has_remaining_unexcluded {
            StaleDrainOutcome::Closed(close_res.closed)
        } else if close_res.closed > 0 {
            // Some tunnels were closed, yet either at least one matched tunnel failed to settle,
            // the batch hit `STALE_MUX_MAX_CLOSE`, OR unexcluded ambiguous peer connections still
            // remain on `old_relay`: report partial progress so caller retries instead of claiming
            // complete global mitigation.
            StaleDrainOutcome::PartialClosed {
                closed: close_res.closed,
            }
        } else if matches!(
            close_res.single_recheck_verdict,
            Some(SingleBarrierRecheckVerdict::VerifiedDownloadProgress)
        ) && !truncated
            && !has_remaining_unexcluded
        {
            // Positive evidence of live download progress on the sole peer connection AND zero
            // remaining unexcluded companions in the latest complete snapshot.
            StaleDrainOutcome::ConfirmedNone
        } else if matches!(
            close_res.single_recheck_verdict,
            Some(SingleBarrierRecheckVerdict::UploadOnlyOrChangedOrAmbiguous)
        ) {
            // Upload-only movement (download still stalled), route/identity mutation, newly
            // appeared companion, or recheck snapshot failure: refuse to close AND refuse to
            // certify `ConfirmedNone` as healthy clearance evidence!
            StaleDrainOutcome::UnavailableOrIncomplete
        } else if all_settled && !truncated && !has_remaining_unexcluded {
            // Every matched candidate was already closed (`AlreadyGone` / `NotFound`) before our
            // DELETE landed, and no remaining unsettled live ambiguous peer record exists in the
            // latest complete snapshot.
            StaleDrainOutcome::ConfirmedNone
        } else {
            StaleDrainOutcome::UnavailableOrIncomplete
        }
    }

    /// Drains global connections lingering on `old_relay` after a confirmed switch to `new_relay`.
    /// Shares the caller's exact `expected_transition_seq` captured when the switch committed (or
    /// atomically captures one if `None`), re-verifies BOTH `TopologyVersion` + `transition_seq`
    /// and live Mihomo controller selection before every pass, and explicitly reports `aborted: true`
    /// whenever ANY transition, shutdown, read error, budget timeout, OR unresolved second-pass
    /// close failure (non-`NotFound` error leaving matched candidates unsettled) interrupts full
    /// settlement so callers NEVER retire departed confirmed graces without complete clearance!
    pub(super) async fn drain_after_switch(
        self,
        st: &AppState,
        controller: Controller<'_>,
        version: TopologyVersion,
        expected_transition_seq: Option<u64>,
        old_relay: &str,
        new_relay: &str,
        switch_confirmed_utc: DateTime<Utc>,
    ) -> PostSwitchDrainResult {
        let Some(start_transition_seq) = expected_transition_seq
            .filter(|tseq| st.is_routing_version_with_transition_seq(version, *tseq))
            .or_else(|| {
                expected_transition_seq
                    .is_none()
                    .then(|| st.routing_transition_seq_if_current(version))
                    .flatten()
            })
        else {
            return PostSwitchDrainResult {
                closed: 0,
                aborted: true,
            };
        };
        let still_on_new = || async {
            st.is_routing_version_with_transition_seq(version, start_transition_seq)
                && !st.shutting_down.load(Ordering::SeqCst)
                && timeout(DRAIN_CONFIRM_TIMEOUT, controller.confirms_selection(new_relay))
                    .await
                    .unwrap_or(false)
        };
        if !still_on_new().await {
            return PostSwitchDrainResult {
                closed: 0,
                aborted: true,
            };
        }
        let cutoff =
            switch_confirmed_utc + chrono::Duration::milliseconds(SWITCH_CUTOFF_CLOCK_GRACE_MS);

        let (first_closed, actually_closed) =
            match timeout(DRAIN_SNAPSHOT_TIMEOUT, st.adapter.list_connections()).await {
                Ok(Ok(snapshot)) => {
                    if !st.is_routing_version_with_transition_seq(version, start_transition_seq) {
                        return PostSwitchDrainResult {
                            closed: 0,
                            aborted: true,
                        };
                    }
                    let first_ids = self.candidates_with_switch_cutoff(
                        &snapshot.connections,
                        old_relay,
                        Some(new_relay),
                        None,
                        Some(cutoff),
                    );
                    if self.sampled_at.is_some() && self.old.is_empty() && first_ids.is_empty() {
                        let aborted = !st
                            .is_routing_version_with_transition_seq(version, start_transition_seq);
                        return PostSwitchDrainResult { closed: 0, aborted };
                    }
                    let close_res = Self::close_ids(
                        st,
                        version,
                        start_transition_seq,
                        &first_ids,
                        None,
                        None,
                    )
                    .await;
                    if close_res.aborted_by_version_or_timeout {
                        return PostSwitchDrainResult {
                            closed: close_res.closed,
                            aborted: true,
                        };
                    }
                    (close_res.closed, close_res.settled)
                }
                _ => {
                    return PostSwitchDrainResult {
                        closed: 0,
                        aborted: true,
                    };
                }
            };

        tokio::time::sleep(SWITCH_SECOND_PASS_DELAY).await;
        if !still_on_new().await {
            return PostSwitchDrainResult {
                closed: first_closed,
                aborted: true,
            };
        }
        let Ok(Ok(second_snapshot)) =
            timeout(DRAIN_SNAPSHOT_TIMEOUT, st.adapter.list_connections()).await
        else {
            return PostSwitchDrainResult {
                closed: first_closed,
                aborted: true,
            };
        };
        if !st.is_routing_version_with_transition_seq(version, start_transition_seq) {
            return PostSwitchDrainResult {
                closed: first_closed,
                aborted: true,
            };
        }
        let second_ids: Vec<String> = self
            .candidates_with_switch_cutoff(
                &second_snapshot.connections,
                old_relay,
                Some(new_relay),
                None,
                Some(cutoff),
            )
            .into_iter()
            .filter(|id| !actually_closed.contains(id))
            .collect();
        let second_res = Self::close_ids(
            st,
            version,
            start_transition_seq,
            &second_ids,
            None,
            None,
        )
        .await;
        let all_second_settled = second_ids.iter().all(|id| second_res.settled.contains(id));
        let aborted = second_res.aborted_by_version_or_timeout
            || !all_second_settled
            || !st.is_routing_version_with_transition_seq(version, start_transition_seq);
        PostSwitchDrainResult {
            closed: first_closed + second_res.closed,
            aborted,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use catcloud_core::preaccel::generator::{
        PREACCEL_AFFINITY_GROUP_PREFIX, PREACCEL_SELECT_GROUP,
    };

    #[test]
    fn fresh_success_requires_one_unchanged_old_inner_and_confirmed_peer() {
        let connection = ActiveConnection {
            id: "old".into(),
            conn_type: "Inner".into(),
            start: "2025-02-03T02:00:00Z".into(),
            host: "example.test".into(),
            destination_port: "443".into(),
            chains: vec!["A".into(), PREACCEL_SELECT_GROUP.into()],
            ..Default::default()
        };
        let other = ActiveConnection {
            id: "other".into(),
            host: "another.test".into(),
            ..connection.clone()
        };
        let fresh = ActiveConnection {
            id: "new".into(),
            host: "fresh.test".into(),
            ..connection.clone()
        };
        let mut frozen = FrozenGlobal::default();
        frozen.old.insert(connection.id.clone(), connection.clone());
        frozen.old.insert(other.id.clone(), other.clone());
        let peer = Some(("example.test", 443, Utc::now()));
        let mut live = vec![connection.clone(), fresh, other];
        assert_eq!(frozen.candidates(&live, "A", None, peer), ["old"]);
        assert!(frozen.candidates(&live, "A", None, None).is_empty());
        live[0].download += 1;
        assert!(frozen.candidates(&live, "A", None, peer).is_empty());
        assert_eq!(
            frozen.candidates(&live, "A", Some("B"), None),
            ["old", "other"]
        );
        live[0] = connection;
        live[0]
            .chains
            .push(format!("{PREACCEL_AFFINITY_GROUP_PREFIX}X"));
        assert!(!belongs(&live[0], "A"));
        live[0].chains.pop();
        live[0].chains.push("DIRECT".into());
        assert!(!belongs(&live[0], "A"));
        live[0].chains.pop();
        live[2].host = live[0].host.clone();
        frozen.old.insert("other".into(), live[2].clone());
        assert!(frozen.candidates(&live, "A", None, peer).is_empty());
        live[2].upload += 1;
        assert!(frozen.candidates(&live, "A", None, peer).is_empty());
        live[2].host.clear();
        live[2].destination_ip = "192.0.2.12".into();
        frozen.old.insert("other".into(), live[2].clone());
        assert!(frozen.candidates(&live, "A", None, peer).is_empty());
    }

    #[test]
    fn switch_cutoff_drains_verify_window_tunnels_without_touching_post_switch_or_affinity() {
        let base = ActiveConnection {
            id: "pre-verify".into(),
            conn_type: "Inner".into(),
            start: "2026-12-13T01:47:50Z".into(),
            host: "exit.example".into(),
            destination_port: "443".into(),
            chains: vec!["A".into(), PREACCEL_SELECT_GROUP.into()],
            ..Default::default()
        };
        let during_verify = ActiveConnection {
            id: "during-verify".into(),
            start: "2026-12-13T01:47:54Z".into(),
            ..base.clone()
        };
        let during_put = ActiveConnection {
            id: "during-put".into(),
            start: "2026-12-13T01:47:56Z".into(),
            ..base.clone()
        };
        let after_switch = ActiveConnection {
            id: "after-switch".into(),
            start: "2026-12-13T01:47:57Z".into(),
            ..base.clone()
        };
        let already_on_new = ActiveConnection {
            id: "on-new".into(),
            start: "2026-12-13T01:47:55Z".into(),
            chains: vec!["B".into(), PREACCEL_SELECT_GROUP.into()],
            ..base.clone()
        };
        let affinity_conn = ActiveConnection {
            id: "affinity".into(),
            start: "2026-12-13T01:47:53Z".into(),
            chains: vec![
                "A".into(),
                format!("{PREACCEL_AFFINITY_GROUP_PREFIX}host-a"),
            ],
            ..base.clone()
        };
        let direct_conn = ActiveConnection {
            id: "direct".into(),
            start: "2026-12-13T01:47:53Z".into(),
            chains: vec!["A".into(), PREACCEL_SELECT_GROUP.into(), "DIRECT".into()],
            ..base.clone()
        };

        let mut frozen = FrozenGlobal::default();
        frozen.old.insert(base.id.clone(), base.clone());
        // Simulate pre-switch re-capture merging connections opened during verify().
        frozen
            .old
            .insert(during_verify.id.clone(), during_verify.clone());

        let cutoff = DateTime::parse_from_rfc3339("2026-12-13T01:47:56Z")
            .unwrap()
            .with_timezone(&Utc);
        let live = vec![
            base,
            during_verify,
            during_put,
            after_switch,
            already_on_new,
            affinity_conn,
            direct_conn,
        ];
        // Pre-verify + verify-window + PUT-window (<= cutoff) are all drained;
        // post-switch (> cutoff), new-relay, affinity, and DIRECT are untouched.
        assert_eq!(
            frozen.candidates_with_switch_cutoff(&live, "A", Some("B"), None, Some(cutoff)),
            vec!["pre-verify", "during-verify", "during-put"]
        );
        // Even if pre-switch snapshots timed out completely, cutoff still catches <= cutoff tunnels.
        let empty_frozen = FrozenGlobal::default();
        assert_eq!(
            empty_frozen.candidates_with_switch_cutoff(&live, "A", Some("B"), None, Some(cutoff)),
            vec!["pre-verify", "during-verify", "during-put"]
        );

        // RFC3339 with +08:00 timezone offset & nanoseconds + 1s clock/in-flight grace window.
        let tz_in_flight = ActiveConnection {
            id: "tz-in-flight".into(),
            start: "2026-12-13T09:47:56.650123400+08:00".into(),
            ..live[0].clone()
        };
        let tz_much_later = ActiveConnection {
            id: "tz-later".into(),
            start: "2026-12-13T09:47:58.500000000+08:00".into(),
            ..live[0].clone()
        };
        let grace_cutoff =
            cutoff + chrono::Duration::milliseconds(SWITCH_CUTOFF_CLOCK_GRACE_MS);
        assert_eq!(
            empty_frozen.candidates_with_switch_cutoff(
                &[tz_in_flight, tz_much_later],
                "A",
                Some("B"),
                None,
                Some(grace_cutoff),
            ),
            vec!["tz-in-flight"]
        );
    }

    #[test]
    fn stale_multiplexed_fallback_drains_multiple_upload_only_stalled_tunnels_but_spares_active_downloads() {
        let make = |id: &str, start: &str, up: u64, down: u64| ActiveConnection {
            id: id.into(),
            conn_type: "Inner".into(),
            start: start.into(),
            host: "exit.example".into(),
            destination_port: "443".into(),
            upload: up,
            download: down,
            chains: vec!["A".into(), PREACCEL_SELECT_GROUP.into()],
            ..Default::default()
        };
        let t1_before = make("mux-1", "2026-12-13T01:42:00Z", 500, 1000);
        let t2_before = make("mux-2", "2026-12-13T01:42:01Z", 800, 2000);
        let t3_before = make("mux-active", "2026-12-13T01:42:02Z", 400, 3000);
        let unrelated_ip_before = ActiveConnection {
            id: "unrelated-ip-443".into(),
            host: String::new(),
            destination_ip: "203.0.113.9".into(),
            ..make("unrelated-ip-443", "2026-12-13T01:42:00Z", 200, 500)
        };
        let unrelated_literal_ip_before = ActiveConnection {
            id: "unrelated-literal-ip-443".into(),
            host: "203.0.113.10".into(),
            destination_ip: "203.0.113.10".into(),
            ..make("unrelated-literal-ip-443", "2026-12-13T01:42:00Z", 200, 500)
        };

        let mut frozen = FrozenGlobal::default();
        frozen.old.insert(t1_before.id.clone(), t1_before.clone());
        frozen.old.insert(t2_before.id.clone(), t2_before.clone());
        frozen.old.insert(t3_before.id.clone(), t3_before.clone());
        frozen
            .old
            .insert(unrelated_ip_before.id.clone(), unrelated_ip_before.clone());
        frozen.old.insert(
            unrelated_literal_ip_before.id.clone(),
            unrelated_literal_ip_before.clone(),
        );

        // mux-1 & mux-2 received live probe upload bytes (+64B) but zero download progress;
        // mux-active actually received download bytes (+128B) so it must be spared;
        // unrelated IP-only / empty-host 443 peers must NEVER be killed when targeting a domain peer.
        let live = vec![
            ActiveConnection {
                upload: 564,
                ..t1_before
            },
            ActiveConnection {
                upload: 864,
                ..t2_before
            },
            ActiveConnection {
                upload: 464,
                download: 3128,
                ..t3_before
            },
            unrelated_ip_before,
            unrelated_literal_ip_before,
        ];
        let reported = DateTime::parse_from_rfc3339("2026-12-13T01:42:10Z")
            .unwrap()
            .with_timezone(&Utc);
        // Strict single-connection candidates() returns empty when count > 1.
        assert!(
            frozen
                .candidates(&live, "A", None, Some(("exit.example", 443, reported)))
                .is_empty()
        );
        // Multiplexed fallback accurately drains the two stalled tunnels while sparing mux-active.
        assert_eq!(
            frozen.candidates_for_stale_multiplexed_tunnels(
                &live,
                "A",
                "exit.example",
                443,
                reported
            ),
            vec!["mux-1", "mux-2"]
        );
    }

    #[test]
    fn unexcluded_peer_connection_detects_ip_only_and_unparseable_start_ambiguities() {
        let reported = DateTime::parse_from_rfc3339("2026-12-18T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let mk = |id: &str, host: &str, ip: &str, start: &str, dl: u64| ActiveConnection {
            id: id.into(),
            host: host.into(),
            destination_ip: ip.into(),
            destination_port: "443".into(),
            chains: vec!["A".into(), PREACCEL_SELECT_GROUP.into()],
            conn_type: "Inner".into(),
            start: start.into(),
            upload: 100,
            download: dl,
            ..Default::default()
        };
        let empty_settled = HashSet::new();

        // 1. Domain exit with IP-only Mihomo record (cannot close safely AND cannot prove None).
        let ip_only = mk("ip-1", "", "198.51.100.10", "2026-12-18T11:59:00Z", 500);
        let old_ip = HashMap::from([(ip_only.id.clone(), ip_only.clone())]);
        assert!(
            has_unexcluded_peer_connection(
                &old_ip,
                &[ip_only],
                &empty_settled,
                "A",
                "exit.example",
                443,
                reported,
            ),
            "IP-only record on domain exit must NOT be treated as ConfirmedNone"
        );

        // 2. Exact peer with unparseable `start` timestamp -> unexcluded.
        let bad_ts = mk("ts-1", "exit.example", "", "not-a-timestamp", 500);
        let old_ts = HashMap::from([(bad_ts.id.clone(), bad_ts.clone())]);
        assert!(has_unexcluded_peer_connection(
            &old_ts,
            &[bad_ts],
            &empty_settled,
            "A",
            "exit.example",
            443,
            reported,
        ));

        // 3. Positive exclusions: newer connection (`start >= reported`, even if IP-only!) OR
        //    active download growth on exact peer.
        let newer = mk("new-1", "exit.example", "", "2026-12-18T12:00:05Z", 0);
        let newer_ip_only = mk("new-ip", "", "198.51.100.11", "2026-12-18T12:00:05Z", 0);
        let active_before = mk("act-1", "exit.example", "", "2026-12-18T11:59:00Z", 500);
        let active_after = ActiveConnection {
            download: 900,
            ..active_before.clone()
        };
        let other_host = mk("oth-1", "other.example", "", "2026-12-18T11:59:00Z", 500);
        let old_clean = HashMap::from([(active_before.id.clone(), active_before)]);
        assert!(!has_unexcluded_peer_connection(
            &old_clean,
            &[newer, newer_ip_only, active_after, other_host],
            &empty_settled,
            "A",
            "exit.example",
            443,
            reported,
        ));

        // 4. R6 E regression: alert-only strict single-connection candidate MUST exclude definite
        //    newborn (`start >= reported`) peer connections before counting uniqueness, while still
        //    rejecting two unexcluded pre-report connections.
        let stale_old = mk("old-1", "exit.example", "", "2026-12-18T11:59:00Z", 500);
        let newborn_ip = mk("nb-1", "", "198.51.100.12", "2026-12-18T12:00:05Z", 0);
        let frozen_with_newborn = FrozenGlobal {
            capture_ok: true,
            sampled_at: Some(Instant::now()),
            old: HashMap::from([
                (stale_old.id.clone(), stale_old.clone()),
                (newborn_ip.id.clone(), newborn_ip.clone()),
            ]),
        };
        assert_eq!(
            frozen_with_newborn.candidates(
                &[stale_old.clone(), newborn_ip.clone()],
                "A",
                None,
                Some(("exit.example", 443, reported)),
            ),
            vec!["old-1".to_string()],
            "definite newborn peer must not block strict single-connection stale candidate"
        );
        let second_old = mk("old-2", "", "198.51.100.13", "2026-12-18T11:59:30Z", 200);
        let frozen_two_old = FrozenGlobal {
            capture_ok: true,
            sampled_at: Some(Instant::now()),
            old: HashMap::from([
                (stale_old.id.clone(), stale_old.clone()),
                (second_old.id.clone(), second_old.clone()),
            ]),
        };
        assert!(
            frozen_two_old
                .candidates(
                    &[stale_old, second_old],
                    "A",
                    None,
                    Some(("exit.example", 443, reported)),
                )
                .is_empty(),
            "two unexcluded pre-report peers must still reject strict single-connection close"
        );
    }

    #[test]
    fn single_barrier_recheck_distinguishes_download_progress_from_upload_only_and_companion_ambiguity() {
        let reported = DateTime::parse_from_rfc3339("2026-12-19T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let before = ActiveConnection {
            id: "c1".into(),
            conn_type: "Inner".into(),
            start: "2026-12-19T11:59:00Z".into(),
            host: "exit.example".into(),
            destination_port: "443".into(),
            upload: 100,
            download: 200,
            chains: vec!["A".into(), PREACCEL_SELECT_GROUP.into()],
            ..Default::default()
        };
        // 1. Upload-only movement without download progress -> NEVER VerifiedDownloadProgress or StillFrozenUnique.
        let upload_only = ActiveConnection {
            upload: 164,
            ..before.clone()
        };
        assert_eq!(
            evaluate_single_barrier_recheck(&[upload_only], "A", &before, "exit.example", 443, reported),
            SingleBarrierRecheckVerdict::UploadOnlyOrChangedOrAmbiguous
        );
        // 2. Real download growth -> VerifiedDownloadProgress.
        let download_grew = ActiveConnection {
            download: 320,
            ..before.clone()
        };
        assert_eq!(
            evaluate_single_barrier_recheck(&[download_grew], "A", &before, "exit.example", 443, reported),
            SingleBarrierRecheckVerdict::VerifiedDownloadProgress
        );
        // 3. Route/chain changed -> UploadOnlyOrChangedOrAmbiguous (not healthy clearance).
        let route_changed = ActiveConnection {
            chains: vec!["B".into(), PREACCEL_SELECT_GROUP.into()],
            ..before.clone()
        };
        assert_eq!(
            evaluate_single_barrier_recheck(&[route_changed], "A", &before, "exit.example", 443, reported),
            SingleBarrierRecheckVerdict::UploadOnlyOrChangedOrAmbiguous
        );
        // 4. Frozen connection joined by a second unexcluded pre-report companion -> Ambiguous.
        let second_old = ActiveConnection {
            id: "c2".into(),
            host: String::new(),
            destination_ip: "198.51.100.77".into(),
            start: "2026-12-19T11:59:30Z".into(),
            ..before.clone()
        };
        assert_eq!(
            evaluate_single_barrier_recheck(
                &[before.clone(), second_old],
                "A",
                &before,
                "exit.example",
                443,
                reported,
            ),
            SingleBarrierRecheckVerdict::UploadOnlyOrChangedOrAmbiguous
        );
        // 5. Frozen sole peer with a definite newborn companion -> StillFrozenUnique.
        let newborn = ActiveConnection {
            id: "c3".into(),
            host: String::new(),
            destination_ip: "198.51.100.88".into(),
            start: "2026-12-19T12:00:05Z".into(),
            ..before.clone()
        };
        assert_eq!(
            evaluate_single_barrier_recheck(
                &[before.clone(), newborn],
                "A",
                &before,
                "exit.example",
                443,
                reported,
            ),
            SingleBarrierRecheckVerdict::StillFrozenUnique
        );
        // 6. Missing connection ID -> AlreadyGone (caller still checks remaining unexcluded companions).
        assert_eq!(
            evaluate_single_barrier_recheck(&[], "A", &before, "exit.example", 443, reported),
            SingleBarrierRecheckVerdict::AlreadyGone
        );
    }
}
