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
pub(super) enum StaleDrainOutcome {
    ConfirmedNone,
    Closed(usize),
    PartialClosed { closed: usize },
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
        ids: &[String],
        smooth_grace_relay: Option<&str>,
    ) -> (usize, HashSet<String>) {
        if ids.is_empty() || !st.is_routing_version(version) {
            return (0, HashSet::new());
        }
        st.suppress_planned_closes();
        let mut closed = 0;
        let mut settled = HashSet::new();
        let _ = timeout(DRAIN_CLOSE_BUDGET, async {
            for chunk in ids.chunks(8) {
                // When draining stale tunnels without holding `config_transition_lock`
                // (`drain_stale_for_peer`), participate in `preaccel_hold_drain_barrier` and check
                // active smooth-return grace right before every DELETE chunk so smooth returns
                // strictly serialize ahead of late background closes.
                let _barrier_guard = if smooth_grace_relay.is_some() {
                    Some(st.preaccel_hold_drain_barrier.read().await)
                } else {
                    None
                };
                if !st.is_routing_version(version) {
                    break;
                }
                if let Some(relay_name) = smooth_grace_relay
                    && st.is_relay_protected_by_smooth_return_grace(
                        version.core_session_id,
                        relay_name,
                        Instant::now(),
                    )
                {
                    break;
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
        (closed, settled)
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
        if !self.capture_ok || !st.is_routing_version(version) {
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
        if !st.is_routing_version(version) || st.shutting_down.load(Ordering::SeqCst) {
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
        let mut truncated = false;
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
            return StaleDrainOutcome::ConfirmedNone;
        }
        let (closed, settled) = Self::close_ids(st, version, &ids, Some(old_relay)).await;
        let all_settled = ids.iter().all(|id| settled.contains(id));
        let has_remaining_unexcluded = has_unexcluded_peer_connection(
            &self.old,
            &snapshot.connections,
            &settled,
            old_relay,
            node.server.as_str(),
            node.port,
            reported_utc,
        );
        if closed > 0 && all_settled && !truncated && !has_remaining_unexcluded {
            StaleDrainOutcome::Closed(closed)
        } else if closed > 0 {
            // Some tunnels were closed, yet either at least one matched tunnel failed to settle,
            // the batch hit `STALE_MUX_MAX_CLOSE`, OR unexcluded ambiguous peer connections still
            // remain on `old_relay`: report partial progress so caller retries instead of claiming
            // complete global mitigation.
            StaleDrainOutcome::PartialClosed { closed }
        } else if all_settled && !truncated && !has_remaining_unexcluded {
            // Every matched candidate was already closed (`NotFound`) before our DELETE landed,
            // and no remaining unsettled live ambiguous peer record exists.
            StaleDrainOutcome::ConfirmedNone
        } else {
            StaleDrainOutcome::UnavailableOrIncomplete
        }
    }

    /// Drains global connections lingering on `old_relay` after a confirmed switch to `new_relay`.
    /// Re-verifies both `TopologyVersion` and live Mihomo controller selection before every pass
    /// so external manual switches back to `old_relay` stop immediately with zero false kills.
    pub(super) async fn drain_after_switch(
        self,
        st: &AppState,
        controller: Controller<'_>,
        version: TopologyVersion,
        old_relay: &str,
        new_relay: &str,
        switch_confirmed_utc: DateTime<Utc>,
    ) -> usize {
        let still_on_new = || async {
            st.is_routing_version(version)
                && !st.shutting_down.load(Ordering::SeqCst)
                && timeout(DRAIN_CONFIRM_TIMEOUT, controller.confirms_selection(new_relay))
                    .await
                    .unwrap_or(false)
        };
        if !still_on_new().await {
            return 0;
        }
        let cutoff =
            switch_confirmed_utc + chrono::Duration::milliseconds(SWITCH_CUTOFF_CLOCK_GRACE_MS);

        let (first_closed, actually_closed) =
            match timeout(DRAIN_SNAPSHOT_TIMEOUT, st.adapter.list_connections()).await {
                Ok(Ok(snapshot)) => {
                    let first_ids = self.candidates_with_switch_cutoff(
                        &snapshot.connections,
                        old_relay,
                        Some(new_relay),
                        None,
                        Some(cutoff),
                    );
                    if self.sampled_at.is_some() && self.old.is_empty() && first_ids.is_empty() {
                        return 0;
                    }
                    Self::close_ids(st, version, &first_ids, None).await
                }
                _ => (0, HashSet::new()),
            };

        tokio::time::sleep(SWITCH_SECOND_PASS_DELAY).await;
        if !still_on_new().await {
            return first_closed;
        }
        let Ok(Ok(second_snapshot)) =
            timeout(DRAIN_SNAPSHOT_TIMEOUT, st.adapter.list_connections()).await
        else {
            return first_closed;
        };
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
        first_closed + Self::close_ids(st, version, &second_ids, None).await.0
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
}
