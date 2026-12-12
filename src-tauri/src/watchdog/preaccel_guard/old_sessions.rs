use std::collections::HashMap;
use std::time::{Duration, Instant};

use catcloud_core::core_adapter::ActiveConnection;
use catcloud_core::models::ProxyNode;
use chrono::{DateTime, Utc};
use tokio::time::timeout;

use super::cross_cloud::global_drain_chain;
use crate::commands::{AppState, TopologyVersion};

#[derive(Default)]
pub(super) struct FrozenGlobal {
    old: HashMap<String, ActiveConnection>,
    sampled_at: Option<Instant>,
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

impl FrozenGlobal {
    pub(super) async fn capture(st: &AppState, relay: &str) -> Self {
        let Ok(Ok(snapshot)) =
            timeout(Duration::from_millis(220), st.adapter.list_connections()).await
        else {
            return Self::default();
        };
        let old = snapshot
            .connections
            .into_iter()
            .filter(|connection| belongs(connection, relay))
            .take(256)
            .map(|connection| (connection.id.clone(), connection))
            .collect();
        Self {
            old,
            sampled_at: Some(Instant::now()),
        }
    }

    fn candidates(
        &self,
        connections: &[ActiveConnection],
        old_relay: &str,
        new_relay: Option<&str>,
        stale_peer: Option<(&str, u16, DateTime<Utc>)>,
    ) -> Vec<String> {
        if new_relay.is_none() && stale_peer.is_none() {
            return Vec::new();
        }
        if let Some((host, port, _)) = stale_peer {
            if self.old.len() >= 256
                || self
                    .old
                    .values()
                    .filter(|before| could_share_peer(before, host, port))
                    .count()
                    != 1
                || connections
                    .iter()
                    .filter(|live| belongs(live, old_relay) && could_share_peer(live, host, port))
                    .count()
                    != 1
            {
                return Vec::new();
            }
        }
        let mut ids = Vec::new();
        for connection in connections {
            let Some(before) = self.old.get(&connection.id) else {
                continue;
            };
            if before.start != connection.start
                || !belongs(connection, old_relay)
                || before.chains != connection.chains
                || new_relay
                    .is_some_and(|new| connection.chains.iter().any(|name| name.trim() == new))
            {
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
        }
        if stale_peer.is_some() && ids.len() != 1 {
            return Vec::new();
        }
        ids
    }

    pub(super) async fn drain(
        self,
        st: &AppState,
        version: TopologyVersion,
        old_relay: &str,
        new_relay: Option<&str>,
        stale: Option<(&ProxyNode, Instant)>,
    ) -> usize {
        if self.old.is_empty() || !st.is_routing_version(version) {
            return 0;
        }
        let peer = if let Some((node, at)) = stale {
            if self
                .sampled_at
                .is_none_or(|time| time.elapsed() < Duration::from_millis(500))
            {
                return 0;
            }
            let Ok(age) = chrono::Duration::from_std(at.elapsed()) else {
                return 0;
            };
            Some((node.server.as_str(), node.port, Utc::now() - age))
        } else {
            None
        };
        let Ok(Ok(snapshot)) =
            timeout(Duration::from_millis(250), st.adapter.list_connections()).await
        else {
            return 0;
        };
        let ids = self.candidates(&snapshot.connections, old_relay, new_relay, peer);
        if ids.is_empty() || !st.is_routing_version(version) {
            return 0;
        }
        st.suppress_planned_closes();
        let mut closed = 0;
        let _ = timeout(Duration::from_millis(750), async {
            for chunk in ids.chunks(8) {
                if !st.is_routing_version(version) {
                    break;
                }
                let mut pending = tokio::task::JoinSet::new();
                for id in chunk {
                    let adapter = st.adapter.clone();
                    let id = id.clone();
                    pending.spawn(async move {
                        adapter
                            .close_connection_with_timeout(&id, Duration::from_millis(250))
                            .await
                            .is_ok()
                    });
                }
                while let Some(result) = pending.join_next().await {
                    if matches!(result, Ok(true)) {
                        closed += 1;
                    }
                }
            }
        })
        .await;
        closed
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
}
