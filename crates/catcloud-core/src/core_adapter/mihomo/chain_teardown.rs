use super::{
    ActiveConnection, CatError, CatResult, MihomoAdapter, RawConnectionsResponse,
    normalize_endpoint_host, percent_encode_path_segment,
};
use reqwest::StatusCode;
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::net::IpAddr;
use std::time::Duration;
use tokio::task::JoinSet;

const SNAPSHOT_TIMEOUT: Duration = Duration::from_millis(1200);
const MAX_SNAPSHOT_BYTES: usize = 8 * 1024 * 1024;
const MAX_FROZEN_IDS: usize = 256;
const CLOSE_CONCURRENCY: usize = 8;
const CLOSE_REQUEST_TIMEOUT: Duration = Duration::from_millis(650);
const CLOSE_PASS_TIMEOUT: Duration = Duration::from_millis(1400);
const FOLLOW_UP_DELAY: Duration = Duration::from_millis(80);

#[derive(Clone, Debug)]
pub enum ChainRelayTeardownScope {
    AllDependents,
    TargetedLandings(HashSet<String>),
}

#[derive(Clone, Debug)]
pub struct ChainLandingEndpoint {
    pub node_id: String,
    pub proxy_name: String,
    pub host: String,
    pub port: u16,
}

pub struct FrozenChainConnections {
    controller: (String, String),
    group: String,
    old_relay: String,
    new_relay: String,
    ids: FrozenIds,
}

impl fmt::Debug for FrozenChainConnections {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FrozenChainConnections")
            .field("count", &self.ids.len())
            .finish_non_exhaustive()
    }
}

type FrozenIds = BTreeMap<String, Option<InnerEvidence>>;

struct InnerEvidence {
    start: String,
    host: String,
    ip: String,
    port: String,
}

impl InnerEvidence {
    fn capture(connection: &ActiveConnection) -> Option<Self> {
        if connection.start.trim().is_empty() {
            return None;
        }
        Some(Self {
            start: connection.start.clone(),
            host: connection.host.clone(),
            ip: connection.destination_ip.clone(),
            port: connection.destination_port.clone(),
        })
    }

    fn matches(&self, connection: &ActiveConnection) -> bool {
        self.start == connection.start
            && self.host == connection.host
            && self.ip == connection.destination_ip
            && self.port == connection.destination_port
    }
}

impl MihomoAdapter {
    /// Freeze old IDs before changing the selector. Supply all compiled dependents, including
    /// healthy ones, and an old relay endpoint only if the caller has proved it is exclusive.
    pub async fn freeze_chain_connections(
        &self,
        group: &str,
        old_relay: &str,
        new_relay: &str,
        landings: &[ChainLandingEndpoint],
        scope: &ChainRelayTeardownScope,
        exclusive_old: Option<(&str, u16)>,
    ) -> CatResult<FrozenChainConnections> {
        if !valid_group(group)
            || old_relay.trim().is_empty()
            || new_relay.trim().is_empty()
            || old_relay == new_relay
            || group == old_relay
            || group == new_relay
            || bypass_proxy(old_relay)
        {
            return Err(CatError::Validation(
                "chain teardown requires distinct selector and relay names".into(),
            ));
        }
        let controller = self.controller_endpoint().await;
        let snapshot = self.chain_connections_snapshot(&controller).await?;
        let ids = freeze_ids(
            &snapshot,
            group,
            old_relay,
            new_relay,
            landings,
            scope,
            exclusive_old,
        )?;
        Ok(FrozenChainConnections {
            controller,
            group: group.to_owned(),
            old_relay: old_relay.to_owned(),
            new_relay: new_relay.to_owned(),
            ids,
        })
    }

    /// Read the live selector without changing it. Missing or different `now` is unconfirmed.
    pub async fn verify_group_selection(&self, group: &str, expected: &str) -> CatResult<bool> {
        if !valid_group(group) || expected.trim().is_empty() {
            return Ok(false);
        }
        let (base_url, secret) = self.controller_endpoint().await;
        let encoded = percent_encode_path_segment(group);
        let mut request = self
            .http
            .get(format!("{base_url}/proxies/{encoded}"))
            .timeout(Duration::from_secs(3));
        if !secret.is_empty() {
            request = request.bearer_auth(&secret);
        }
        let response = request.send().await?;
        let status = response.status();
        if matches!(status, StatusCode::NOT_FOUND | StatusCode::NO_CONTENT) {
            return Ok(false);
        }
        if !status.is_success() {
            return Err(CatError::Core(format!(
                "GET /proxies/{{group}} failed with HTTP {status}"
            )));
        }
        let body: serde_json::Value = response.json().await?;
        Ok(body.get("now").and_then(serde_json::Value::as_str) == Some(expected))
    }

    /// Consume a pre-switch snapshot only after the caller has confirmed the new selection.
    /// The caller holds the same switch transaction across freeze, switch, verify and close.
    pub async fn close_frozen_chain_connections(
        &self,
        frozen: FrozenChainConnections,
    ) -> CatResult<usize> {
        if frozen.ids.is_empty() {
            return Ok(0);
        }
        if self.controller_endpoint().await != frozen.controller {
            return Err(CatError::Core(
                "controller changed since freezing chain connections".into(),
            ));
        }
        let mut closed = HashSet::new();
        let mut last_error = self
            .delete_chain_pass(&frozen.controller, frozen.ids.keys().cloned(), &mut closed)
            .await;

        if frozen.ids.values().any(Option::is_some) {
            tokio::time::sleep(FOLLOW_UP_DELAY).await;
            if let Ok(snapshot) = self.chain_connections_snapshot(&frozen.controller).await {
                let retry_ids = frozen.retry_ids(&snapshot);
                if let Some(error) = self
                    .delete_chain_pass(&frozen.controller, retry_ids.into_iter(), &mut closed)
                    .await
                {
                    last_error = Some(error);
                }
            }
        }
        if let Some(error) = last_error {
            if closed.is_empty() {
                return Err(error);
            }
            tracing::warn!(
                closed = closed.len(),
                frozen = frozen.ids.len(),
                "chain connection teardown only partially confirmed"
            );
        }
        Ok(closed.len())
    }

    async fn chain_connections_snapshot(
        &self,
        (base_url, secret): &(String, String),
    ) -> CatResult<Vec<ActiveConnection>> {
        let mut response = self
            .http
            .get(format!("{base_url}/connections"))
            .bearer_auth(secret)
            .timeout(SNAPSHOT_TIMEOUT)
            .send()
            .await?;
        let status = response.status();
        if !status.is_success() {
            return Err(CatError::Core(format!(
                "GET /connections failed with HTTP {status}"
            )));
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            if chunk.len() > MAX_SNAPSHOT_BYTES - body.len() {
                return Err(CatError::Core(
                    "chain connection snapshot exceeds size limit".into(),
                ));
            }
            body.extend_from_slice(&chunk);
        }
        let raw: RawConnectionsResponse = serde_json::from_slice(&body)?;
        Ok(raw.into_snapshot().connections)
    }

    async fn delete_chain_pass(
        &self,
        (base_url, secret): &(String, String),
        mut ids: impl Iterator<Item = String>,
        closed: &mut HashSet<String>,
    ) -> Option<CatError> {
        let mut last_error = None;
        let result = tokio::time::timeout(CLOSE_PASS_TIMEOUT, async {
            let mut pending = JoinSet::new();
            loop {
                while pending.len() < CLOSE_CONCURRENCY {
                    let Some(id) = ids.next() else {
                        break;
                    };
                    let encoded = percent_encode_path_segment(&id);
                    let request = self
                        .http
                        .delete(format!("{base_url}/connections/{encoded}"))
                        .bearer_auth(secret)
                        .timeout(CLOSE_REQUEST_TIMEOUT);
                    pending.spawn(async move { (id, request.send().await) });
                }
                match pending.join_next().await {
                    Some(Ok((id, Ok(response)))) => {
                        let status = response.status();
                        if status.is_success() {
                            closed.insert(id);
                        } else if status != StatusCode::NOT_FOUND {
                            last_error = Some(CatError::Core(format!(
                                "DELETE /connections/{{id}} failed with HTTP {status}"
                            )));
                        }
                    }
                    Some(Ok((_, Err(error)))) => last_error = Some(error.into()),
                    Some(Err(error)) => {
                        last_error = Some(CatError::Core(format!(
                            "chain connection teardown task join error: {error}"
                        )));
                    }
                    None => break,
                }
            }
        })
        .await;
        if result.is_err() {
            return Some(CatError::Core(
                "chain connection teardown pass timed out".into(),
            ));
        }
        last_error
    }
}

impl FrozenChainConnections {
    fn retry_ids(&self, snapshot: &[ActiveConnection]) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut excluded = HashSet::new();
        for connection in snapshot {
            let Some(Some(evidence)) = self.ids.get(&connection.id) else {
                continue;
            };
            if eligible(connection, &self.new_relay)
                && is_old_group_inner(connection, &self.group, &self.old_relay)
                && evidence.matches(connection)
            {
                seen.insert(connection.id.as_str());
            } else {
                excluded.insert(connection.id.as_str());
            }
        }
        seen.difference(&excluded)
            .map(|&id| id.to_owned())
            .collect()
    }
}

fn valid_group(group: &str) -> bool {
    !group.trim().is_empty() && !matches!(group, "." | "..")
}

fn uses_proxy(connection: &ActiveConnection, proxy: &str) -> bool {
    connection.chains.iter().any(|name| name == proxy)
}

fn bypass_proxy(proxy: &str) -> bool {
    ["DIRECT", "REJECT", "REJECT-DROP"]
        .iter()
        .any(|builtin| proxy.trim().eq_ignore_ascii_case(builtin))
}

fn eligible(connection: &ActiveConnection, new_relay: &str) -> bool {
    !connection.id.is_empty()
        && connection.id == connection.id.trim()
        && !matches!(connection.id.as_str(), "." | "..")
        && !connection.conn_type.trim().is_empty()
        && !connection.chains.is_empty()
        && !connection
            .chains
            .iter()
            .any(|name| name == new_relay || bypass_proxy(name))
}

fn is_inner(connection: &ActiveConnection) -> bool {
    connection.conn_type.trim().eq_ignore_ascii_case("Inner")
}

fn is_old_group_inner(connection: &ActiveConnection, group: &str, old_relay: &str) -> bool {
    is_inner(connection) && uses_proxy(connection, group) && uses_proxy(connection, old_relay)
}

fn freeze_ids(
    snapshot: &[ActiveConnection],
    group: &str,
    old_relay: &str,
    new_relay: &str,
    landings: &[ChainLandingEndpoint],
    scope: &ChainRelayTeardownScope,
    exclusive_old: Option<(&str, u16)>,
) -> CatResult<FrozenIds> {
    let in_scope = |node_id: &str| {
        !node_id.trim().is_empty()
            && match scope {
                ChainRelayTeardownScope::AllDependents => true,
                ChainRelayTeardownScope::TargetedLandings(targets) => targets.contains(node_id),
            }
    };
    let all = matches!(scope, ChainRelayTeardownScope::AllDependents);
    let mut selected_names = HashSet::new();
    let mut spared_names = HashSet::new();
    for landing in landings {
        let name = landing.proxy_name.as_str();
        if !name.trim().is_empty() {
            if in_scope(&landing.node_id) {
                selected_names.insert(name);
            } else {
                spared_names.insert(name);
            }
        }
    }
    let endpoints: Vec<_> = landings
        .iter()
        .map(|landing| (landing, EndpointHost::parse(&landing.host)))
        .collect();
    let exclusive_old = exclusive_old
        .filter(|(_, port)| all && *port != 0)
        .and_then(|(host, port)| Some((EndpointHost::parse(host)?, port)));
    let mut candidates = BTreeMap::new();
    for connection in snapshot.iter().filter(|conn| eligible(conn, new_relay)) {
        let middle = is_old_group_inner(connection, group, old_relay);
        let selected = if is_inner(connection) {
            if middle && all {
                true
            } else if let Some(destination) = ConnectionDestination::from_connection(connection) {
                if middle {
                    endpoints
                        .iter()
                        .find(|(landing, host)| {
                            in_scope(&landing.node_id)
                                && landing.port == destination.port
                                && host.as_ref().is_some_and(|host| destination.names(host))
                        })
                        .is_some_and(|(landing, _)| {
                            !endpoints.iter().any(|(other, host)| {
                                other.node_id != landing.node_id
                                    && destination.could_use(other.port, host.as_ref())
                            })
                        })
                } else {
                    !uses_proxy(connection, group)
                        && exclusive_old.as_ref().is_some_and(|(host, port)| {
                            *port == destination.port
                                && destination.names(host)
                                && !endpoints.iter().any(|(landing, host)| {
                                    destination.could_use(landing.port, host.as_ref())
                                })
                        })
                }
            } else {
                false
            }
        } else {
            connection
                .chains
                .iter()
                .any(|name| selected_names.contains(name.as_str()))
                && !connection
                    .chains
                    .iter()
                    .any(|name| spared_names.contains(name.as_str()))
        };
        if selected {
            candidates
                .entry(connection.id.as_str())
                .or_insert(Some((connection, middle)));
            if candidates.len() > MAX_FROZEN_IDS {
                return Err(CatError::Core(
                    "chain teardown exceeds frozen ID limit".into(),
                ));
            }
        }
    }
    for connection in snapshot {
        if let Some(candidate) = candidates.get_mut(connection.id.as_str())
            && candidate.is_some_and(|(original, _)| original != connection)
        {
            *candidate = None;
        }
    }
    Ok(candidates
        .into_iter()
        .filter_map(|(id, candidate)| {
            let (connection, middle) = candidate?;
            let evidence = if middle {
                InnerEvidence::capture(connection)
            } else {
                None
            };
            Some((id.to_owned(), evidence))
        })
        .collect())
}

#[derive(PartialEq, Eq)]
enum EndpointHost {
    Ip(IpAddr),
    Name(String),
}

impl EndpointHost {
    fn parse(raw: &str) -> Option<Self> {
        let host = normalize_endpoint_host(raw);
        if host.is_empty() {
            return None;
        }
        Some(match host.parse::<IpAddr>() {
            Ok(address) => Self::Ip(address.to_canonical()),
            Err(_) => Self::Name(host),
        })
    }
}

struct ConnectionDestination {
    host: Option<EndpointHost>,
    ip: Option<IpAddr>,
    port: u16,
}

impl ConnectionDestination {
    fn from_connection(connection: &ActiveConnection) -> Option<Self> {
        let port = connection.destination_port.trim().parse::<u16>().ok()?;
        if port == 0 {
            return None;
        }
        let host = EndpointHost::parse(&connection.host);
        let ip = match EndpointHost::parse(&connection.destination_ip) {
            Some(EndpointHost::Ip(address)) if !address.is_unspecified() => Some(address),
            _ => None,
        };
        if matches!((&host, ip), (Some(EndpointHost::Ip(host_ip)), Some(ip)) if *host_ip != ip) {
            return None;
        }
        Some(Self { host, ip, port })
    }

    fn names(&self, expected: &EndpointHost) -> bool {
        match &self.host {
            Some(host) => host == expected,
            None => matches!(expected, EndpointHost::Ip(ip) if self.ip == Some(*ip)),
        }
    }

    fn could_use(&self, port: u16, expected: Option<&EndpointHost>) -> bool {
        if port != 0 && port != self.port {
            return false;
        }
        match expected {
            None => true,
            Some(expected) if self.names(expected) => true,
            Some(EndpointHost::Name(_)) => !matches!(self.host, Some(EndpointHost::Name(_))),
            Some(EndpointHost::Ip(address)) => {
                matches!(self.host, Some(EndpointHost::Name(_)))
                    && self.ip.is_none_or(|ip| ip == *address)
            }
        }
    }
}

#[cfg(test)]
mod tests;
