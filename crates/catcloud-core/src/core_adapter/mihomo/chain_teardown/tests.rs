use super::*;
use crate::process_guard::JobGuard;
use serde_json::json;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

const GROUP: &str = "front group";
const OLD: &str = "relay-old";
const NEW: &str = "relay-new";

fn landing(node_id: &str, proxy_name: &str, host: &str, port: u16) -> ChainLandingEndpoint {
    ChainLandingEndpoint {
        node_id: node_id.into(),
        proxy_name: proxy_name.into(),
        host: host.into(),
        port,
    }
}

fn connection(id: &str, kind: &str, chains: &[&str], host: &str, port: u16) -> ActiveConnection {
    ActiveConnection {
        id: id.into(),
        conn_type: kind.into(),
        chains: chains.iter().map(|name| (*name).into()).collect(),
        host: host.into(),
        destination_port: port.to_string(),
        start: "2026-01-01T00:00:00Z".into(),
        ..ActiveConnection::default()
    }
}

fn targeted() -> ChainRelayTeardownScope {
    ChainRelayTeardownScope::TargetedLandings(HashSet::from(["node-a".into()]))
}

fn frozen_names(
    connections: &[ActiveConnection],
    landings: &[ChainLandingEndpoint],
    scope: &ChainRelayTeardownScope,
    exclusive: Option<(&str, u16)>,
) -> Vec<String> {
    freeze_ids(connections, GROUP, OLD, NEW, landings, scope, exclusive)
        .unwrap()
        .into_keys()
        .collect()
}

#[test]
fn all_dependents_include_exclusive_outer_inner_but_never_bypass_or_new() {
    let old_middle = connection("middle", "Inner", &[OLD, GROUP], "a.example", 443);
    let connections = vec![
        old_middle.clone(),
        old_middle,
        connection(
            "outer",
            "Tun",
            &["proxy-a", "business"],
            "site.example",
            443,
        ),
        connection("exclusive", "Inner", &["cloud"], "OLD.EXAMPLE.", 8443),
        connection("direct", "Inner", &[OLD, GROUP, "direct"], "a.example", 443),
        connection("reject", "Inner", &["cloud", "REJECT"], "old.example", 8443),
        connection("new-middle", "Inner", &[OLD, GROUP, NEW], "a.example", 443),
        connection("new-outer", "Tun", &["proxy-a", NEW], "site.example", 443),
        connection("other-group", "Inner", &[OLD, "other"], "a.example", 443),
        connection("no-old", "Inner", &[GROUP], "a.example", 443),
        connection("conflict", "Inner", &[OLD, GROUP], "a.example", 443),
        connection("conflict", "Inner", &[NEW, GROUP], "a.example", 443),
        connection("empty-type", "", &["proxy-a"], "site.example", 443),
    ];
    let landings = [landing("node-a", "proxy-a", "a.example", 443)];
    let scope = ChainRelayTeardownScope::AllDependents;
    assert_eq!(
        frozen_names(&connections, &landings, &scope, Some(("old.example", 8443))),
        ["exclusive", "middle", "outer"],
    );
    assert_eq!(
        frozen_names(&connections, &landings, &scope, None),
        ["middle", "outer"],
    );
}

#[test]
fn targeted_endpoints_fail_closed_on_shared_address_or_dns_ambiguity() {
    let mut resolved = connection("middle", "Inner", &[OLD, GROUP], "A.EXAMPLE.", 443);
    resolved.destination_ip = "192.0.2.7".into();
    let mut ip_only = resolved.clone();
    ip_only.host.clear();
    let scoped_connections = [resolved, ip_only];
    let unique_names = [
        landing("node-a", "proxy-a", "a.example", 443),
        landing("node-b", "proxy-b", "b.example", 443),
    ];
    assert_eq!(
        frozen_names(&scoped_connections[..1], &unique_names, &targeted(), None),
        ["middle"],
    );
    for ambiguous_peer in [
        landing("node-b", "proxy-b", "A.EXAMPLE.", 443),
        landing("node-b", "proxy-b", "192.0.2.7", 443),
    ] {
        assert!(
            frozen_names(
                &scoped_connections[..1],
                &[unique_names[0].clone(), ambiguous_peer],
                &targeted(),
                None,
            )
            .is_empty()
        );
    }
    let literal = landing("node-a", "proxy-a", "192.0.2.7", 443);
    assert!(
        frozen_names(
            &scoped_connections[1..],
            &[literal.clone(), unique_names[1].clone()],
            &targeted(),
            None,
        )
        .is_empty()
    );
    assert_eq!(
        frozen_names(&scoped_connections[1..], &[literal], &targeted(), None),
        ["middle"],
    );
    let mut ipv6 = connection("v6", "Inner", &[OLD, GROUP], "", 8443);
    ipv6.destination_ip = "2001:db8::1".into();
    assert_eq!(
        frozen_names(
            &[ipv6],
            &[landing("node-a", "proxy-a", "[2001:0DB8:0:0::1]", 8443)],
            &targeted(),
            None,
        ),
        ["v6"],
    );
}

#[test]
fn an_oversized_frozen_batch_is_rejected() {
    let connections: Vec<_> = (0..=MAX_FROZEN_IDS)
        .map(|index| {
            connection(
                &format!("old-{index}"),
                "Inner",
                &[OLD, GROUP],
                "a.example",
                443,
            )
        })
        .collect();
    assert!(
        freeze_ids(
            &connections,
            GROUP,
            OLD,
            NEW,
            &[],
            &ChainRelayTeardownScope::AllDependents,
            None,
        )
        .is_err()
    );
}

struct MockController {
    adapter: MihomoAdapter,
    requests: Arc<Mutex<Vec<String>>>,
    server: JoinHandle<()>,
}

impl Drop for MockController {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn mock_controller(
    mut respond: impl FnMut(&str) -> (u16, String) + Send + 'static,
) -> MockController {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&requests);
    let server = tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let mut socket = BufReader::new(socket);
            let mut request = String::new();
            if socket.read_line(&mut request).await.unwrap() == 0 {
                continue;
            }
            let request = request.trim_end().strip_suffix(" HTTP/1.1").unwrap();
            let mut authorized = false;
            loop {
                let mut header = String::new();
                if socket.read_line(&mut header).await.unwrap() == 0 || header == "\r\n" {
                    break;
                }
                authorized |= header
                    .trim_end()
                    .eq_ignore_ascii_case("authorization: Bearer mock-secret");
            }
            assert!(authorized);
            recorded.lock().unwrap().push(request.to_owned());
            let (status, body) = respond(request);
            let response = format!(
                "HTTP/1.1 {status} Mock\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len(),
            );
            let _ = socket.get_mut().write_all(response.as_bytes()).await;
        }
    });
    let adapter = MihomoAdapter::with_controller_endpoint(
        Arc::new(JobGuard::new().unwrap()),
        "127.0.0.1",
        port,
        "mock-secret",
    )
    .unwrap();
    MockController {
        adapter,
        requests,
        server,
    }
}

#[tokio::test]
async fn live_selector_readback_distinguishes_match_mismatch_missing_and_http_failure() {
    let mut responses = [
        (200, json!({ "now": NEW }).to_string()),
        (200, json!({ "now": format!(" {NEW} ") }).to_string()),
        (200, json!({ "now": OLD }).to_string()),
        (200, json!({ "now": null }).to_string()),
        (404, String::new()),
        (503, String::new()),
    ]
    .into_iter();
    let mock = mock_controller(move |request| {
        assert_eq!(request, "GET /proxies/front%20group");
        responses.next().unwrap()
    })
    .await;
    assert!(
        mock.adapter
            .verify_group_selection(GROUP, NEW)
            .await
            .unwrap()
    );
    for _ in 0..4 {
        assert!(
            !mock
                .adapter
                .verify_group_selection(GROUP, NEW)
                .await
                .unwrap()
        );
    }
    assert!(
        mock.adapter
            .verify_group_selection(GROUP, NEW)
            .await
            .is_err()
    );
    assert_eq!(mock.requests.lock().unwrap().len(), 6);
}

fn connection_response(connections: &[ActiveConnection]) -> String {
    let entries: Vec<_> = connections
        .iter()
        .map(|connection| {
            json!({
                "id": connection.id,
                "start": connection.start,
                "chains": connection.chains,
                "metadata": {
                    "type": connection.conn_type,
                    "host": connection.host,
                    "destinationPort": connection.destination_port,
                    "destinationIP": connection.destination_ip,
                }
            })
        })
        .collect();
    json!({ "connections": entries }).to_string()
}

#[tokio::test]
async fn targeted_teardown_limits_delete_and_follow_up_to_proved_frozen_ids() {
    let old_middle = connection("middle-a", "Inner", &[OLD, GROUP], "a.example", 443);
    let healthy_middle = connection("middle-b", "Inner", &[OLD, GROUP], "b.example", 443);
    let a_new_path = connection("new-path", "Inner", &[OLD, GROUP, NEW], "a.example", 443);
    let missing_start = ActiveConnection {
        start: String::new(),
        ..connection("no-start", "Inner", &[OLD, GROUP], "a.example", 443)
    };
    let reused = ActiveConnection {
        id: "reused".into(),
        ..old_middle.clone()
    };
    let first = connection_response(&[
        old_middle.clone(),
        healthy_middle.clone(),
        a_new_path,
        missing_start.clone(),
        reused.clone(),
        connection("outer-a", "Tun", &["proxy-a", "app"], "site.example", 443),
        connection("outer-b", "Tun", &["proxy-b", "app"], "site.example", 443),
        connection(
            "outer-mixed",
            "Tun",
            &["proxy-a", "proxy-b"],
            "site.example",
            443,
        ),
        connection("old-cloud", "Inner", &["cloud"], "old.example", 8443),
    ]);
    let follow_up = connection_response(&[
        old_middle,
        healthy_middle,
        missing_start,
        ActiveConnection {
            start: "2026-01-01T00:00:01Z".into(),
            ..reused
        },
        connection("later", "Inner", &[OLD, GROUP], "a.example", 443),
    ]);
    let mut snapshots = [first, follow_up].into_iter();
    let mock = mock_controller(move |request| match request {
        "GET /connections" => (200, snapshots.next().unwrap()),
        "GET /proxies/front%20group" => (200, json!({ "now": NEW }).to_string()),
        _ if request.starts_with("DELETE /connections/") => (204, String::new()),
        _ => (404, String::new()),
    })
    .await;
    assert!(
        mock.adapter
            .freeze_chain_connections(GROUP, " ", NEW, &[], &targeted(), None)
            .await
            .is_err()
    );
    let frozen = mock
        .adapter
        .freeze_chain_connections(
            GROUP,
            OLD,
            NEW,
            &[
                landing("node-a", "proxy-a", "a.example", 443),
                landing("node-b", "proxy-b", "b.example", 443),
            ],
            &targeted(),
            Some(("old.example", 8443)),
        )
        .await
        .unwrap();
    assert!(
        mock.adapter
            .verify_group_selection(GROUP, NEW)
            .await
            .unwrap()
    );
    assert_eq!(
        mock.adapter
            .close_frozen_chain_connections(frozen)
            .await
            .unwrap(),
        4
    );
    let requests = mock.requests.lock().unwrap();
    assert_eq!(
        &requests[..2],
        ["GET /connections", "GET /proxies/front%20group"]
    );
    let follow = requests
        .iter()
        .rposition(|request| request == "GET /connections")
        .unwrap();
    assert_eq!(follow, 6);
    let mut initial_deletes: Vec<_> = requests[2..follow].iter().map(String::as_str).collect();
    initial_deletes.sort_unstable();
    assert_eq!(
        initial_deletes,
        [
            "DELETE /connections/middle-a",
            "DELETE /connections/no-start",
            "DELETE /connections/outer-a",
            "DELETE /connections/reused",
        ],
    );
    assert_eq!(&requests[follow + 1..], ["DELETE /connections/middle-a"]);
}
