//! Lightweight Tokio HTTP/1.1 & WebSocket filtering proxy for the protected Mihomo controller.
//!
//! Clients communicate with `127.0.0.1:<client_port>` using a client-scoped bearer secret
//! (atomically rotatable on `ReloadCore`). The proxy enforces strict method/path whitelisting,
//! JSON body inspection on `PATCH /configs`, and secret translation to the service-private
//! internal Mihomo controller (`127.0.0.1:<internal_port>`).
//!
//! Also provides zero-dependency loopback HTTP helpers (`internal_patch_disable_tun` and
//! `internal_put_reload_config`) used exclusively by the service itself.

use crate::protocol::constant_time_secret_eq;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{RwLock, Semaphore, watch};
use tokio::task::JoinHandle;

const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_PATCH_CONFIGS_BODY_BYTES: usize = 16 * 1024;
const MAX_GENERIC_BODY_BYTES: usize = 1024 * 1024;
const MAX_CONCURRENT_PROXY_CONNS: usize = 64;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);
/// Bounded loopback upstream connect timeout (`600ms`).
/// A listening loopback controller connects in `<1ms`, whereas an unready port on Windows
/// otherwise stalls `TcpStream::connect` for ~2.0s per SYN retry cycle.
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_millis(600);

/// Optional lock-free liveness predicate returning `false` once the managed core process exits.
pub type CoreLivenessProbe = Arc<dyn Fn() -> bool + Send + Sync>;

/// Running handle for the client-facing filtered HTTP/WS controller proxy.
pub struct FilteredProxyHandle {
    pub listen_addr: SocketAddr,
    client_secret: Arc<RwLock<String>>,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl FilteredProxyHandle {
    /// Bind `127.0.0.1:<client_port>` and start forwarding authorized allowlisted requests
    /// to `127.0.0.1:<internal_port>`.
    pub async fn start(
        client_port: u16,
        internal_port: u16,
        client_secret: String,
        internal_secret: String,
    ) -> Result<Self, String> {
        Self::start_with_liveness(client_port, internal_port, client_secret, internal_secret, None)
            .await
    }

    /// Bind `127.0.0.1:<client_port>` with an optional core-liveness probe so requests return
    /// an immediate, distinguishable `503` if the managed Mihomo process has already exited.
    pub async fn start_with_liveness(
        client_port: u16,
        internal_port: u16,
        client_secret: String,
        internal_secret: String,
        core_alive: Option<CoreLivenessProbe>,
    ) -> Result<Self, String> {
        let bind_addr = SocketAddr::from(([127, 0, 0, 1], client_port));
        let listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|e| format!("failed to bind filtered proxy on {bind_addr}: {e}"))?;
        let listen_addr = listener
            .local_addr()
            .map_err(|e| format!("failed to read proxy local_addr: {e}"))?;

        let secret_lock = Arc::new(RwLock::new(client_secret));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let state = Arc::new(ProxySharedState {
            internal_addr: SocketAddr::from(([127, 0, 0, 1], internal_port)),
            client_secret: Arc::clone(&secret_lock),
            internal_secret,
            conn_limit: Arc::new(Semaphore::new(MAX_CONCURRENT_PROXY_CONNS)),
            core_alive,
        });

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((stream, _peer)) = accepted else {
                            continue;
                        };
                        let Ok(permit) = Arc::clone(&state.conn_limit).try_acquire_owned() else {
                            let mut s = stream;
                            let _ = write_simple_http_error(&mut s, 503, "Service Unavailable", "Too many concurrent connections").await;
                            continue;
                        };
                        let shared = Arc::clone(&state);
                        tokio::spawn(async move {
                            let _permit = permit;
                            handle_proxy_connection(stream, shared).await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            listen_addr,
            client_secret: secret_lock,
            shutdown_tx,
            task,
        })
    }

    /// Atomically rotate the client-facing controller bearer secret (used by `ReloadCore`).
    pub async fn rotate_client_secret(&self, next_secret: String) {
        let mut guard = self.client_secret.write().await;
        *guard = next_secret;
    }

    /// Gracefully stop the proxy accept loop within the default short budget (`150ms`).
    pub async fn shutdown(self) {
        self.shutdown_with_timeout(Duration::from_millis(150)).await;
    }

    /// Gracefully stop the proxy accept loop within `timeout` before aborting.
    pub async fn shutdown_with_timeout(self, timeout: Duration) {
        let _ = self.shutdown_tx.send(true);
        let abort_handle = self.task.abort_handle();
        if tokio::time::timeout(timeout, self.task).await.is_err() {
            abort_handle.abort();
        }
    }
}

struct ProxySharedState {
    internal_addr: SocketAddr,
    client_secret: Arc<RwLock<String>>,
    internal_secret: String,
    conn_limit: Arc<Semaphore>,
    core_alive: Option<CoreLivenessProbe>,
}

/// Decision returned by the HTTP method/path allowlist policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoutePolicy {
    AllowForward,
    AllowPatchConfigs,
    Forbidden,
}

/// Evaluate whether `(method, path)` is permitted by the controller proxy allowlist.
pub fn evaluate_route_policy(method: &str, path: &str) -> RoutePolicy {
    if !is_safe_request_path(path) {
        return RoutePolicy::Forbidden;
    }

    match method {
        "GET" => {
            if matches!(
                path,
                "/version"
                    | "/configs"
                    | "/connections"
                    | "/proxies"
                    | "/rules"
                    | "/traffic"
                    | "/memory"
                    | "/logs"
            ) {
                return RoutePolicy::AllowForward;
            }
            if let Some(rest) = path.strip_prefix("/proxies/") {
                if !rest.is_empty() {
                    return RoutePolicy::AllowForward;
                }
            }
            if let Some(rest) = path.strip_prefix("/group/") {
                if let Some(group_name) = rest.strip_suffix("/delay") {
                    if !group_name.is_empty() && !group_name.contains('/') {
                        return RoutePolicy::AllowForward;
                    }
                }
            }
            RoutePolicy::Forbidden
        }
        "PUT" => {
            if let Some(rest) = path.strip_prefix("/proxies/") {
                if !rest.is_empty() && !rest.contains('/') {
                    return RoutePolicy::AllowForward;
                }
            }
            RoutePolicy::Forbidden
        }
        "DELETE" => {
            if path == "/connections" {
                return RoutePolicy::AllowForward;
            }
            if let Some(rest) = path.strip_prefix("/connections/") {
                if !rest.is_empty() && !rest.contains('/') {
                    return RoutePolicy::AllowForward;
                }
            }
            RoutePolicy::Forbidden
        }
        "PATCH" => {
            if path == "/configs" {
                return RoutePolicy::AllowPatchConfigs;
            }
            RoutePolicy::Forbidden
        }
        _ => RoutePolicy::Forbidden,
    }
}

/// Validate that an HTTP request path starts with `/`, contains no `//`, `#`, control characters,
/// backslashes, or dot-segment traversal (`..`, `%2e`, `%2f`, `%5c`).
pub fn is_safe_request_path(path: &str) -> bool {
    if !path.starts_with('/')
        || path.contains("//")
        || path.contains('\\')
        || path.contains('\0')
        || path.contains('#')
    {
        return false;
    }
    if path.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    if lower.contains("%2e") || lower.contains("%2f") || lower.contains("%5c") {
        return false;
    }
    for seg in path.split('/') {
        if seg == ".." || seg == "." {
            return false;
        }
    }
    true
}

/// Strictly validate and canonically re-encode a `PATCH /configs` JSON payload.
///
/// Only top-level keys `mode` (string), `log-level` (string), and `tun` (`{"enable": false}`)
/// are permitted. Re-encoding from a freshly constructed `serde_json::Map` eliminates Rust/Go
/// duplicate-key JSON parser differentials (e.g. `{"tun":{"device":"evil"},"tun":{"enable":false}}`).
pub fn validate_patch_configs_body(body: &[u8]) -> Result<Vec<u8>, String> {
    if body.is_empty() || body.len() > MAX_PATCH_CONFIGS_BODY_BYTES {
        return Err("PATCH /configs body must be non-empty and <= 16 KiB".to_string());
    }
    let parsed: serde_json::Value =
        serde_json::from_slice(body).map_err(|e| format!("invalid JSON body: {e}"))?;
    let Some(obj) = parsed.as_object() else {
        return Err("PATCH /configs body must be a JSON object".to_string());
    };
    if obj.is_empty() {
        return Err("PATCH /configs object must not be empty".to_string());
    }

    let mut sanitized = serde_json::Map::new();
    for (key, val) in obj {
        match key.as_str() {
            "mode" | "log-level" => {
                let Some(s) = val.as_str() else {
                    return Err(format!("`{key}` must be a JSON string"));
                };
                sanitized.insert(key.clone(), serde_json::Value::String(s.to_string()));
            }
            "tun" => {
                let Some(tun_obj) = val.as_object() else {
                    return Err("`tun` must be a JSON object".to_string());
                };
                if tun_obj.len() != 1 {
                    return Err("`tun` patch only permits {\"enable\": false}".to_string());
                }
                match tun_obj.get("enable") {
                    Some(serde_json::Value::Bool(false)) => {
                        let mut clean_tun = serde_json::Map::new();
                        clean_tun.insert("enable".to_string(), serde_json::Value::Bool(false));
                        sanitized.insert("tun".to_string(), serde_json::Value::Object(clean_tun));
                    }
                    _ => {
                        return Err(
                            "`tun` patch only permits disabling TUN via {\"enable\": false}"
                                .to_string(),
                        );
                    }
                }
            }
            other => {
                return Err(format!("PATCH /configs key `{other}` is forbidden"));
            }
        }
    }

    serde_json::to_vec(&serde_json::Value::Object(sanitized))
        .map_err(|e| format!("failed to re-encode sanitized PATCH /configs body: {e}"))
}

/// Rewrite the query string so any `token=` parameter is replaced with `internal_secret`.
pub fn rewrite_query_token(raw_query: Option<&str>, internal_secret: &str) -> Option<String> {
    let query = raw_query?;
    if query.is_empty() {
        return None;
    }
    let mut pairs: Vec<String> = Vec::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, _) = pair.split_once('=').unwrap_or((pair, ""));
        if k.eq_ignore_ascii_case("token") {
            pairs.push(format!("token={}", percent_encode_token(internal_secret)));
        } else {
            pairs.push(pair.to_string());
        }
    }
    if pairs.is_empty() {
        None
    } else {
        Some(pairs.join("&"))
    }
}

fn percent_encode_token(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn extract_query_token(raw_query: Option<&str>) -> Option<String> {
    let query = raw_query?;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k.eq_ignore_ascii_case("token") {
                return Some(percent_decode_simple(v));
            }
        }
    }
    None
}

fn percent_decode_simple(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

const WS_ALLOWED_PATHS: &[&str] = &["/traffic", "/memory", "/logs", "/connections"];

fn is_valid_websocket_key(val: &str) -> bool {
    val.len() == 24
        && val.ends_with("==")
        && val[..22]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

fn is_sec_websocket_header(name: &str) -> bool {
    name.as_bytes()
        .get(..14)
        .map(|prefix| prefix.eq_ignore_ascii_case(b"sec-websocket-"))
        .unwrap_or(false)
}

struct ParsedHttpHead {
    method: String,
    path: String,
    raw_query: Option<String>,
    version: String,
    headers: Vec<(String, String)>,
    content_length: Option<usize>,
    has_transfer_encoding: bool,
    is_websocket_upgrade: bool,
    auth_bearer_token: Option<String>,
}

async fn read_http_request_head(
    reader: &mut BufReader<TcpStream>,
) -> Result<ParsedHttpHead, (u16, &'static str, &'static str)> {
    let mut total_bytes = 0usize;
    let mut req_line = String::new();
    let read_res = tokio::time::timeout(HEADER_READ_TIMEOUT, reader.read_line(&mut req_line)).await;
    match read_res {
        Ok(Ok(0)) => return Err((400, "Bad Request", "Empty request")),
        Ok(Ok(n)) => total_bytes += n,
        Ok(Err(_)) | Err(_) => return Err((400, "Bad Request", "Failed to read request line")),
    }
    if total_bytes > MAX_HTTP_HEADER_BYTES {
        return Err((431, "Request Header Fields Too Large", "Request line too large"));
    }

    let trimmed_line = req_line.trim_end_matches(['\r', '\n']);
    let mut parts = trimmed_line.split_whitespace();
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err((400, "Bad Request", "Malformed HTTP request line"));
    };
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return Err((505, "HTTP Version Not Supported", "Unsupported HTTP version"));
    }

    let (path, raw_query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (target.to_string(), None),
    };
    if let Some(ref q) = raw_query {
        if q.bytes()
            .any(|b| (b < 0x20 && b != b'\t') || b == 0x7F || b == b'#')
        {
            return Err((400, "Bad Request", "Invalid characters in query string"));
        }
    }

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut has_transfer_encoding = false;
    let mut upgrade_ws = false;
    let mut connection_upgrade = false;
    let mut sec_websocket_key: Option<String> = None;
    let mut auth_bearer_token: Option<String> = None;

    loop {
        let mut line = String::new();
        let r = tokio::time::timeout(HEADER_READ_TIMEOUT, reader.read_line(&mut line)).await;
        match r {
            Ok(Ok(0)) => return Err((400, "Bad Request", "Unexpected EOF in headers")),
            Ok(Ok(n)) => {
                total_bytes += n;
                if total_bytes > MAX_HTTP_HEADER_BYTES {
                    return Err((431, "Request Header Fields Too Large", "Headers exceed 16 KiB"));
                }
            }
            Ok(Err(_)) | Err(_) => return Err((400, "Bad Request", "Timed out reading headers")),
        }

        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        let Some((name, value)) = trimmed.split_once(':') else {
            return Err((400, "Bad Request", "Malformed HTTP header"));
        };
        let name_t = name.trim();
        let val_t = value.trim();
        if name_t.is_empty() || name_t.bytes().any(|b| b <= 0x20 || b >= 0x7F) {
            return Err((400, "Bad Request", "Invalid HTTP header name"));
        }
        if value
            .bytes()
            .any(|b| (b < 0x20 && b != b'\t') || b == 0x7F)
        {
            return Err((400, "Bad Request", "Invalid HTTP header value"));
        }

        if name_t.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err((400, "Bad Request", "Duplicate Content-Length header"));
            }
            let Ok(cl) = val_t.parse::<usize>() else {
                return Err((400, "Bad Request", "Invalid Content-Length header"));
            };
            content_length = Some(cl);
        } else if name_t.eq_ignore_ascii_case("transfer-encoding") {
            has_transfer_encoding = true;
        } else if name_t.eq_ignore_ascii_case("authorization") {
            if auth_bearer_token.is_some() {
                return Err((400, "Bad Request", "Duplicate Authorization header"));
            }
            if let Some(bearer) = strip_bearer_prefix(val_t) {
                auth_bearer_token = Some(bearer.to_string());
            } else {
                // Non-Bearer authorization scheme cannot authenticate.
                auth_bearer_token = Some(String::new());
            }
        } else if name_t.eq_ignore_ascii_case("upgrade") {
            if val_t.eq_ignore_ascii_case("websocket") {
                upgrade_ws = true;
            }
        } else if name_t.eq_ignore_ascii_case("connection") {
            if val_t
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
            {
                connection_upgrade = true;
            }
        } else if name_t.eq_ignore_ascii_case("sec-websocket-key") {
            if sec_websocket_key.is_some() {
                return Err((400, "Bad Request", "Duplicate Sec-WebSocket-Key header"));
            }
            sec_websocket_key = Some(val_t.to_string());
        }

        headers.push((name_t.to_string(), val_t.to_string()));
    }

    // Reject HTTP request smuggling combinations.
    if has_transfer_encoding && content_length.is_some() {
        return Err((
            400,
            "Bad Request",
            "Ambiguous Transfer-Encoding and Content-Length",
        ));
    }

    // Strictly restrict WebSocket upgrades to GET on the 4 streaming WS endpoints with zero body
    // and a valid RFC 6455 Sec-WebSocket-Key header.
    let is_websocket_upgrade = method == "GET"
        && WS_ALLOWED_PATHS.contains(&path.as_str())
        && upgrade_ws
        && connection_upgrade
        && !has_transfer_encoding
        && content_length.unwrap_or(0) == 0
        && sec_websocket_key
            .as_deref()
            .map(is_valid_websocket_key)
            .unwrap_or(false);

    Ok(ParsedHttpHead {
        method: method.to_string(),
        path,
        raw_query,
        version: version.to_string(),
        headers,
        content_length,
        has_transfer_encoding,
        is_websocket_upgrade,
        auth_bearer_token,
    })
}

fn strip_bearer_prefix(val: &str) -> Option<&str> {
    if val.len() < 7 {
        return None;
    }
    let (head, tail) = val.split_at(7);
    if head.eq_ignore_ascii_case("bearer ") {
        Some(tail.trim())
    } else {
        None
    }
}

struct UpstreamResponseHead {
    status: u16,
    raw_bytes: Vec<u8>,
    content_length: Option<usize>,
    has_transfer_encoding: bool,
}

async fn read_upstream_response_head(
    reader: &mut BufReader<TcpStream>,
) -> Result<UpstreamResponseHead, ()> {
    tokio::time::timeout(HEADER_READ_TIMEOUT, async move {
        let mut raw_bytes = Vec::with_capacity(512);
        let mut head_end: Option<usize> = None;

        while head_end.is_none() {
            let chunk = reader.fill_buf().await.map_err(|_| ())?;
            if chunk.is_empty() {
                return Err(());
            }
            let remaining_cap = MAX_HTTP_HEADER_BYTES.saturating_sub(raw_bytes.len());
            if remaining_cap == 0 {
                return Err(());
            }
            let prev_len = raw_bytes.len();
            let take_len = chunk.len().min(remaining_cap);
            raw_bytes.extend_from_slice(&chunk[..take_len]);

            let search_from = prev_len.saturating_sub(3);
            let hay = &raw_bytes[search_from..];
            let found_crlf = hay
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .map(|p| search_from + p + 4);
            let found_lf = hay
                .windows(2)
                .position(|w| w == b"\n\n")
                .map(|p| search_from + p + 2);
            let terminator_end = match (found_crlf, found_lf) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            };

            if let Some(end) = terminator_end {
                let consumed_from_chunk = end - prev_len;
                raw_bytes.truncate(end);
                reader.consume(consumed_from_chunk);
                head_end = Some(end);
            } else {
                reader.consume(take_len);
                if raw_bytes.len() >= MAX_HTTP_HEADER_BYTES {
                    return Err(());
                }
            }
        }

        let head_str = std::str::from_utf8(&raw_bytes).map_err(|_| ())?;
        let mut lines = head_str.split('\n');
        let first_line = lines.next().ok_or(())?.trim_end_matches('\r');
        let mut parts = first_line.split_whitespace();
        let http_ver = parts.next().ok_or(())?;
        let code_str = parts.next().ok_or(())?;
        if !http_ver.starts_with("HTTP/1.") {
            return Err(());
        }
        let status: u16 = code_str.parse().map_err(|_| ())?;

        let mut content_length: Option<usize> = None;
        let mut has_transfer_encoding = false;
        for line in lines {
            let trimmed = line.trim_end_matches('\r');
            if trimmed.is_empty() {
                break;
            }
            if let Some((name, value)) = trimmed.split_once(':') {
                let name_t = name.trim();
                let val_t = value.trim();
                if name_t.eq_ignore_ascii_case("content-length") {
                    if let Ok(cl) = val_t.parse::<usize>() {
                        content_length = Some(cl);
                    }
                } else if name_t.eq_ignore_ascii_case("transfer-encoding") {
                    has_transfer_encoding = true;
                }
            }
        }

        Ok(UpstreamResponseHead {
            status,
            raw_bytes,
            content_length,
            has_transfer_encoding,
        })
    })
    .await
    .map_err(|_| ())?
}

async fn handle_proxy_connection(stream: TcpStream, state: Arc<ProxySharedState>) {
    let mut reader = BufReader::with_capacity(8192, stream);

    let head = match read_http_request_head(&mut reader).await {
        Ok(h) => h,
        Err((status, reason, msg)) => {
            let mut raw = reader.into_inner();
            let _ = write_simple_http_error(&mut raw, status, reason, msg).await;
            return;
        }
    };

    // 1. Authenticate client bearer token (header or query `?token=`) in constant time.
    let query_tok = extract_query_token(head.raw_query.as_deref());
    let supplied_token = match (&head.auth_bearer_token, &query_tok) {
        (Some(h), Some(q)) => {
            if !constant_time_secret_eq(h, q) {
                let mut raw = reader.into_inner();
                let _ = write_simple_http_error(&mut raw, 401, "Unauthorized", "Unauthorized").await;
                return;
            }
            Some(h.as_str())
        }
        (Some(h), None) => Some(h.as_str()),
        (None, Some(q)) => Some(q.as_str()),
        (None, None) => None,
    };

    let expected_secret = state.client_secret.read().await.clone();
    let authed = supplied_token
        .map(|tok| constant_time_secret_eq(tok, &expected_secret))
        .unwrap_or(false);
    if !authed {
        let mut raw = reader.into_inner();
        let _ = write_simple_http_error(&mut raw, 401, "Unauthorized", "Unauthorized").await;
        return;
    }

    // 2. Enforce strict method/path whitelist.
    let policy = evaluate_route_policy(&head.method, &head.path);
    if policy == RoutePolicy::Forbidden {
        let mut raw = reader.into_inner();
        let _ = write_simple_http_error(
            &mut raw,
            403,
            "Forbidden",
            "Blocked by CatCloud helper service controller filter",
        )
        .await;
        return;
    }

    // 3. Read, inspect, and (for PATCH /configs) canonically re-encode request body.
    let body_bytes: Vec<u8> = match policy {
        RoutePolicy::AllowPatchConfigs => {
            if head.has_transfer_encoding {
                let mut raw = reader.into_inner();
                let _ = write_simple_http_error(
                    &mut raw,
                    403,
                    "Forbidden",
                    "Chunked encoding is not allowed for PATCH /configs",
                )
                .await;
                return;
            }
            let Some(cl) = head.content_length else {
                let mut raw = reader.into_inner();
                let _ = write_simple_http_error(
                    &mut raw,
                    400,
                    "Bad Request",
                    "PATCH /configs requires Content-Length",
                )
                .await;
                return;
            };
            if cl > MAX_PATCH_CONFIGS_BODY_BYTES {
                let mut raw = reader.into_inner();
                let _ = write_simple_http_error(
                    &mut raw,
                    413,
                    "Payload Too Large",
                    "PATCH /configs payload exceeds 16 KiB limit",
                )
                .await;
                return;
            }
            let mut body = vec![0u8; cl];
            if tokio::time::timeout(HEADER_READ_TIMEOUT, reader.read_exact(&mut body))
                .await
                .map_or(true, |r| r.is_err())
            {
                let mut raw = reader.into_inner();
                let _ = write_simple_http_error(
                    &mut raw,
                    400,
                    "Bad Request",
                    "Incomplete PATCH /configs body",
                )
                .await;
                return;
            }
            match validate_patch_configs_body(&body) {
                Ok(sanitized) => sanitized,
                Err(reason) => {
                    let mut raw = reader.into_inner();
                    let _ = write_simple_http_error(&mut raw, 403, "Forbidden", &reason).await;
                    return;
                }
            }
        }
        RoutePolicy::AllowForward => {
            if head.has_transfer_encoding {
                let mut raw = reader.into_inner();
                let _ = write_simple_http_error(
                    &mut raw,
                    400,
                    "Bad Request",
                    "Chunked request bodies are not supported by controller filter",
                )
                .await;
                return;
            }
            if let Some(cl) = head.content_length {
                if cl > MAX_GENERIC_BODY_BYTES {
                    let mut raw = reader.into_inner();
                    let _ = write_simple_http_error(
                        &mut raw,
                        413,
                        "Payload Too Large",
                        "Request body exceeds 1 MiB limit",
                    )
                    .await;
                    return;
                }
                let mut body = vec![0u8; cl];
                if cl > 0
                    && tokio::time::timeout(HEADER_READ_TIMEOUT, reader.read_exact(&mut body))
                        .await
                        .map_or(true, |r| r.is_err())
                {
                    let mut raw = reader.into_inner();
                    let _ =
                        write_simple_http_error(&mut raw, 400, "Bad Request", "Incomplete body")
                            .await;
                    return;
                }
                body
            } else {
                Vec::new()
            }
        }
        RoutePolicy::Forbidden => unreachable!(),
    };

    // Preserve any already-buffered bytes ONLY for verified 101 WebSocket upgrades.
    let buffered_tail = reader.buffer().to_vec();
    let mut client = reader.into_inner();

    // 4. Connect to the service-private internal Mihomo controller.
    // Fast-fail with 503 if the managed core process has already exited so callers never
    // stall on Windows loopback SYN retries against a dead internal port.
    if state.core_alive.as_ref().is_some_and(|alive| !alive()) {
        let _ = write_simple_http_error(
            &mut client,
            503,
            "Service Unavailable",
            "Managed core process has exited",
        )
        .await;
        return;
    }

    let Ok(Ok(mut upstream)) = tokio::time::timeout(
        UPSTREAM_CONNECT_TIMEOUT,
        TcpStream::connect(state.internal_addr),
    )
    .await
    else {
        let (status, reason, msg) = if state.core_alive.as_ref().is_some_and(|alive| !alive()) {
            (503, "Service Unavailable", "Managed core process has exited")
        } else {
            (502, "Bad Gateway", "Internal core controller is unavailable")
        };
        let _ = write_simple_http_error(&mut client, status, reason, msg).await;
        return;
    };

    // 5. Rebuild request head with internal secret, canonical Content-Length, and strict Upgrade/Connection rules.
    let rewritten_query = rewrite_query_token(head.raw_query.as_deref(), &state.internal_secret);
    let upstream_target = match rewritten_query {
        Some(q) => format!("{}?{}", head.path, q),
        None => head.path.clone(),
    };

    let mut req_buf = String::with_capacity(512);
    req_buf.push_str(&format!(
        "{} {} {}\r\n",
        head.method, upstream_target, head.version
    ));
    req_buf.push_str(&format!("Host: {}\r\n", state.internal_addr));
    req_buf.push_str(&format!(
        "Authorization: Bearer {}\r\n",
        state.internal_secret
    ));

    for (name, val) in &head.headers {
        if name.eq_ignore_ascii_case("host")
            || name.eq_ignore_ascii_case("authorization")
            || name.eq_ignore_ascii_case("proxy-connection")
            || name.eq_ignore_ascii_case("keep-alive")
            || name.eq_ignore_ascii_case("connection")
            || name.eq_ignore_ascii_case("upgrade")
            || name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("transfer-encoding")
        {
            continue;
        }
        if !head.is_websocket_upgrade && is_sec_websocket_header(name) {
            continue;
        }
        req_buf.push_str(&format!("{name}: {val}\r\n"));
    }

    if head.is_websocket_upgrade {
        req_buf.push_str("Connection: Upgrade\r\nUpgrade: websocket\r\n");
    } else {
        if policy == RoutePolicy::AllowPatchConfigs
            || !body_bytes.is_empty()
            || head.content_length.is_some()
        {
            req_buf.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
        }
        req_buf.push_str("Connection: close\r\n");
    }
    req_buf.push_str("\r\n");

    if upstream.write_all(req_buf.as_bytes()).await.is_err() {
        let _ = write_simple_http_error(&mut client, 502, "Bad Gateway", "Upstream write failed")
            .await;
        return;
    }
    if !body_bytes.is_empty() && upstream.write_all(&body_bytes).await.is_err() {
        let _ = write_simple_http_error(
            &mut client,
            502,
            "Bad Gateway",
            "Upstream body write failed",
        )
        .await;
        return;
    }
    let _ = upstream.flush().await;

    if head.is_websocket_upgrade {
        // Bounded read of upstream response head (<= 16 KiB + 5s timeout) BEFORE forwarding
        // any client tail bytes or entering bidirectional tunneling.
        let mut up_reader = BufReader::with_capacity(8192, upstream);
        let Ok(up_head) = read_upstream_response_head(&mut up_reader).await else {
            let _ = write_simple_http_error(
                &mut client,
                502,
                "Bad Gateway",
                "Invalid or timed out upstream WebSocket handshake response",
            )
            .await;
            return;
        };

        if client.write_all(&up_head.raw_bytes).await.is_err() {
            return;
        }
        let up_buffered = up_reader.buffer().to_vec();
        let mut upstream = up_reader.into_inner();
        if !up_buffered.is_empty() && client.write_all(&up_buffered).await.is_err() {
            return;
        }
        let _ = client.flush().await;

        if up_head.status == 101 {
            if !buffered_tail.is_empty() && upstream.write_all(&buffered_tail).await.is_err() {
                return;
            }
            let _ = upstream.flush().await;
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        } else {
            // Non-101 handshake refusal: NEVER forward `buffered_tail` and NEVER enter
            // `copy_bidirectional`. Drain remaining one-way upstream body (bounded by timeout)
            // then shut down immediately.
            let no_body = up_head.status == 204
                || up_head.status == 304
                || (100..200).contains(&up_head.status);
            if !no_body {
                if let (Some(cl), false) = (up_head.content_length, up_head.has_transfer_encoding) {
                    let rem = cl.saturating_sub(up_buffered.len());
                    if rem > 0 {
                        let mut limited = (&mut upstream).take(rem as u64);
                        let _ = tokio::time::timeout(
                            HEADER_READ_TIMEOUT,
                            tokio::io::copy(&mut limited, &mut client),
                        )
                        .await;
                    }
                } else {
                    let _ = tokio::time::timeout(
                        HEADER_READ_TIMEOUT,
                        tokio::io::copy(&mut upstream, &mut client),
                    )
                    .await;
                }
            }
            let _ = client.flush().await;
            let _ = client.shutdown().await;
        }
    } else {
        let _ = tokio::io::copy(&mut upstream, &mut client).await;
        let _ = client.shutdown().await;
    }
}

async fn write_simple_http_error(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    message: &str,
) -> std::io::Result<()> {
    let body = serde_json::json!({ "message": message }).to_string();
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await?;
    let _ = stream.shutdown().await;
    Ok(())
}

/// Service-internal loopback call: `PATCH /configs {"tun":{"enable":false}}`.
pub async fn internal_patch_disable_tun(
    internal_port: u16,
    internal_secret: &str,
    timeout: Duration,
) -> Result<(), String> {
    let body = r#"{"tun":{"enable":false}}"#;
    let (status, resp_body) = send_internal_loopback_http(
        internal_port,
        internal_secret,
        "PATCH",
        "/configs",
        body,
        timeout,
    )
    .await?;
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(format!(
            "internal PATCH /configs failed with HTTP {status}: {resp_body}"
        ))
    }
}

/// Service-internal loopback call: `PUT /configs?force=true {"path":"<protected_yaml_path>"}`.
pub async fn internal_put_reload_config(
    internal_port: u16,
    internal_secret: &str,
    protected_yaml_path: &Path,
    timeout: Duration,
) -> Result<(), String> {
    let body = serde_json::json!({
        "path": protected_yaml_path.to_string_lossy().to_string(),
    })
    .to_string();
    let (status, resp_body) = send_internal_loopback_http(
        internal_port,
        internal_secret,
        "PUT",
        "/configs?force=true",
        &body,
        timeout,
    )
    .await?;
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(format!(
            "internal PUT /configs?force=true failed with HTTP {status}: {resp_body}"
        ))
    }
}

async fn send_internal_loopback_http(
    internal_port: u16,
    internal_secret: &str,
    method: &str,
    target: &str,
    json_body: &str,
    timeout: Duration,
) -> Result<(u16, String), String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], internal_port));
    tokio::time::timeout(timeout, async move {
        let mut stream = TcpStream::connect(addr)
            .await
            .map_err(|e| format!("connect internal controller {addr} failed: {e}"))?;
        let req = format!(
            "{method} {target} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {internal_secret}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json_body}",
            json_body.len()
        );
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| format!("write internal request failed: {e}"))?;
        stream
            .flush()
            .await
            .map_err(|e| format!("flush internal request failed: {e}"))?;

        let mut resp_bytes = Vec::new();
        stream
            .take(16 * 1024)
            .read_to_end(&mut resp_bytes)
            .await
            .map_err(|e| format!("read internal response failed: {e}"))?;
        let resp_text = String::from_utf8_lossy(&resp_bytes);
        let status_line = resp_text.lines().next().unwrap_or("");
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| format!("malformed internal HTTP response: `{status_line}`"))?;
        let body = resp_text
            .split_once("\r\n\r\n")
            .map(|(_, b)| b.trim().to_string())
            .unwrap_or_default();
        Ok((status, body))
    })
    .await
    .map_err(|_| format!("internal controller {method} {target} timed out"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_policy_enforces_exact_allowlist_and_blocks_dangerous_endpoints() {
        assert_eq!(evaluate_route_policy("GET", "/version"), RoutePolicy::AllowForward);
        assert_eq!(evaluate_route_policy("GET", "/configs"), RoutePolicy::AllowForward);
        assert_eq!(evaluate_route_policy("GET", "/connections"), RoutePolicy::AllowForward);
        assert_eq!(evaluate_route_policy("GET", "/proxies"), RoutePolicy::AllowForward);
        assert_eq!(
            evaluate_route_policy("GET", "/proxies/GLOBAL"),
            RoutePolicy::AllowForward
        );
        assert_eq!(
            evaluate_route_policy("GET", "/group/Auto/delay"),
            RoutePolicy::AllowForward
        );
        assert_eq!(evaluate_route_policy("GET", "/rules"), RoutePolicy::AllowForward);
        assert_eq!(evaluate_route_policy("GET", "/traffic"), RoutePolicy::AllowForward);
        assert_eq!(evaluate_route_policy("GET", "/memory"), RoutePolicy::AllowForward);
        assert_eq!(evaluate_route_policy("GET", "/logs"), RoutePolicy::AllowForward);
        assert_eq!(
            evaluate_route_policy("PUT", "/proxies/Proxy"),
            RoutePolicy::AllowForward
        );
        assert_eq!(
            evaluate_route_policy("DELETE", "/connections"),
            RoutePolicy::AllowForward
        );
        assert_eq!(
            evaluate_route_policy("DELETE", "/connections/abc-123"),
            RoutePolicy::AllowForward
        );
        assert_eq!(
            evaluate_route_policy("PATCH", "/configs"),
            RoutePolicy::AllowPatchConfigs
        );

        // Forbidden dangerous endpoints.
        assert_eq!(evaluate_route_policy("PUT", "/configs"), RoutePolicy::Forbidden);
        assert_eq!(evaluate_route_policy("POST", "/upgrade"), RoutePolicy::Forbidden);
        assert_eq!(evaluate_route_policy("POST", "/upgrade/ui"), RoutePolicy::Forbidden);
        assert_eq!(evaluate_route_policy("POST", "/configs/geo"), RoutePolicy::Forbidden);
        assert_eq!(evaluate_route_policy("POST", "/restart"), RoutePolicy::Forbidden);
        assert_eq!(
            evaluate_route_policy("PUT", "/providers/proxies/sub"),
            RoutePolicy::Forbidden
        );
        assert_eq!(evaluate_route_policy("POST", "/script"), RoutePolicy::Forbidden);
        assert_eq!(
            evaluate_route_policy("PUT", "/proxies/../configs"),
            RoutePolicy::Forbidden
        );
        assert_eq!(
            evaluate_route_policy("GET", "/proxies/%2e%2e/configs"),
            RoutePolicy::Forbidden
        );
        // Double slashes and nested PUT /proxies/* or DELETE /connections/* paths must be rejected.
        assert_eq!(evaluate_route_policy("GET", "//version"), RoutePolicy::Forbidden);
        assert_eq!(
            evaluate_route_policy("GET", "/proxies//GLOBAL"),
            RoutePolicy::Forbidden
        );
        assert_eq!(
            evaluate_route_policy("PUT", "/proxies/a/b"),
            RoutePolicy::Forbidden
        );
        assert_eq!(
            evaluate_route_policy("DELETE", "/connections/a/b"),
            RoutePolicy::Forbidden
        );
    }

    #[test]
    fn patch_configs_body_validator_permits_only_safe_subset_and_reencodes_duplicate_keys() {
        assert!(validate_patch_configs_body(br#"{"mode":"rule"}"#).is_ok());
        assert!(validate_patch_configs_body(br#"{"log-level":"info"}"#).is_ok());
        assert_eq!(
            validate_patch_configs_body(br#"{"tun":{"enable":false}}"#).unwrap(),
            br#"{"tun":{"enable":false}}"#
        );
        assert!(
            validate_patch_configs_body(br#"{"mode":"global","tun":{"enable":false}}"#).is_ok()
        );

        // Red-team B-P0-3: duplicate-key Rust/Go parser differential payload MUST be re-encoded
        // strictly to `{"tun":{"enable":false}}` with the malicious `"device":"evil"` dropped.
        let dup_payload = br#"{"tun":{"device":"evil"},"tun":{"enable":false}}"#;
        let reencoded = validate_patch_configs_body(dup_payload).expect("re-encoded cleanly");
        assert_eq!(reencoded, br#"{"tun":{"enable":false}}"#);

        // Reject enabling TUN, extra TUN fields, or any non-whitelisted top-level key.
        assert!(validate_patch_configs_body(br#"{"tun":{"enable":true}}"#).is_err());
        assert!(
            validate_patch_configs_body(br#"{"tun":{"enable":false,"device":"evil"}}"#).is_err()
        );
        assert!(validate_patch_configs_body(br#"{"external-ui":"C:\\Windows"}"#).is_err());
        assert!(validate_patch_configs_body(br#"{"port":1234}"#).is_err());
        assert!(validate_patch_configs_body(br#"{}"#).is_err());
        assert!(validate_patch_configs_body(br#"[]"#).is_err());
    }

    #[test]
    fn rewrite_query_token_replaces_only_token_param() {
        assert_eq!(
            rewrite_query_token(Some("level=info&token=old_secret&foo=1"), "new_secret"),
            Some("level=info&token=new_secret&foo=1".to_string())
        );
        assert_eq!(
            rewrite_query_token(Some("level=debug"), "new_secret"),
            Some("level=debug".to_string())
        );
    }

    #[tokio::test]
    async fn proxy_enforces_auth_filter_secret_rotation_and_websocket_upgrade() {
        // Spawn a mock internal Mihomo HTTP/WS server on an ephemeral loopback port.
        let mock_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
        let mock_port = mock_listener.local_addr().unwrap().port();
        let internal_secret = "internal-super-secret-xyz";
        let expected_auth_hdr = format!("authorization: bearer {internal_secret}");

        let mock_task = tokio::spawn(async move {
            for _ in 0..8 {
                let Ok((mut s, _)) = mock_listener.accept().await else {
                    break;
                };
                let expected = expected_auth_hdr.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let Ok(n) = s.read(&mut buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let lower = req.to_ascii_lowercase();
                    assert!(
                        lower.contains(&expected),
                        "upstream must receive internal secret, got: {req}"
                    );
                    if lower.contains("upgrade: websocket") {
                        assert!(
                            req.contains("token=internal-super-secret-xyz"),
                            "WS query token must be rewritten: {req}"
                        );
                        let resp = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
                        let _ = s.write_all(resp.as_bytes()).await;
                        let mut echo = [0u8; 4];
                        if s.read_exact(&mut echo).await.is_ok() {
                            let _ = s.write_all(&echo).await;
                        }
                    } else if req.starts_with("PATCH /configs ") {
                        let _ = s
                            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                            .await;
                    } else {
                        let body = r#"{"version":"v1.19.34"}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });

        // Start proxy on ephemeral port 0 (binding succeeds and exposes listen_addr.port()).
        let proxy = FilteredProxyHandle::start(
            0,
            mock_port,
            "client-secret-1".to_string(),
            internal_secret.to_string(),
        )
        .await
        .expect("start proxy");
        let proxy_addr = proxy.listen_addr;

        // 1. Unauthorized request -> 401.
        let r1 = raw_http(
            proxy_addr,
            "GET /version HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer wrong\r\n\r\n",
        )
        .await;
        assert!(r1.starts_with("HTTP/1.1 401 "), "got: {r1}");

        // 2. Authorized GET /version -> 200 with translated internal secret.
        let r2 = raw_http(
            proxy_addr,
            "GET /version HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer client-secret-1\r\n\r\n",
        )
        .await;
        assert!(r2.starts_with("HTTP/1.1 200 "), "got: {r2}");
        assert!(r2.contains("v1.19.34"));

        // 3. Forbidden PUT /configs -> 403.
        let r3 = raw_http(
            proxy_addr,
            "PUT /configs HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer client-secret-1\r\nContent-Length: 2\r\n\r\n{}",
        )
        .await;
        assert!(r3.starts_with("HTTP/1.1 403 "), "got: {r3}");

        // 4. Forbidden PATCH /configs {"tun":{"enable":true}} -> 403.
        let bad_patch = r#"{"tun":{"enable":true}}"#;
        let r4 = raw_http(
            proxy_addr,
            &format!(
                "PATCH /configs HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer client-secret-1\r\nContent-Length: {}\r\n\r\n{bad_patch}",
                bad_patch.len()
            ),
        )
        .await;
        assert!(r4.starts_with("HTTP/1.1 403 "), "got: {r4}");

        // 5. Allowed PATCH /configs {"tun":{"enable":false}} -> 204.
        let ok_patch = r#"{"tun":{"enable":false}}"#;
        let r5 = raw_http(
            proxy_addr,
            &format!(
                "PATCH /configs HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer client-secret-1\r\nContent-Length: {}\r\n\r\n{ok_patch}",
                ok_patch.len()
            ),
        )
        .await;
        assert!(r5.starts_with("HTTP/1.1 204 "), "got: {r5}");

        // 6. Atomic secret rotation: old secret becomes 401, new secret succeeds on WS upgrade!
        proxy.rotate_client_secret("client-secret-2".to_string()).await;
        let r6 = raw_http(
            proxy_addr,
            "GET /version HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer client-secret-1\r\n\r\n",
        )
        .await;
        assert!(r6.starts_with("HTTP/1.1 401 "), "got: {r6}");

        // 7. WebSocket upgrade on GET /traffic?token=client-secret-2 with bidirectional payload echo.
        let mut ws = TcpStream::connect(proxy_addr).await.expect("connect ws");
        let ws_req = "GET /traffic?token=client-secret-2 HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
        ws.write_all(ws_req.as_bytes()).await.unwrap();
        let mut resp_buf = [0u8; 128];
        let n = ws.read(&mut resp_buf).await.unwrap();
        let resp_str = String::from_utf8_lossy(&resp_buf[..n]);
        assert!(resp_str.starts_with("HTTP/1.1 101 "), "got: {resp_str}");
        ws.write_all(b"PING").await.unwrap();
        let mut echoed = [0u8; 4];
        ws.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"PING");

        proxy.shutdown().await;
        mock_task.abort();
    }

    #[tokio::test]
    async fn red_team_proxy_blocks_keepalive_ws_smuggling_non_101_tail_dup_patch_and_cl_te() {
        use tokio::sync::Mutex;

        let captured: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let mock_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
        let mock_port = mock_listener.local_addr().unwrap().port();
        let captured_srv = Arc::clone(&captured);

        let mock_task = tokio::spawn(async move {
            for _ in 0..8 {
                let Ok((mut s, _)) = mock_listener.accept().await else {
                    break;
                };
                let log = Arc::clone(&captured_srv);
                tokio::spawn(async move {
                    let mut all = Vec::new();
                    let mut tmp = [0u8; 4096];
                    // Read initial request bytes (and briefly wait to detect any smuggled tail).
                    if let Ok(Ok(n)) =
                        tokio::time::timeout(Duration::from_millis(500), s.read(&mut tmp)).await
                    {
                        if n > 0 {
                            all.extend_from_slice(&tmp[..n]);
                        }
                    }
                    let req = String::from_utf8_lossy(&all).to_string();
                    if req.starts_with("GET /traffic") {
                        // Simulate upstream rejecting WS upgrade with 400 (non-101) while keeping
                        // socket briefly open to catch any leaked `buffered_tail`.
                        let body = "upgrade rejected";
                        let resp = format!(
                            "HTTP/1.1 400 Bad Request\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                        let _ = s.flush().await;
                        if let Ok(Ok(extra)) =
                            tokio::time::timeout(Duration::from_millis(120), s.read(&mut tmp)).await
                        {
                            if extra > 0 {
                                all.extend_from_slice(&tmp[..extra]);
                            }
                        }
                    } else if req.starts_with("PATCH /configs ") {
                        // Also capture body if it arrived in a second packet.
                        if !req.contains(r#"{"tun":{"enable":false}}"#) {
                            if let Ok(Ok(extra)) =
                                tokio::time::timeout(Duration::from_millis(200), s.read(&mut tmp))
                                    .await
                            {
                                if extra > 0 {
                                    all.extend_from_slice(&tmp[..extra]);
                                }
                            }
                        }
                        let _ = s
                            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                            .await;
                    } else {
                        let body = r#"{"version":"v1.19.34"}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                        let _ = s.flush().await;
                        if let Ok(Ok(extra)) =
                            tokio::time::timeout(Duration::from_millis(120), s.read(&mut tmp)).await
                        {
                            if extra > 0 {
                                all.extend_from_slice(&tmp[..extra]);
                            }
                        }
                    }
                    log.lock()
                        .await
                        .push(String::from_utf8_lossy(&all).to_string());
                });
            }
        });

        let proxy = FilteredProxyHandle::start(
            0,
            mock_port,
            "client-secret-rt".to_string(),
            "internal-secret-rt".to_string(),
        )
        .await
        .expect("start proxy");
        let proxy_addr = proxy.listen_addr;

        // 1. B-P0-2: Non-WS route `GET /version` with `Upgrade: websocket` + `Connection: keep-alive, Upgrade`
        //    plus a pipelined smuggled `PUT /configs` MUST NOT enter bidirectional tunnel, MUST strip
        //    Upgrade/Sec-WebSocket/keep-alive headers, force `Connection: close`, and drop the tail.
        let smuggled_version_req = concat!(
            "GET /version HTTP/1.1\r\n",
            "Host: localhost\r\n",
            "Authorization: Bearer client-secret-rt\r\n",
            "Upgrade: websocket\r\n",
            "Connection: keep-alive, Upgrade\r\n",
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
            "Sec-WebSocket-Version: 13\r\n\r\n",
            "PUT /configs HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}"
        );
        let resp_ver = raw_http(proxy_addr, smuggled_version_req).await;
        assert!(resp_ver.starts_with("HTTP/1.1 200 "), "got: {resp_ver}");

        // 2. B-P0-2: Allowed WS route `GET /traffic` where upstream responds non-101 (400) MUST NOT
        //    forward client's `buffered_tail` (`PUT /configs`) and MUST shut down immediately.
        let ws_non_101_req = concat!(
            "GET /traffic?token=client-secret-rt HTTP/1.1\r\n",
            "Host: localhost\r\n",
            "Upgrade: websocket\r\n",
            "Connection: keep-alive, Upgrade\r\n",
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
            "Sec-WebSocket-Version: 13\r\n\r\n",
            "PUT /configs HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}"
        );
        let resp_non_101 = raw_http(proxy_addr, ws_non_101_req).await;
        assert!(
            resp_non_101.starts_with("HTTP/1.1 400 "),
            "expected 400, got: {resp_non_101}"
        );
        assert!(resp_non_101.contains("upgrade rejected"));

        // 3. B-P0-3: Duplicate-key `PATCH /configs` re-encoded to exact `{"tun":{"enable":false}}`
        //    with recalculated Content-Length.
        let dup_patch = r#"{"tun":{"device":"evil"},"tun":{"enable":false}}"#;
        let resp_patch = raw_http(
            proxy_addr,
            &format!(
                "PATCH /configs HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer client-secret-rt\r\nContent-Length: {}\r\n\r\n{dup_patch}",
                dup_patch.len()
            ),
        )
        .await;
        assert!(resp_patch.starts_with("HTTP/1.1 204 "), "got: {resp_patch}");

        // 4. B-P2-4: CL+TE request smuggling rejected with 400.
        let cl_te_req = concat!(
            "POST /version HTTP/1.1\r\n",
            "Host: localhost\r\n",
            "Authorization: Bearer client-secret-rt\r\n",
            "Content-Length: 4\r\n",
            "Transfer-Encoding: chunked\r\n\r\n",
            "0\r\n\r\n"
        );
        let resp_cl_te = raw_http(proxy_addr, cl_te_req).await;
        assert!(resp_cl_te.starts_with("HTTP/1.1 400 "), "got: {resp_cl_te}");

        // 5. B-P0-2: Fragment `#` in raw_query and control chars in header value rejected with 400.
        let bad_query_req = "GET /version?foo=1#frag HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer client-secret-rt\r\n\r\n";
        let resp_bad_q = raw_http(proxy_addr, bad_query_req).await;
        assert!(resp_bad_q.starts_with("HTTP/1.1 400 "), "got: {resp_bad_q}");

        let bad_hdr_req = "GET /version HTTP/1.1\r\nHost: localhost\r\nX-Evil: ok\x7fbad\r\nAuthorization: Bearer client-secret-rt\r\n\r\n";
        let resp_bad_hdr = raw_http(proxy_addr, bad_hdr_req).await;
        assert!(
            resp_bad_hdr.starts_with("HTTP/1.1 400 "),
            "got: {resp_bad_hdr}"
        );

        // Give mock tasks a brief moment to push captured transcripts.
        tokio::time::sleep(Duration::from_millis(200)).await;
        let seen = captured.lock().await.clone();

        // Inspect upstream transcript for `GET /version`.
        let ver_up = seen
            .iter()
            .find(|r| r.starts_with("GET /version "))
            .expect("upstream received GET /version");
        let ver_lower = ver_up.to_ascii_lowercase();
        assert!(
            ver_lower.contains("connection: close\r\n"),
            "non-WS must force Connection: close, got: {ver_up}"
        );
        assert!(
            !ver_lower.contains("upgrade:"),
            "non-WS must strip Upgrade header, got: {ver_up}"
        );
        assert!(
            !ver_lower.contains("sec-websocket-"),
            "non-WS must strip Sec-WebSocket-* headers, got: {ver_up}"
        );
        assert!(
            !ver_lower.contains("keep-alive"),
            "non-WS must not pass keep-alive, got: {ver_up}"
        );
        assert!(
            !ver_up.contains("PUT /configs"),
            "smuggled pipelined request must never reach upstream, got: {ver_up}"
        );

        // Inspect upstream transcript for non-101 `GET /traffic`.
        let ws_up = seen
            .iter()
            .find(|r| r.starts_with("GET /traffic"))
            .expect("upstream received GET /traffic");
        let ws_lower = ws_up.to_ascii_lowercase();
        assert!(
            ws_lower.contains("connection: upgrade\r\nupgrade: websocket\r\n"),
            "WS request must rewrite canonical Connection/Upgrade, got: {ws_up}"
        );
        assert!(
            !ws_lower.contains("keep-alive"),
            "WS request must never pass keep-alive, got: {ws_up}"
        );
        assert!(
            !ws_up.contains("PUT /configs"),
            "non-101 WS refusal must never forward buffered_tail, got: {ws_up}"
        );

        // Inspect upstream transcript for duplicate-key `PATCH /configs`.
        let patch_up = seen
            .iter()
            .find(|r| r.starts_with("PATCH /configs "))
            .expect("upstream received PATCH /configs");
        let expected_clean = r#"{"tun":{"enable":false}}"#;
        assert!(
            patch_up.contains(&format!("Content-Length: {}\r\n", expected_clean.len())),
            "PATCH Content-Length must match re-encoded body, got: {patch_up}"
        );
        let (_, patch_body) = patch_up
            .split_once("\r\n\r\n")
            .expect("PATCH has header/body separator");
        assert_eq!(patch_body, expected_clean);
        assert!(!patch_body.contains("evil"));

        proxy.shutdown().await;
        mock_task.abort();
    }

    #[tokio::test]
    async fn proxy_distinguishes_502_starting_from_503_dead_core_immediately() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Instant;

        // Allocate an unused loopback port so upstream TCP connect fails with ECONNREFUSED.
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let closed_port = closed_listener.local_addr().expect("addr").port();
        drop(closed_listener);

        let alive = Arc::new(AtomicBool::new(true));
        let probe_flag = Arc::clone(&alive);
        let liveness: CoreLivenessProbe = Arc::new(move || probe_flag.load(Ordering::SeqCst));

        let proxy = FilteredProxyHandle::start_with_liveness(
            0,
            closed_port,
            "secret-503-test".to_string(),
            "internal-secret".to_string(),
            Some(liveness),
        )
        .await
        .expect("start filtered proxy with liveness");
        let proxy_addr = proxy.listen_addr;

        // 1. Core alive + upstream not listening yet -> 502 Bad Gateway within bounded connect timeout
        //    (must NOT stall for 2.03s Windows loopback SYN retries!).
        let req = "GET /version HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer secret-503-test\r\n\r\n";
        let t_502 = Instant::now();
        let resp_alive = raw_http(proxy_addr, req).await;
        let elapsed_502 = t_502.elapsed();
        assert!(
            resp_alive.starts_with("HTTP/1.1 502"),
            "expected 502 while core is alive & booting, got: {resp_alive}"
        );
        assert!(
            elapsed_502.as_millis() < 1200,
            "502 must fail fast under 600ms UPSTREAM_CONNECT_TIMEOUT, took {:?}",
            elapsed_502
        );

        // 2. Core dies DURING the connect attempt -> returns 503 (post-connect liveness check).
        let alive_mid = Arc::clone(&alive);
        let flip_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(80)).await;
            alive_mid.store(false, Ordering::SeqCst);
        });
        let resp_mid = raw_http(proxy_addr, req).await;
        let _ = flip_task.await;
        assert!(
            resp_mid.starts_with("HTTP/1.1 503") || resp_mid.starts_with("HTTP/1.1 502"),
            "mid-connect transition must cleanly yield 502 or 503, got: {resp_mid}"
        );

        // 3. Core process already exited -> immediate 503 Service Unavailable (< 200ms).
        alive.store(false, Ordering::SeqCst);
        let t0 = Instant::now();
        let resp_dead = raw_http(proxy_addr, req).await;
        let elapsed = t0.elapsed();
        assert!(
            resp_dead.starts_with("HTTP/1.1 503"),
            "expected 503 after core exits, got: {resp_dead}"
        );
        assert!(
            resp_dead.contains("Managed core process has exited"),
            "expected clear core-exited body, got: {resp_dead}"
        );
        assert!(
            elapsed.as_millis() < 250,
            "503 short-circuit must return immediately without waiting for TCP connect, took {:?}",
            elapsed
        );

        proxy.shutdown().await;
    }

    async fn raw_http(addr: SocketAddr, payload: &str) -> String {
        let mut s = TcpStream::connect(addr).await.expect("connect");
        s.write_all(payload.as_bytes()).await.expect("write");
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.expect("read");
        String::from_utf8_lossy(&out).into_owned()
    }
}
