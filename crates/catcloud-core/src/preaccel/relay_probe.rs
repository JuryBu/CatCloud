//! Direct end-to-end RTT probing for domestic pre-acceleration relays (`relay_probe`).
//!
//! Shared single source of truth for both desktop (`src-tauri`) and CLI (`catcloud-cli`):
//! - Uses a real TLS handshake (`rustls::ClientConnection`) for `:443`/TLS relays so Windows
//!   Wintun TUN synthetic local `< 1ms` SYN-ACK replies can never fake reachability on dead relays.
//! - Uses an RFC 9000 QUIC Version Negotiation probe for pure UDP/QUIC relays (`tuic`, `hysteria2`,
//!   `hy2`, `hysteria`).
//! - Uses TCP connect + Wintun `< 2ms` HTTP probe guard for plain TCP relays.

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::models::PreAccelRelay;

pub fn format_tcp_host_port(host: &str, port: u16) -> String {
    let trimmed = host.trim();
    if trimmed.contains(':') && !(trimmed.starts_with('[') && trimmed.ends_with(']')) {
        format!("[{trimmed}]:{port}")
    } else {
        format!("{trimmed}:{port}")
    }
}

#[derive(Debug)]
struct RelayProbeNoCertVerify;

impl rustls::client::danger::ServerCertVerifier for RelayProbeNoCertVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::ECDSA_NISTP521_SHA512,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA512,
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA384,
            rustls::SignatureScheme::RSA_PKCS1_SHA512,
            rustls::SignatureScheme::ED25519,
        ]
    }
}

fn relay_probe_tls_config() -> Arc<rustls::ClientConfig> {
    static TLS_CFG: std::sync::OnceLock<Arc<rustls::ClientConfig>> = std::sync::OnceLock::new();
    TLS_CFG
        .get_or_init(|| {
            crate::init_crypto_provider();
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let cfg = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("valid ring TLS protocol versions")
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(RelayProbeNoCertVerify))
                .with_no_client_auth();
            Arc::new(cfg)
        })
        .clone()
}

pub fn relay_is_udp_quic_protocol(relay: &PreAccelRelay) -> bool {
    matches!(
        relay.protocol.trim().to_ascii_lowercase().as_str(),
        "tuic" | "hysteria2" | "hy2" | "hysteria"
    )
}

pub fn relay_uses_tls_probe(relay: &PreAccelRelay) -> bool {
    if relay_is_udp_quic_protocol(relay) {
        return false;
    }
    if relay.port == 443 {
        return true;
    }
    matches!(
        relay.protocol.trim().to_ascii_lowercase().as_str(),
        "trojan" | "anytls" | "vless" | "vmess"
    )
}

pub fn relay_allows_plain_fallback(relay: &PreAccelRelay) -> bool {
    !matches!(
        relay.protocol.trim().to_ascii_lowercase().as_str(),
        "trojan" | "anytls"
    )
}

/// Align relay TLS probe SNI with `preaccel/generator.rs` compilation rules:
/// domestic `:443` relays always strip `relay.sni` and probe with bare host/IP (`relay.server`),
/// while non-443 relays prefer configured `relay.sni` when present.
pub fn resolve_relay_probe_sni_or_host(relay: &PreAccelRelay) -> String {
    let bare_host = relay
        .server
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    if relay.port == 443 {
        return bare_host.to_string();
    }
    relay
        .sni
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(bare_host)
        .to_string()
}

fn is_local_or_private_host(host: &str) -> bool {
    let bare = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    if bare.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match bare.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => {
            v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified()
        }
        Ok(std::net::IpAddr::V6(v6)) => {
            let s = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
        }
        Err(_) => false,
    }
}

/// Select a stable RTT (ms) from multiple independent probe samples to resist cold-start
/// first-packet spikes while preserving low latency on healthy domestic relays:
/// - filters non-finite and `<= 0.0` values;
/// - `len >= 3`: upper-middle median `sorted[len / 2]` (for 3 samples, the exact median);
/// - `len == 2`: smaller sample `sorted[0]` to discard a single cold spike;
/// - `len == 1`: `sorted[0]`; `len == 0`: `None`;
/// - rounds to `0.1 ms` with a `0.1 ms` floor.
pub fn select_stable_relay_rtt_ms(samples: &[f64]) -> Option<f64> {
    let mut valid: Vec<f64> = samples
        .iter()
        .copied()
        .filter(|v| v.is_finite() && *v > 0.0)
        .collect();
    if valid.is_empty() {
        return None;
    }
    valid.sort_by(f64::total_cmp);
    let picked = if valid.len() >= 3 {
        valid[valid.len() / 2]
    } else {
        valid[0]
    };
    Some(((picked * 10.0).round() / 10.0).max(0.1))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RelayProbeFailureKind {
    Deterministic,
    Timeout,
    Transient,
}

#[derive(Debug, Clone)]
struct RelayProbeError {
    kind: RelayProbeFailureKind,
    message: String,
}

impl RelayProbeError {
    fn deterministic(message: String) -> Self {
        Self {
            kind: RelayProbeFailureKind::Deterministic,
            message,
        }
    }

    fn timeout(message: String) -> Self {
        Self {
            kind: RelayProbeFailureKind::Timeout,
            message,
        }
    }

    fn transient(message: String) -> Self {
        Self {
            kind: RelayProbeFailureKind::Transient,
            message,
        }
    }
}

fn format_probe_timeout_label(timeout: Duration) -> String {
    let ms = timeout.as_millis();
    if ms >= 1000 {
        let secs = timeout.as_secs_f64();
        if (secs - secs.round()).abs() < 0.05 {
            format!("{} 秒", secs.round() as u64)
        } else {
            format!("{secs:.1} 秒")
        }
    } else {
        format!("{ms} ms")
    }
}

fn classify_probe_io_error(err: &std::io::Error) -> RelayProbeFailureKind {
    use std::io::ErrorKind;
    match err.kind() {
        ErrorKind::TimedOut => RelayProbeFailureKind::Timeout,
        ErrorKind::ConnectionRefused
        | ErrorKind::InvalidInput
        | ErrorKind::AddrNotAvailable
        | ErrorKind::PermissionDenied => RelayProbeFailureKind::Deterministic,
        _ => {
            let lower = err.to_string().to_ascii_lowercase();
            if lower.contains("no such host")
                || lower.contains("failed to lookup")
                || lower.contains("getaddrinfo")
                || lower.contains("name or service not known")
                || lower.contains("nodename nor servname")
                || lower.contains("temporary failure in name resolution")
                || lower.contains("invalid socket address")
                || lower.contains("connection refused")
                || lower.contains("actively refused")
                || lower.contains("10061")
                || lower.contains("11001")
            {
                RelayProbeFailureKind::Deterministic
            } else {
                RelayProbeFailureKind::Transient
            }
        }
    }
}

async fn measure_relay_tls_handshake_ms(
    addr: &str,
    sni_or_host: &str,
    timeout: Duration,
) -> Result<f64, RelayProbeError> {
    let server_name = rustls::pki_types::ServerName::try_from(sni_or_host.to_string())
        .or_else(|_| rustls::pki_types::ServerName::try_from("localhost".to_string()))
        .map_err(|e| RelayProbeError::deterministic(format!("解析中转主机名失败：{e}")))?;
    let tls_cfg = relay_probe_tls_config();

    let handshake_fut = async move {
        let mut stream = TcpStream::connect(addr).await.map_err(|e| RelayProbeError {
            kind: classify_probe_io_error(&e),
            message: format!("连接国内中转失败：{e}"),
        })?;
        let _ = stream.set_nodelay(true);

        // Start timing right before TLS ClientHello: even when Wintun/TUN proxies TCP SYN-ACK
        // locally in <1ms, the TLS ServerHello MUST arrive from the remote relay server.
        let tls_started = Instant::now();
        let mut conn = rustls::ClientConnection::new(tls_cfg, server_name)
            .map_err(|e| RelayProbeError::deterministic(format!("初始化 TLS 探测失败：{e}")))?;
        let mut write_buf = Vec::with_capacity(2048);
        let mut read_buf = [0u8; 4096];

        while conn.is_handshaking() {
            while conn.wants_write() {
                write_buf.clear();
                conn.write_tls(&mut write_buf)
                    .map_err(|e| RelayProbeError::deterministic(format!("构造 TLS 握手包失败：{e}")))?;
                if !write_buf.is_empty() {
                    stream.write_all(&write_buf).await.map_err(|e| RelayProbeError {
                        kind: classify_probe_io_error(&e),
                        message: format!("发送 TLS 握手包失败：{e}"),
                    })?;
                }
            }
            if !conn.is_handshaking() {
                break;
            }
            if conn.wants_read() {
                let n = stream.read(&mut read_buf).await.map_err(|e| RelayProbeError {
                    kind: classify_probe_io_error(&e),
                    message: format!("读取远端 TLS 响应失败：{e}"),
                })?;
                if n == 0 {
                    return Err(RelayProbeError::transient(
                        "远端在 TLS 握手完成前关闭了连接".to_string(),
                    ));
                }
                let mut slice = &read_buf[..n];
                while !slice.is_empty() {
                    let read_in = conn
                        .read_tls(&mut slice)
                        .map_err(|e| RelayProbeError::deterministic(format!("解析远端 TLS 响应失败：{e}")))?;
                    if read_in == 0 {
                        break;
                    }
                    conn.process_new_packets()
                        .map_err(|e| RelayProbeError::deterministic(format!("TLS 握手未通过：{e}")))?;
                }
            } else if !conn.wants_write() {
                break;
            }
        }

        let ms = (tls_started.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0;
        Ok(ms.max(0.1))
    };

    match tokio::time::timeout(timeout, handshake_fut).await {
        Ok(res) => res,
        Err(_) => Err(RelayProbeError::timeout(format!(
            "中转 TLS 握手超时（{}）",
            format_probe_timeout_label(timeout)
        ))),
    }
}

async fn measure_relay_plain_rtt_ms(
    relay: &PreAccelRelay,
    timeout: Duration,
) -> Result<f64, RelayProbeError> {
    let addr = format_tcp_host_port(&relay.server, relay.port);
    let started = Instant::now();
    match tokio::time::timeout(timeout, TcpStream::connect(&addr)).await {
        Ok(Ok(_stream)) => {
            let ms = started.elapsed().as_secs_f64() * 1000.0;
            if !is_local_or_private_host(&relay.server) && ms < 2.0 {
                // Likely synthetic local SYN-ACK from Wintun TUN; try an end-to-end HTTP probe
                // within the remaining attempt timeout budget.
                let http_timeout = timeout.saturating_sub(started.elapsed());
                if http_timeout >= Duration::from_millis(150) {
                    if let Ok(client) = reqwest::Client::builder()
                        .no_proxy()
                        .danger_accept_invalid_certs(true)
                        .connect_timeout(http_timeout)
                        .timeout(http_timeout)
                        .build()
                    {
                        let http_url = format!("http://{addr}/");
                        let http_started = Instant::now();
                        match client.get(&http_url).send().await {
                            Ok(_resp) => {
                                let h_ms = http_started.elapsed().as_secs_f64() * 1000.0;
                                if h_ms >= 2.0 {
                                    return Ok(((h_ms * 10.0).round() / 10.0).max(0.1));
                                }
                            }
                            Err(err) if !err.is_timeout() && !err.is_connect() => {
                                let h_ms = http_started.elapsed().as_secs_f64() * 1000.0;
                                if h_ms >= 2.0 {
                                    return Ok(((h_ms * 10.0).round() / 10.0).max(0.1));
                                }
                            }
                            Err(_) => {}
                        }
                    }
                }
                return Err(RelayProbeError::deterministic(
                    "虚拟网卡接管了明文 TCP 握手，无法测得真实延迟（建议改用 443/TLS 中转或关闭虚拟网卡后重试）"
                        .to_string(),
                ));
            }
            Ok(((ms * 10.0).round() / 10.0).max(0.1))
        }
        Ok(Err(err)) => Err(RelayProbeError {
            kind: classify_probe_io_error(&err),
            message: format!("TCP 连接中转失败：{err}"),
        }),
        Err(_) => Err(RelayProbeError::timeout(format!(
            "TCP 连接超时（{}）",
            format_probe_timeout_label(timeout)
        ))),
    }
}

/// Native UDP/QUIC end-to-end RTT probe for pure UDP/QUIC relays (`tuic`, `hysteria2`, `hy2`,
/// `hysteria`), avoiding meaningless TCP TLS handshake failures against UDP-only endpoints.
/// Sends an RFC 9000 QUIC Version Negotiation trigger (1200-byte Long Header with GREASE version)
/// so compliant QUIC servers reply statelessly in 1 RTT without credentials.
async fn measure_relay_udp_quic_rtt_ms(
    relay: &PreAccelRelay,
    timeout: Duration,
) -> Result<f64, RelayProbeError> {
    let total_started = Instant::now();
    let addr = format_tcp_host_port(relay.server.trim(), relay.port);
    let lookup_timeout = timeout.min(Duration::from_millis(1500));
    let target = tokio::time::timeout(lookup_timeout, tokio::net::lookup_host(addr.as_str()))
        .await
        .map_err(|_| {
            RelayProbeError::timeout(format!(
                "解析 UDP/QUIC 中转地址超时（{}）",
                format_probe_timeout_label(lookup_timeout)
            ))
        })?
        .map_err(|e| RelayProbeError::deterministic(format!("解析 UDP/QUIC 中转地址失败：{e}")))?
        .next()
        .ok_or_else(|| {
            RelayProbeError::deterministic("未能解析到有效的 UDP/QUIC 中转 IP 地址".to_string())
        })?;

    let bind_addr = if target.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = tokio::net::UdpSocket::bind(bind_addr)
        .await
        .map_err(|e| RelayProbeError::deterministic(format!("创建本地 UDP 探测套接字失败：{e}")))?;
    socket
        .connect(target)
        .await
        .map_err(|e| RelayProbeError::deterministic(format!("绑定 UDP/QUIC 中转目标失败：{e}")))?;

    let mut probe_pkt = vec![0u8; 1200];
    probe_pkt[0] = 0xc0; // QUIC Long Header | Fixed Bit
    probe_pkt[1..5].copy_from_slice(&[0x0a, 0x0a, 0x0a, 0x0a]); // GREASE version
    probe_pkt[5] = 8; // DCID len
    probe_pkt[6..14].copy_from_slice(b"CATCLOUD");
    probe_pkt[14] = 8; // SCID len
    probe_pkt[15..23].copy_from_slice(b"PROBE001");

    let recv_timeout = timeout.saturating_sub(total_started.elapsed());
    if recv_timeout.is_zero() {
        return Err(RelayProbeError::timeout(format!(
            "UDP/QUIC 中转探测超时（{}，服务端可能未开放 UDP 端口或启用了静默防探测）",
            format_probe_timeout_label(timeout)
        )));
    }

    let started = Instant::now();
    socket.send(&probe_pkt).await.map_err(|e| RelayProbeError {
        kind: classify_probe_io_error(&e),
        message: format!("发送 UDP/QUIC 探测包失败：{e}"),
    })?;

    let mut recv_buf = [0u8; 2048];
    match tokio::time::timeout(recv_timeout, socket.recv(&mut recv_buf)).await {
        Ok(Ok(n)) if n > 0 => {
            let ms = (started.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0;
            Ok(ms.max(0.1))
        }
        Ok(Ok(_)) => Err(RelayProbeError::transient(
            "UDP/QUIC 中转返回了空响应".to_string(),
        )),
        Ok(Err(err)) => Err(RelayProbeError::deterministic(format!(
            "UDP/QUIC 中转端口不可达或被拒绝：{err}"
        ))),
        Err(_) => Err(RelayProbeError::timeout(format!(
            "UDP/QUIC 中转探测超时（{}，服务端可能未开放 UDP 端口或启用了静默防探测）",
            format_probe_timeout_label(timeout)
        ))),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RelayProbeTransport {
    UdpQuic,
    Tls,
    Plain,
}

/// Measure real end-to-end RTT to a domestic pre-acceleration relay using up to 3 independent
/// samples (median for 3 samples, minimum for 2) to eliminate cold-start first-packet spikes,
/// with strict fast-fail guards and a hard 4200 ms total budget.
pub async fn measure_relay_real_rtt_ms(relay: &PreAccelRelay) -> Result<f64, String> {
    const MAX_SAMPLES: usize = 3;
    const SINGLE_ATTEMPT_TIMEOUT: Duration = Duration::from_millis(1800);
    const TIMEOUT_RETRY_CAP: Duration = Duration::from_millis(1200);
    const TOTAL_BUDGET: Duration = Duration::from_millis(4200);
    const SAMPLE_GAP: Duration = Duration::from_millis(40);
    const MIN_ATTEMPT_BUDGET: Duration = Duration::from_millis(150);

    let host = relay.server.trim();
    if host.is_empty() || relay.port == 0 {
        return Err("中转服务器地址或端口无效".to_string());
    }

    let addr = format_tcp_host_port(host, relay.port);
    let sni_or_host = resolve_relay_probe_sni_or_host(relay);
    let allows_plain_fallback = relay_allows_plain_fallback(relay);
    let mut transport = if relay_is_udp_quic_protocol(relay) {
        RelayProbeTransport::UdpQuic
    } else if relay_uses_tls_probe(relay) {
        RelayProbeTransport::Tls
    } else {
        RelayProbeTransport::Plain
    };

    let total_started = Instant::now();
    let mut samples: Vec<f64> = Vec::with_capacity(MAX_SAMPLES);
    let mut last_err: Option<String> = None;
    let mut consecutive_timeouts: usize = 0;

    for attempt in 0..MAX_SAMPLES {
        let remaining = TOTAL_BUDGET.saturating_sub(total_started.elapsed());
        if remaining < MIN_ATTEMPT_BUDGET {
            break;
        }
        let attempt_timeout = if consecutive_timeouts > 0 {
            remaining.min(TIMEOUT_RETRY_CAP)
        } else {
            remaining.min(SINGLE_ATTEMPT_TIMEOUT)
        };

        let attempt_res = match transport {
            RelayProbeTransport::UdpQuic => {
                measure_relay_udp_quic_rtt_ms(relay, attempt_timeout).await
            }
            RelayProbeTransport::Plain => {
                measure_relay_plain_rtt_ms(relay, attempt_timeout).await
            }
            RelayProbeTransport::Tls => {
                match measure_relay_tls_handshake_ms(&addr, &sni_or_host, attempt_timeout).await {
                    Ok(ms) => Ok(ms),
                    Err(tls_err)
                        if attempt == 0
                            && allows_plain_fallback
                            && !(tls_err.kind == RelayProbeFailureKind::Deterministic
                                && tls_err.message.starts_with("连接国内中转失败：")) =>
                    {
                        let fb_remaining = TOTAL_BUDGET.saturating_sub(total_started.elapsed());
                        if fb_remaining < MIN_ATTEMPT_BUDGET {
                            Err(tls_err)
                        } else {
                            let fb_timeout = if tls_err.kind == RelayProbeFailureKind::Timeout {
                                fb_remaining.min(TIMEOUT_RETRY_CAP)
                            } else {
                                fb_remaining.min(SINGLE_ATTEMPT_TIMEOUT)
                            };
                            match measure_relay_plain_rtt_ms(relay, fb_timeout).await {
                                Ok(ms) => {
                                    transport = RelayProbeTransport::Plain;
                                    Ok(ms)
                                }
                                Err(plain_err) => {
                                    if tls_err.kind == RelayProbeFailureKind::Timeout
                                        && plain_err.kind == RelayProbeFailureKind::Timeout
                                    {
                                        // Both TLS and plain fallback timed out sequentially -> stop immediately.
                                        last_err = Some(tls_err.message);
                                        break;
                                    }
                                    let combined_kind = if plain_err.kind
                                        == RelayProbeFailureKind::Deterministic
                                        || tls_err.kind == RelayProbeFailureKind::Deterministic
                                    {
                                        RelayProbeFailureKind::Deterministic
                                    } else if plain_err.kind == RelayProbeFailureKind::Timeout
                                        || tls_err.kind == RelayProbeFailureKind::Timeout
                                    {
                                        RelayProbeFailureKind::Timeout
                                    } else {
                                        RelayProbeFailureKind::Transient
                                    };
                                    Err(RelayProbeError {
                                        kind: combined_kind,
                                        message: tls_err.message,
                                    })
                                }
                            }
                        }
                    }
                    Err(tls_err) => Err(tls_err),
                }
            }
        };

        match attempt_res {
            Ok(ms) => {
                consecutive_timeouts = 0;
                samples.push(ms);
            }
            Err(err) => {
                last_err = Some(err.message);
                match err.kind {
                    RelayProbeFailureKind::Deterministic => {
                        if samples.is_empty() {
                            return Err(last_err.unwrap_or_else(|| "中转连接失败".to_string()));
                        }
                        break;
                    }
                    RelayProbeFailureKind::Timeout => {
                        consecutive_timeouts += 1;
                        if consecutive_timeouts >= 2 {
                            break;
                        }
                    }
                    RelayProbeFailureKind::Transient => {
                        consecutive_timeouts = 0;
                    }
                }
            }
        }

        if attempt + 1 < MAX_SAMPLES && samples.len() < MAX_SAMPLES {
            let after_remaining = TOTAL_BUDGET.saturating_sub(total_started.elapsed());
            if after_remaining <= SAMPLE_GAP + MIN_ATTEMPT_BUDGET {
                break;
            }
            tokio::time::sleep(SAMPLE_GAP).await;
        }
    }

    if let Some(stable_ms) = select_stable_relay_rtt_ms(&samples) {
        return Ok(stable_ms);
    }
    Err(last_err.unwrap_or_else(|| "未测得有效的端到端延迟".to_string()))
}
