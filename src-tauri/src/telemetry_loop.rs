//! Background telemetry event forwarders and OS ProxyGuard loop.
//!
//! Forwards Mihomo `/traffic`, `/memory`, `/connections`, and `/logs` streams to visible GUI
//! windows and throttled tray visuals, pauses `/connections` polling while hidden/windowless,
//! and runs the periodic cross-platform system-proxy drift guard.

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[cfg(not(target_os = "windows"))]
use catcloud_core::platform::default_platform;
use tauri::{Emitter, Manager};

use crate::app_log;
use crate::commands::{self, AppState, TrafficEventPayload};
use crate::lifecycle;
use crate::tray;

pub(crate) fn spawn_proxy_guard(app: &tauri::AppHandle) {
    let app_h = app.clone();
    tauri::async_runtime::spawn(async move {
        loop {
            let interval_sec = {
                let Some(st) = app_h.try_state::<AppState>() else {
                    break;
                };
                if st.shutting_down.load(Ordering::SeqCst) {
                    break;
                }
                st.snapshot_config()
                    .system_proxy
                    .proxy_guard
                    .interval_sec
                    .clamp(5, 120)
            };

            tokio::time::sleep(Duration::from_secs(interval_sec)).await;

            let Some(st) = app_h.try_state::<AppState>() else {
                break;
            };
            if st.shutting_down.load(Ordering::SeqCst) {
                break;
            }
            // Skip tick while a config/proxy/TUN transition or core reload is in progress so
            // ProxyGuard never reports spurious drift mid-transition.
            let Ok(_cfg_guard) = Arc::clone(&st.config_transition_lock).try_lock_owned() else {
                continue;
            };
            let cfg = st.snapshot_config();
            if !(cfg.system_proxy.enabled && cfg.system_proxy.proxy_guard.enabled) {
                continue;
            }
            if !st.adapter.has_live_controller().await {
                continue;
            }

            let app_blocking = app_h.clone();
            let _ = tokio::task::spawn_blocking(move || {
                let Some(st) = app_blocking.try_state::<AppState>() else {
                    return;
                };
                let _proxy_guard = st
                    .system_proxy_lock
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if st.shutting_down.load(Ordering::SeqCst) {
                    return;
                }
                let latest_cfg = st.snapshot_config();
                if !(latest_cfg.system_proxy.enabled
                    && latest_cfg.system_proxy.proxy_guard.enabled)
                {
                    return;
                }
                let rt = st.snapshot_runtime();
                let port = if rt.running {
                    rt.mixed_port
                } else {
                    latest_cfg.mixed_port
                };
                let expected = latest_cfg.system_proxy.to_platform_spec("127.0.0.1", port);

                #[cfg(target_os = "windows")]
                {
                    let plat = catcloud_core::platform::windows::WindowsPlatform::new();
                    match plat.proxy_guard_tick(&expected) {
                        Ok(report) if report.drifted => {
                            let reason = report
                                .reason
                                .unwrap_or_else(|| "检测到外部程序篡改系统代理".to_string());
                            st.log_app_event(
                                "warning",
                                "代理守护",
                                &format!(
                                    "ProxyGuard 检测到系统代理偏离（{reason}），已自动恢复至 127.0.0.1:{port}"
                                ),
                            );
                        }
                        Ok(_) => {}
                        Err(err) => {
                            tracing::debug!("proxy_guard_tick failed: {err}");
                        }
                    }
                }

                #[cfg(not(target_os = "windows"))]
                {
                    let plat = default_platform();
                    match plat.read_system_proxy() {
                        Ok(observed) => {
                            let drifted = observed.enabled != expected.enabled
                                || (expected.enabled
                                    && (observed.pac_url != expected.pac_url
                                        || (expected.pac_url.is_none()
                                            && (observed.host != expected.host
                                                || observed.port != expected.port))));
                            if drifted {
                                if let Err(err) = plat.apply_system_proxy(&expected) {
                                    tracing::debug!("proxy_guard_tick repair failed: {err}");
                                } else {
                                    st.log_app_event(
                                        "warning",
                                        "代理守护",
                                        &format!(
                                            "ProxyGuard 检测到系统代理偏离，已自动恢复至 127.0.0.1:{port}"
                                        ),
                                    );
                                }
                            }
                        }
                        Err(err) => {
                            tracing::debug!("proxy_guard_tick read failed: {err}");
                        }
                    }
                }
            })
            .await;
        }
    });
}

struct TelemetryForwarderState {
    observed_gen: u64,
    auth_up_total: u64,
    auth_down_total: u64,
    delta_up_since_snap: u64,
    delta_down_since_snap: u64,
    emitted_up_total: u64,
    emitted_down_total: u64,
    core_mem_bytes: u64,
    active_connections: usize,
    tunnel_connections: usize,
    last_traffic_at: Option<Instant>,
    was_window_visible: bool,
}

impl TelemetryForwarderState {
    fn new(observed_gen: u64, initially_visible: bool) -> Self {
        Self {
            observed_gen,
            auth_up_total: 0,
            auth_down_total: 0,
            delta_up_since_snap: 0,
            delta_down_since_snap: 0,
            emitted_up_total: 0,
            emitted_down_total: 0,
            core_mem_bytes: 0,
            active_connections: 0,
            tunnel_connections: 0,
            last_traffic_at: None,
            was_window_visible: initially_visible,
        }
    }

    fn reset_if_gen_changed(&mut self, cur_gen: u64) {
        if cur_gen != self.observed_gen {
            self.observed_gen = cur_gen;
            self.auth_up_total = 0;
            self.auth_down_total = 0;
            self.delta_up_since_snap = 0;
            self.delta_down_since_snap = 0;
            self.emitted_up_total = 0;
            self.emitted_down_total = 0;
            self.core_mem_bytes = 0;
            self.active_connections = 0;
            self.tunnel_connections = 0;
            self.last_traffic_at = None;
        }
    }

    /// Record latest window visibility and return `true` when transitioning hidden -> visible.
    fn observe_window_visibility(&mut self, visible: bool) -> bool {
        let became_visible = !self.was_window_visible && visible;
        self.was_window_visible = visible;
        became_visible
    }

    /// Compute monotonic cumulative `(up, down)` totals for the current session without ever
    /// stepping backwards relative to previously emitted values.
    fn effective_totals_monotonic(&mut self) -> (u64, u64) {
        let up = self
            .auth_up_total
            .saturating_add(self.delta_up_since_snap)
            .max(self.emitted_up_total);
        let down = self
            .auth_down_total
            .saturating_add(self.delta_down_since_snap)
            .max(self.emitted_down_total);
        self.emitted_up_total = up;
        self.emitted_down_total = down;
        (up, down)
    }

    /// Reconcile against Mihomo's authoritative `/connections` snapshot while keeping reported
    /// session totals monotonic (never jumping backwards after long hidden-window delta periods).
    fn reconcile_connections_totals(
        &mut self,
        snap_upload_total: u64,
        snap_download_total: u64,
    ) -> (u64, u64) {
        let next_up = snap_upload_total
            .max(self.auth_up_total)
            .max(self.emitted_up_total);
        let next_down = snap_download_total
            .max(self.auth_down_total)
            .max(self.emitted_down_total);
        self.auth_up_total = next_up;
        self.auth_down_total = next_down;
        self.delta_up_since_snap = 0;
        self.delta_down_since_snap = 0;
        self.emitted_up_total = next_up;
        self.emitted_down_total = next_down;
        (next_up, next_down)
    }
}

const WARN_FOLD_WINDOW: Duration = Duration::from_secs(10);
const WARN_FOLD_BURST_ALLOW: usize = 5;
const WARN_FOLD_MAX_BUCKETS: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
struct FoldedWarnSummary {
    timestamp: String,
    level: String,
    message: String,
    #[cfg_attr(not(test), allow(dead_code))]
    suppressed: usize,
}

#[derive(Debug, Clone)]
struct WarnFoldBucket {
    window_start: Instant,
    in_window: usize,
    suppressed: usize,
    sample: String,
    last_ts: String,
    highest_level: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct WarnObserveOutcome {
    should_write_line: bool,
    summaries: Vec<FoldedWarnSummary>,
}

#[derive(Debug, Default)]
struct MihomoWarnFolder {
    buckets: HashMap<String, WarnFoldBucket>,
}

fn trim_token_punct(s: &str) -> &str {
    s.trim_start_matches(|c: char| matches!(c, '"' | '\'' | '('))
        .trim_end_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | ')' | ':'))
}

fn extract_go_net_op_right(s: &str) -> Option<&str> {
    let bytes = s.as_bytes();
    for (pos, _) in s.rmatch_indices("->") {
        if pos == 0 || pos + 2 >= bytes.len() {
            continue;
        }
        // Exclude `-->` and spaced arrows such as ` -> DIRECT`.
        if bytes[pos - 1] == b'-'
            || bytes[pos - 1].is_ascii_whitespace()
            || bytes[pos + 2].is_ascii_whitespace()
        {
            continue;
        }
        // Require the left side to look like `ip:ephemeral_port` or `[ipv6]:ephemeral_port`.
        if !bytes[pos - 1].is_ascii_digit() {
            continue;
        }
        let token_start = s[..pos]
            .rfind(|c: char| c.is_ascii_whitespace() || matches!(c, '"' | '\'' | '(' | ','))
            .map(|i| i + 1)
            .unwrap_or(0);
        if s[token_start..pos].contains(':') {
            return Some(&s[pos + 2..]);
        }
    }
    None
}

fn strip_dns_resolve_qname(lower: &str) -> String {
    let bytes = lower.as_bytes();
    let needle = "resolve ";
    let mut search_from = 0usize;
    while let Some(rel) = lower[search_from..].find(needle) {
        let pos = search_from + rel;
        let prev_ok =
            pos == 0 || !(bytes[pos - 1].is_ascii_alphanumeric() || bytes[pos - 1] == b'_');
        if prev_ok {
            let after_kw = pos + needle.len();
            let rest = lower[after_kw..].trim_start();
            let token_end = rest
                .find(|c: char| c.is_whitespace() || c == ':')
                .unwrap_or(rest.len());
            let token = &rest[..token_end];
            if !token.is_empty()
                && !matches!(token, "via" | "failed" | "error" | "to" | "from")
            {
                let mut out = String::with_capacity(lower.len());
                out.push_str(&lower[..after_kw]);
                out.push_str(rest[token_end..].trim_start());
                return out;
            }
            return lower.to_string();
        }
        search_from = pos + needle.len();
    }
    lower.to_string()
}

fn extract_dns_upstream(cleaned_lower: &str) -> String {
    if let Some(pos) = cleaned_lower.find(" via ") {
        let rest = cleaned_lower[pos + " via ".len()..].trim_start();
        if let Some(raw_token) = rest.split_whitespace().next() {
            let no_query = raw_token.split('?').next().unwrap_or(raw_token);
            let mut token = trim_token_punct(no_query);
            if !token.contains('[') {
                token = token.trim_end_matches(']');
            }
            if !token.is_empty() {
                return token.chars().take(64).collect();
            }
        }
    }

    for scheme in [
        "https://", "tls://", "quic://", "http://", "tcp://", "udp://", "dhcp://",
    ] {
        if let Some(pos) = cleaned_lower.find(scheme) {
            let rest = &cleaned_lower[pos..];
            let end = rest
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ',' | ';' | '?')
                })
                .unwrap_or(rest.len());
            let mut candidate = rest[..end].trim_end_matches(':');
            if !candidate.contains('[') {
                candidate = candidate.trim_end_matches(']');
            }
            if candidate.len() > scheme.len() {
                return candidate.chars().take(64).collect();
            }
        }
    }

    if let Some(pos) = cleaned_lower.find("dial ") {
        let rest = cleaned_lower[pos + "dial ".len()..].trim_start();
        let mut parts = rest.split_whitespace();
        if let (Some(proto), Some(raw_addr)) = (parts.next(), parts.next()) {
            if matches!(proto, "tcp" | "tcp4" | "tcp6" | "udp" | "udp4" | "udp6") {
                let addr = trim_token_punct(raw_addr);
                let remote = extract_go_net_op_right(addr).unwrap_or(addr);
                let remote = trim_token_punct(remote);
                if !remote.is_empty() && remote != "lookup" {
                    return remote.chars().take(64).collect();
                }
            }
        }
    }

    for (needle, label) in [
        ("direct-nameserver", "direct-nameserver"),
        ("direct_nameserver", "direct-nameserver"),
        ("proxy-server-nameserver", "proxy-server-nameserver"),
        ("proxy_server_nameserver", "proxy-server-nameserver"),
        ("default-nameserver", "default-nameserver"),
        ("default_nameserver", "default-nameserver"),
        ("fallback", "fallback"),
        ("nameserver", "nameserver"),
    ] {
        if cleaned_lower.contains(needle) {
            return label.to_string();
        }
    }

    "unknown".to_string()
}

fn extract_dns_err_kind(cleaned_lower: &str) -> String {
    let err_scope = cleaned_lower
        .split_once("failed:")
        .or_else(|| cleaned_lower.split_once("error:"))
        .map(|(_, rhs)| rhs.trim())
        .unwrap_or(cleaned_lower);

    if err_scope.contains("x509")
        || err_scope.contains("failed to verify certificate")
        || err_scope.contains("cannot validate certificate")
    {
        return "x509".to_string();
    }
    if err_scope.contains("i/o timeout")
        || err_scope.contains("deadline exceeded")
        || err_scope.contains("timed out")
        || err_scope.contains("timeout")
    {
        return "i/o timeout".to_string();
    }
    if err_scope.contains("unreachable network")
        || err_scope.contains("network is unreachable")
        || err_scope.contains("no route to host")
        || err_scope.contains("unreachable")
    {
        return "unreachable network".to_string();
    }
    if err_scope.contains("interface not found") {
        return "interface not found".to_string();
    }
    if err_scope.contains("operation was canceled")
        || err_scope.contains("context canceled")
        || err_scope.contains("canceled")
    {
        return "operation was canceled".to_string();
    }
    if err_scope.contains("eof") {
        return "eof".to_string();
    }

    let tail = err_scope
        .rsplit(':')
        .next()
        .unwrap_or(err_scope)
        .trim()
        .trim_end_matches('.');
    if tail.is_empty() {
        "error".to_string()
    } else {
        tail.chars().take(40).collect()
    }
}

fn is_leading_local_addr_port(token: &str) -> bool {
    let cleaned = token.trim_end_matches(':');
    if let Some(port) = cleaned.strip_prefix(':') {
        return !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit());
    }
    let Some((host, port)) = cleaned.rsplit_once(':') else {
        return false;
    };
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    host == "127.0.0.1"
        || host == "0.0.0.0"
        || host == "[::1]"
        || host == "[::]"
        || host.starts_with("198.18.")
        || host.starts_with("198.19.")
        || host.starts_with("10.")
        || host.starts_with("192.168.")
        || is_rfc1918_172_host(host)
}

fn is_rfc1918_172_host(host: &str) -> bool {
    let Some(rest) = host.strip_prefix("172.") else {
        return false;
    };
    let Some((second, _)) = rest.split_once('.') else {
        return false;
    };
    second
        .parse::<u8>()
        .is_ok_and(|octet| (16..=31).contains(&octet))
}

/// Strip dynamic `dial <proto> <addr>:<port>:` target addresses inside Mihomo error tails so
/// upstream outages across dozens of destination hosts fold cleanly into a single bucket.
fn strip_dial_target_addr(err_tail: &str) -> String {
    let mut cur = err_tail.trim();
    if let Some(after_dial) = cur.strip_prefix("dial ") {
        let mut parts = after_dial.split_whitespace();
        if let (Some(proto), Some(addr_tok)) = (parts.next(), parts.next()) {
            if matches!(proto, "tcp" | "tcp4" | "tcp6" | "udp" | "udp4" | "udp6") {
                if let Some(colon_pos) = after_dial.find(addr_tok).map(|p| p + addr_tok.len()) {
                    let rest = after_dial[colon_pos..].trim_start_matches(':').trim();
                    if !rest.is_empty() {
                        return format!("dial {proto}: {rest}");
                    }
                }
            }
        }
    }
    cur = strip_leading_local_port_noise(cur);
    cur.to_string()
}

fn strip_leading_local_port_noise(s: &str) -> &str {
    let mut cur = s.trim();
    for tag in ["[tcp]", "[udp]"] {
        if let Some(rest) = cur.strip_prefix(tag) {
            cur = rest.trim_start();
            break;
        }
    }
    if let Some(space_idx) = cur.find(char::is_whitespace) {
        let first = &cur[..space_idx];
        let rest = cur[space_idx..].trim_start();
        if !rest.is_empty() && is_leading_local_addr_port(first) {
            return rest;
        }
    }
    cur
}

/// Normalize high-frequency Mihomo warnings/errors into stable low-cardinality fold keys.
/// Returns `None` for non-spam warnings so they are persisted directly without disturbing
/// active fold buckets.
fn normalize_warn_signature(payload: &str) -> Option<String> {
    let lower = payload.to_ascii_lowercase();

    // Category 1: `[TUN]` interface / routing failures — strip 5-tuple & ephemeral ports completely.
    if lower.contains("[tun]")
        && (lower.contains("auto detect interface")
            || lower.contains("get empty name")
            || lower.contains("interface not found")
            || lower.contains("unreachable")
            || lower.contains("no route to host")
            || lower.contains("failed"))
    {
        if lower.contains("auto detect interface") {
            return Some("tun:auto_detect_interface".to_string());
        }
        if lower.contains("interface not found") {
            return Some("tun:interface_not_found".to_string());
        }
        if lower.contains("unreachable") || lower.contains("no route to host") {
            return Some("tun:unreachable_network".to_string());
        }
        return Some("tun:error".to_string());
    }

    // Category 2: `[DNS]` upstream failures — strip dynamic `resolve <qname>` and fold by
    // `<upstream>|<err_kind>` so random query domains cannot explode bucket count.
    if lower.contains("[dns]")
        && (lower.contains("failed")
            || lower.contains("timeout")
            || lower.contains("error")
            || lower.contains("unreachable")
            || lower.contains("interface not found")
            || lower.contains("eof")
            || lower.contains("canceled"))
    {
        let cleaned = strip_dns_resolve_qname(&lower);
        let upstream = extract_dns_upstream(&cleaned);
        let err_kind = extract_dns_err_kind(&cleaned);
        return Some(format!("dns:{upstream}|{err_kind}"));
    }

    // Category 3: Connection / dial failures — strip `-->` target host/port when followed by
    // `error:` / `connect error:`, strip Go `net.OpError` `local:ephemeral->remote:port` source
    // side, and strip leading local/Fake-IP/RFC1918 port noise so dead upstream storms across
    // dozens of domains never explode the 16-bucket cap or evict concurrent DNS/TUN buckets.
    if lower.contains("failed to create session")
        || lower.contains("connect error:")
        || lower.contains("dial ")
        || lower.contains("eof")
        || lower.contains("interface not found")
        || lower.contains("unreachable network")
        || lower.contains("network is unreachable")
        || lower.contains("no route to host")
    {
        let has_double_arrow = lower.contains("-->");
        let after_double_arrow = lower
            .rsplit("-->")
            .next()
            .unwrap_or(lower.as_str())
            .trim();
        let normalized_body = if has_double_arrow {
            if let Some((_, err_rhs)) = after_double_arrow
                .split_once("connect error:")
                .or_else(|| after_double_arrow.split_once(" error:"))
            {
                let rhs = err_rhs.trim();
                let rhs_no_src = extract_go_net_op_right(rhs).unwrap_or(rhs).trim();
                strip_dial_target_addr(rhs_no_src)
            } else {
                let after_op_arrow = extract_go_net_op_right(after_double_arrow)
                    .unwrap_or(after_double_arrow)
                    .trim();
                strip_leading_local_port_noise(after_op_arrow).to_string()
            }
        } else {
            let after_op_arrow = extract_go_net_op_right(after_double_arrow)
                .unwrap_or(after_double_arrow)
                .trim();
            strip_leading_local_port_noise(after_op_arrow).to_string()
        };
        let tail: String = normalized_body.chars().take(96).collect();
        return Some(format!("conn:{tail}"));
    }

    None
}

impl MihomoWarnFolder {
    fn new() -> Self {
        Self {
            buckets: HashMap::new(),
        }
    }

    #[cfg(test)]
    fn bucket_count(&self) -> usize {
        self.buckets.len()
    }

    fn normalize_bucket_level(level: &str) -> &'static str {
        if app_log::normalize_log_level(level) == "error" {
            "error"
        } else {
            "warning"
        }
    }

    fn bucket_to_summary(bucket: WarnFoldBucket) -> Option<FoldedWarnSummary> {
        if bucket.suppressed == 0 {
            return None;
        }
        let timestamp = if bucket.last_ts.trim().is_empty() {
            chrono::Utc::now().to_rfc3339()
        } else {
            bucket.last_ts
        };
        let message = format!(
            "[同类告警已折叠 {} 条，样本：{}]",
            bucket.suppressed, bucket.sample
        );
        Some(FoldedWarnSummary {
            timestamp,
            level: bucket.highest_level,
            message,
            suppressed: bucket.suppressed,
        })
    }

    /// Reclaim all buckets whose 10s window has elapsed; cold buckets (`suppressed == 0`) are
    /// silently dropped without emitting empty summaries.
    fn flush_expired(&mut self, now: Instant) -> Vec<FoldedWarnSummary> {
        let expired_keys: Vec<String> = self
            .buckets
            .iter()
            .filter(|(_, b)| now.saturating_duration_since(b.window_start) >= WARN_FOLD_WINDOW)
            .map(|(k, _)| k.clone())
            .collect();
        if expired_keys.is_empty() {
            return Vec::new();
        }
        let mut expired_buckets: Vec<(Instant, String, WarnFoldBucket)> =
            Vec::with_capacity(expired_keys.len());
        for key in expired_keys {
            if let Some(bucket) = self.buckets.remove(&key) {
                expired_buckets.push((bucket.window_start, key, bucket));
            }
        }
        expired_buckets.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        expired_buckets
            .into_iter()
            .filter_map(|(_, _, bucket)| Self::bucket_to_summary(bucket))
            .collect()
    }

    /// Earliest flush deadline among buckets that actually suppressed >= 1 log line.
    /// Returns `None` when idle or only cold buckets exist so `tokio::select!` sleeps with zero
    /// timer wakeups.
    fn next_flush_deadline(&self) -> Option<Instant> {
        self.buckets
            .values()
            .filter(|b| b.suppressed > 0)
            .map(|b| b.window_start + WARN_FOLD_WINDOW)
            .min()
    }

    /// Drain all buckets (used on stream shutdown) and return deterministic summaries for those
    /// that suppressed at least one line.
    fn flush_all(&mut self) -> Vec<FoldedWarnSummary> {
        let mut all: Vec<(Instant, String, WarnFoldBucket)> = self
            .buckets
            .drain()
            .map(|(k, b)| (b.window_start, k, b))
            .collect();
        all.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        all.into_iter()
            .filter_map(|(_, _, bucket)| Self::bucket_to_summary(bucket))
            .collect()
    }

    fn observe(
        &mut self,
        level: &str,
        payload: &str,
        timestamp: &str,
        now: Instant,
    ) -> WarnObserveOutcome {
        // Always reclaim expired buckets first so cold buckets never occupy slots or evict active spam.
        let mut summaries = self.flush_expired(now);

        let Some(key) = normalize_warn_signature(payload) else {
            return WarnObserveOutcome {
                should_write_line: true,
                summaries,
            };
        };

        let incoming_level = Self::normalize_bucket_level(level);

        if let Some(bucket) = self.buckets.get_mut(&key) {
            if incoming_level == "error" {
                bucket.highest_level = "error".to_string();
            }
            bucket.in_window += 1;
            bucket.last_ts = timestamp.to_string();
            let should_write_line = if bucket.in_window > WARN_FOLD_BURST_ALLOW {
                bucket.suppressed += 1;
                false
            } else {
                true
            };
            return WarnObserveOutcome {
                should_write_line,
                summaries,
            };
        }

        if self.buckets.len() >= WARN_FOLD_MAX_BUCKETS {
            if let Some(oldest_key) = self
                .buckets
                .iter()
                .min_by(|(ka, ba), (kb, bb)| {
                    ba.window_start
                        .cmp(&bb.window_start)
                        .then_with(|| ka.cmp(kb))
                })
                .map(|(k, _)| k.clone())
            {
                if let Some(evicted) = self.buckets.remove(&oldest_key) {
                    if let Some(summary) = Self::bucket_to_summary(evicted) {
                        summaries.push(summary);
                    }
                }
            }
        }

        self.buckets.insert(
            key,
            WarnFoldBucket {
                window_start: now,
                in_window: 1,
                suppressed: 0,
                sample: payload.chars().take(120).collect(),
                last_ts: timestamp.to_string(),
                highest_level: incoming_level.to_string(),
            },
        );

        WarnObserveOutcome {
            should_write_line: true,
            summaries,
        }
    }
}

fn write_folded_summaries(st: &AppState, summaries: Vec<FoldedWarnSummary>) {
    for summary in summaries {
        st.app_logger.append_formatted(
            &summary.timestamp,
            &summary.level,
            "mihomo",
            &summary.message,
        );
    }
}

fn persist_folded_summaries(app_h: &tauri::AppHandle, summaries: Vec<FoldedWarnSummary>) {
    if summaries.is_empty() {
        return;
    }
    if let Some(st) = app_h.try_state::<AppState>() {
        write_folded_summaries(&st, summaries);
    }
}

fn is_domestic_im_bypass_learning_enabled(cfg: &catcloud_core::models::AppConfig) -> bool {
    cfg.tun.enabled
        && catcloud_core::core_adapter::config_compiler::is_effective_domestic_im_tun_bypass_enabled(
            cfg,
        )
}

/// Gate for low-frequency hidden-window `/connections` polling: skips controller access entirely
/// when the domestic IM/remote-desktop TUN bypass learning feature is disabled or TUN is inactive.
fn should_poll_hidden_im_bypass(
    im_due: bool,
    runtime_running: bool,
    tun_active_in_core: bool,
    cfg: &catcloud_core::models::AppConfig,
) -> bool {
    im_due && runtime_running && tun_active_in_core && is_domestic_im_bypass_learning_enabled(cfg)
}

/// Shared session-generation guard for both visible and hidden `/connections` fetches: rejects
/// snapshots whose async fetch spanned a core restart (`cur_gen != req_gen`) or completed after
/// the core stopped.
fn should_accept_connections_snapshot_for_session(
    req_gen: u64,
    cur_gen: u64,
    runtime_running: bool,
) -> bool {
    cur_gen == req_gen && runtime_running
}

/// Post-`await` guard before feeding a fetched `/connections` snapshot into the domestic IM bypass
/// learning cache: enforces both core session generation continuity and live TUN/switch state.
fn should_accept_im_bypass_snapshot(
    req_gen: u64,
    cur_gen: u64,
    runtime_running: bool,
    tun_active_in_core: bool,
    cfg: &catcloud_core::models::AppConfig,
) -> bool {
    should_accept_connections_snapshot_for_session(req_gen, cur_gen, runtime_running)
        && tun_active_in_core
        && is_domestic_im_bypass_learning_enabled(cfg)
}

pub(crate) fn spawn_telemetry_forwarders(app: &tauri::AppHandle, state: &AppState) {
    // 1. Traffic & memory forwarder -> emits `catcloud://traffic` only while a GUI window is
    // visible & unminimized, pauses `/connections` polling while hidden/minimized, and updates
    // throttled tray tooltip.
    {
        let app_h = app.clone();
        let mut rx_traffic = state.telemetry.subscribe_traffic();
        let mut rx_memory = state.telemetry.subscribe_memory();
        let initial_gen: u64 = state.core_session_generation();
        tauri::async_runtime::spawn(async move {
            // Track Mihomo's authoritative cumulative totals from `/connections` separately from
            // intra-poll 1Hz `/traffic` deltas so the two sources NEVER double-count each other.
            let initially_visible = lifecycle::has_visible_gui_window(&app_h);
            let mut session = TelemetryForwarderState::new(initial_gen, initially_visible);
            let mut last_tray_sync = Instant::now();
            let mut last_im_observe_at: Option<Instant> = None;
            let mut conn_poll = tokio::time::interval(Duration::from_secs(2));
            conn_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            let maybe_observe_im_bypass = |st: &AppState,
                                           cfg: &catcloud_core::models::AppConfig,
                                           conns: &[catcloud_core::core_adapter::ActiveConnection]| {
                if !is_domestic_im_bypass_learning_enabled(cfg) {
                    return;
                }
                let observed = catcloud_core::core_adapter::domestic_im_bypass::extract_observed_domestic_bypass_targets(conns);
                if observed.is_empty() {
                    return;
                }
                let data_dir = st.paths.root_data_dir.clone();
                let runtime_dir = st.paths.runtime_dir.clone();
                let fake_ip_range = cfg.dns.fake_ip_range.trim().to_string();
                let logger = Arc::clone(&st.app_logger);
                let _ = tokio::task::spawn_blocking(move || {
                    let fake_ranges: Vec<&str> = if fake_ip_range.is_empty() {
                        Vec::new()
                    } else {
                        vec![fake_ip_range.as_str()]
                    };
                    let res = catcloud_core::core_adapter::domestic_im_bypass::record_observed_domestic_bypass_targets(
                        &data_dir,
                        &runtime_dir,
                        &fake_ranges,
                        &observed,
                    );
                    if res.changed && res.added_count > 0 {
                        logger.append_line(
                            "info",
                            "虚拟网卡",
                            &format!(
                                "运行态自动识别到 {} 个新的国内 IM/远控直连网段并已写入绕过缓存（总计 {} 条，将在下次开启或重载虚拟网卡时自动生效）",
                                res.added_count, res.total_count
                            ),
                        );
                    }
                });
            };

            loop {
                tokio::select! {
                    _ = conn_poll.tick() => {
                        let has_visible_window = lifecycle::has_visible_gui_window(&app_h);
                        let _ = session.observe_window_visibility(has_visible_window);
                        if let Some(st) = app_h.try_state::<AppState>() {
                            session.reset_if_gen_changed(st.core_session_generation());
                            let traffic_quiet = session
                                .last_traffic_at
                                .is_none_or(|t| t.elapsed() >= Duration::from_secs(3));
                            if !has_visible_window {
                                if traffic_quiet {
                                    let mut cleared_rate = false;
                                    if let Ok(mut m) = st.cached_metrics.write() {
                                        if m.up_bps != 0 || m.down_bps != 0 {
                                            m.up_bps = 0;
                                            m.down_bps = 0;
                                            cleared_rate = true;
                                        }
                                    }
                                    if cleared_rate {
                                        let _ = tray::sync_tray_visual(
                                            &app_h,
                                            &commands::build_tray_visual_state(&st),
                                        );
                                    }
                                }
                                // Low-frequency background check (every 5 minutes) when hidden in
                                // tray so built-in carrier IM IP pools (e.g. NTQQ after Wi-Fi
                                // roaming) are still harvested cleanly with near-zero overhead.
                                // Check the bypass switch BEFORE hitting the controller, and verify
                                // core session generation AFTER `await` so snapshots spanning a
                                // core restart are discarded instead of polluting the new session.
                                let im_due = last_im_observe_at
                                    .is_none_or(|t| t.elapsed() >= Duration::from_secs(300));
                                let pre_rt = st.snapshot_runtime();
                                let pre_cfg = st.snapshot_config();
                                if should_poll_hidden_im_bypass(
                                    im_due,
                                    pre_rt.running,
                                    pre_rt.tun_active_in_core,
                                    &pre_cfg,
                                ) && st.adapter.has_live_controller().await
                                {
                                    let req_gen = st.core_session_generation();
                                    if let Ok(snap) = st.adapter.list_connections().await {
                                        let cur_gen = st.core_session_generation();
                                        let post_rt = st.snapshot_runtime();
                                        let post_cfg = st.snapshot_config();
                                        if !should_accept_connections_snapshot_for_session(
                                            req_gen,
                                            cur_gen,
                                            post_rt.running,
                                        ) {
                                            session.reset_if_gen_changed(cur_gen);
                                            continue;
                                        }
                                        session.reset_if_gen_changed(cur_gen);
                                        if should_accept_im_bypass_snapshot(
                                            req_gen,
                                            cur_gen,
                                            post_rt.running,
                                            post_rt.tun_active_in_core,
                                            &post_cfg,
                                        ) {
                                            last_im_observe_at = Some(Instant::now());
                                            maybe_observe_im_bypass(
                                                &st,
                                                &post_cfg,
                                                &snap.connections,
                                            );
                                        }
                                    }
                                }
                                continue;
                            }
                            if st.adapter.has_live_controller().await && st.snapshot_runtime().running {
                                let req_gen = st.core_session_generation();
                                if let Ok(snap) = st.adapter.list_connections().await {
                                    let cur_gen = st.core_session_generation();
                                    let post_rt = st.snapshot_runtime();
                                    if !should_accept_connections_snapshot_for_session(
                                        req_gen,
                                        cur_gen,
                                        post_rt.running,
                                    ) {
                                        session.reset_if_gen_changed(cur_gen);
                                        continue;
                                    }
                                    session.reset_if_gen_changed(cur_gen);
                                    let post_cfg = st.snapshot_config();
                                    if last_im_observe_at
                                        .is_none_or(|t| t.elapsed() >= Duration::from_secs(60))
                                        && should_accept_im_bypass_snapshot(
                                            req_gen,
                                            cur_gen,
                                            post_rt.running,
                                            post_rt.tun_active_in_core,
                                            &post_cfg,
                                        )
                                    {
                                        last_im_observe_at = Some(Instant::now());
                                        maybe_observe_im_bypass(&st, &post_cfg, &snap.connections);
                                    }
                                    let conn_summary =
                                        commands::summarize_connections(&snap.connections);
                                    session.active_connections = conn_summary.app_connections;
                                    session.tunnel_connections = conn_summary.tunnel_connections;
                                    if snap.memory > 0 {
                                        session.core_mem_bytes = snap.memory;
                                    }
                                    let (up_total, down_total) = session
                                        .reconcile_connections_totals(
                                            snap.upload_total,
                                            snap.download_total,
                                        );
                                    let quiet_now = session
                                        .last_traffic_at
                                        .is_none_or(|t| t.elapsed() >= Duration::from_secs(3));
                                    if let Ok(mut m) = st.cached_metrics.write() {
                                        m.up_total_bytes = up_total;
                                        m.down_total_bytes = down_total;
                                        m.core_mem_bytes = session.core_mem_bytes;
                                        m.app_connections = conn_summary.app_connections;
                                        m.tunnel_connections = conn_summary.tunnel_connections;
                                        m.direct_connections = conn_summary.direct_connections;
                                        m.proxied_connections = conn_summary.proxied_connections;
                                        if quiet_now {
                                            m.up_bps = 0;
                                            m.down_bps = 0;
                                        }
                                    }
                                    // Only emit a zero-rate heartbeat if `/traffic` WS has been quiet,
                                    // avoiding duplicate points or replaying stale spike rates.
                                    if quiet_now && lifecycle::has_visible_gui_window(&app_h) {
                                        let payload = TrafficEventPayload {
                                            up_bps: 0,
                                            down_bps: 0,
                                            up_total_bytes: up_total,
                                            down_total_bytes: down_total,
                                            active_connections: session.active_connections,
                                            tunnel_connections: session.tunnel_connections,
                                            core_memory_mb: (session.core_mem_bytes as f64) / (1024.0 * 1024.0),
                                            timestamp_ms: chrono::Utc::now().timestamp_millis(),
                                        };
                                        let _ = app_h.emit(commands::EVENT_TRAFFIC, payload);
                                        if last_tray_sync.elapsed() >= Duration::from_secs(3) {
                                            last_tray_sync = Instant::now();
                                            let _ = tray::sync_tray_visual(
                                                &app_h,
                                                &commands::build_tray_visual_state(&st),
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                    res = rx_memory.recv() => match res {
                        Ok(mem) => {
                            if let Some(st) = app_h.try_state::<AppState>() {
                                session.reset_if_gen_changed(st.core_session_generation());
                                if mem.inuse > 0 {
                                    session.core_mem_bytes = mem.inuse;
                                }
                                if let Ok(mut m) = st.cached_metrics.write() {
                                    m.core_mem_bytes = session.core_mem_bytes;
                                }
                            } else if mem.inuse > 0 {
                                session.core_mem_bytes = mem.inuse;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    },
                    res = rx_traffic.recv() => match res {
                        Ok(tick) => {
                            if let Some(st) = app_h.try_state::<AppState>() {
                                session.reset_if_gen_changed(st.core_session_generation());
                                if !st.snapshot_runtime().running {
                                    continue;
                                }
                                session.last_traffic_at = Some(Instant::now());
                                session.delta_up_since_snap = session.delta_up_since_snap.saturating_add(tick.up);
                                session.delta_down_since_snap = session.delta_down_since_snap.saturating_add(tick.down);
                                let has_visible_window = lifecycle::has_visible_gui_window(&app_h);
                                let became_visible = session.observe_window_visibility(has_visible_window);
                                if became_visible && st.adapter.has_live_controller().await {
                                    // Immediately reconcile `/connections` on hidden -> visible transition
                                    // so the first frame pushed to the reopened capsule/main window never
                                    // shows stale frozen connection counts or jumps backwards 2s later.
                                    let req_gen = st.core_session_generation();
                                    if let Ok(Ok(snap)) = tokio::time::timeout(
                                        Duration::from_millis(400),
                                        st.adapter.list_connections(),
                                    )
                                    .await
                                    {
                                        let cur_gen = st.core_session_generation();
                                        if cur_gen == req_gen && st.snapshot_runtime().running {
                                            let conn_summary =
                                                commands::summarize_connections(&snap.connections);
                                            session.active_connections = conn_summary.app_connections;
                                            session.tunnel_connections = conn_summary.tunnel_connections;
                                            if snap.memory > 0 {
                                                session.core_mem_bytes = snap.memory;
                                            }
                                            let _ = session.reconcile_connections_totals(
                                                snap.upload_total,
                                                snap.download_total,
                                            );
                                            if let Ok(mut m) = st.cached_metrics.write() {
                                                m.app_connections = conn_summary.app_connections;
                                                m.tunnel_connections = conn_summary.tunnel_connections;
                                                m.direct_connections = conn_summary.direct_connections;
                                                m.proxied_connections = conn_summary.proxied_connections;
                                            }
                                        } else {
                                            session.reset_if_gen_changed(cur_gen);
                                            continue;
                                        }
                                    }
                                }
                                let (up_total, down_total) = session.effective_totals_monotonic();
                                if let Ok(mut m) = st.cached_metrics.write() {
                                    m.up_bps = tick.up;
                                    m.down_bps = tick.down;
                                    m.up_total_bytes = up_total;
                                    m.down_total_bytes = down_total;
                                    m.core_mem_bytes = session.core_mem_bytes;
                                }
                                if has_visible_window {
                                    let payload = TrafficEventPayload {
                                        up_bps: tick.up,
                                        down_bps: tick.down,
                                        up_total_bytes: up_total,
                                        down_total_bytes: down_total,
                                        active_connections: session.active_connections,
                                        tunnel_connections: session.tunnel_connections,
                                        core_memory_mb: (session.core_mem_bytes as f64) / (1024.0 * 1024.0),
                                        timestamp_ms: tick.timestamp_ms,
                                    };
                                    let _ = app_h.emit(commands::EVENT_TRAFFIC, payload);
                                }
                                if last_tray_sync.elapsed() >= Duration::from_secs(3) {
                                    last_tray_sync = Instant::now();
                                    let _ = tray::sync_tray_visual(&app_h, &commands::build_tray_visual_state(&st));
                                }
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    },
                }
            }
        });
    }

    // 2. Core log forwarder -> persists Mihomo warn/error (with bounded multi-key repetitive-error
    //    folding so dead upstream nodes, DNS bursts, or TUN interface errors never wipe 6 MiB
    //    rotating logs) and throttled info lines to `catcloud.log`, and emits `catcloud://core-log`
    //    only while the main window is visible.
    {
        let app_h = app.clone();
        let mut rx_logs = state.telemetry.subscribe_logs();
        tauri::async_runtime::spawn(async move {
            let mut last_info_persisted: Option<Instant> = None;
            let mut warn_folder = MihomoWarnFolder::new();

            loop {
                let next_deadline = warn_folder.next_flush_deadline();
                let recv_res = if let Some(deadline) = next_deadline {
                    let tokio_deadline = tokio::time::Instant::from_std(deadline);
                    tokio::select! {
                        r = rx_logs.recv() => Some(r),
                        _ = tokio::time::sleep_until(tokio_deadline) => None,
                    }
                } else {
                    Some(rx_logs.recv().await)
                };

                let Some(recv_outcome) = recv_res else {
                    let flush_now = next_deadline
                        .map(|d| Instant::now().max(d))
                        .unwrap_or_else(Instant::now);
                    let summaries = warn_folder.flush_expired(flush_now);
                    persist_folded_summaries(&app_h, summaries);
                    continue;
                };

                match recv_outcome {
                    Ok(line) => {
                        if let Some(st) = app_h.try_state::<AppState>() {
                            // Storm detection ALWAYS sees 100% raw Mihomo logs before any folding.
                            st.observe_mihomo_log_for_storm(&line.level, &line.payload);
                            let now = Instant::now();
                            if is_benign_dot_853_race_cancel(&line.level, &line.payload) {
                                if warn_folder
                                    .next_flush_deadline()
                                    .is_some_and(|d| now >= d)
                                {
                                    let expired = warn_folder.flush_expired(now);
                                    write_folded_summaries(&st, expired);
                                }
                            } else if app_log::should_persist_mihomo_log(
                                &line.level,
                                &line.payload,
                                last_info_persisted,
                                now,
                            ) {
                                let norm_level = app_log::normalize_log_level(&line.level);
                                if norm_level == "info" {
                                    let expired = warn_folder.flush_expired(now);
                                    write_folded_summaries(&st, expired);
                                    last_info_persisted = Some(now);
                                    st.app_logger.append_formatted(
                                        &line.timestamp,
                                        &line.level,
                                        "mihomo",
                                        &line.payload,
                                    );
                                } else {
                                    let outcome = warn_folder.observe(
                                        &line.level,
                                        &line.payload,
                                        &line.timestamp,
                                        now,
                                    );
                                    write_folded_summaries(&st, outcome.summaries);
                                    if outcome.should_write_line {
                                        st.app_logger.append_formatted(
                                            &line.timestamp,
                                            &line.level,
                                            "mihomo",
                                            &line.payload,
                                        );
                                    }
                                }
                            } else if warn_folder
                                .next_flush_deadline()
                                .is_some_and(|d| now >= d)
                            {
                                let expired = warn_folder.flush_expired(now);
                                write_folded_summaries(&st, expired);
                            }
                        }
                        if lifecycle::is_main_window_visible(&app_h) {
                            let sanitized_line = commands::sanitize_core_log_line(line);
                            let _ = app_h.emit(commands::EVENT_CORE_LOG, sanitized_line);
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        let summaries = warn_folder.flush_all();
                        persist_folded_summaries(&app_h, summaries);
                        break;
                    }
                }
            }
        });
    }
}

/// Identify benign Mihomo DoT (`:853`) racing cancellation warnings generated when parallel
/// `default-nameserver`/`direct-nameserver` encrypted DNS queries win the race and cancel slower
/// sibling dials (e.g. `[TCP] dial DIRECT mihomo --> 223.6.6.6:853 error: dial tcp ...: operation was canceled`).
///
/// Strictly requires:
/// - non-error/non-fatal level;
/// - word-bounded case-insensitive `dial direct` originating from Mihomo's internal resolver
///   (`dial direct mihomo -->` or `dial direct (...) mihomo -->`), so custom proxy nodes/groups
///   whose name starts with `DIRECT` (e.g. `DIRECT-HK`) and non-Mihomo client direct `:853`
///   connections are never suppressed;
/// - destination endpoint strictly after `-->` ending in `:853` (IPv4 or `[IPv6]:853`, never `:8530` or source port);
/// - explicit cancellation marker (`operation was canceled` or `context canceled`).
pub(crate) fn is_benign_dot_853_race_cancel(level: &str, payload: &str) -> bool {
    let norm_level = app_log::normalize_log_level(level);
    if matches!(norm_level, "error" | "fatal") {
        return false;
    }
    let lower = payload.to_ascii_lowercase();
    if !(lower.contains("operation was canceled") || lower.contains("context canceled")) {
        return false;
    }
    let Some((before_arrow, after_arrow)) = lower.split_once("-->") else {
        return false;
    };
    let before = before_arrow.trim_end();
    let is_mihomo_internal_direct = before.ends_with("dial direct mihomo")
        || (before.contains("dial direct (") && before.ends_with(" mihomo"));
    if !is_mihomo_internal_direct {
        return false;
    }
    let dest = after_arrow
        .trim_start()
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim_end_matches(|c: char| matches!(c, ',' | ';' | ')'));
    if !dest.ends_with(":853") {
        return false;
    }
    let host_part = &dest[..dest.len() - 4];
    !host_part.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_four_upstreams_random_qnames_and_tun_interleaved_fold_without_eviction() {
        let mut folder = MihomoWarnFolder::new();
        let t0 = Instant::now();
        let mut dns_written = [0usize; 4];
        let mut tun_written = 0usize;

        for i in 0..50usize {
            let now = t0 + Duration::from_millis((i as u64) * 100);
            let ts = format!("2026-12-06T08:00:{:02}Z", i % 60);
            let port = 50000 + i;
            let upstream_idx = i % 4;
            let dns_payload = match upstream_idx {
                0 => format!(
                    "[DNS] resolve q{i}-alpha.example.test via https://223.5.5.5/dns-query failed: dial tcp 198.51.100.10:{port}->223.5.5.5:443: i/o timeout"
                ),
                1 => format!(
                    "[DNS] resolve q{i}-beta.example.test via tls://223.6.6.6:853 failed: dial tcp 198.51.100.10:{port}->223.6.6.6:853: i/o timeout"
                ),
                2 => format!(
                    "[DNS] direct-nameserver resolve q{i}-gamma.example.test failed: Post \"https://1.12.12.12/dns-query\": dial tcp 198.51.100.10:{port}->1.12.12.12:443: unreachable network"
                ),
                _ => format!(
                    "[DNS] resolve q{i}-delta.example.test failed: dial tcp 198.51.100.10:{port}->120.53.53.53:853: i/o timeout"
                ),
            };
            let dns_out = folder.observe("warning", &dns_payload, &ts, now);
            assert!(
                dns_out.summaries.is_empty(),
                "no bucket should be evicted mid-window"
            );
            if dns_out.should_write_line {
                dns_written[upstream_idx] += 1;
            }

            if i < 15 {
                let tun_payload = format!(
                    "[TUN] Auto detect interface for 198.51.100.10:{port} --> 223.5.5.5:443 failed: get empty name"
                );
                let tun_out = folder.observe("warning", &tun_payload, &ts, now);
                assert!(
                    tun_out.summaries.is_empty(),
                    "interleaved TUN warn should not evict DNS buckets"
                );
                if tun_out.should_write_line {
                    tun_written += 1;
                }
            }
        }

        assert!(
            folder.bucket_count() <= 5,
            "expected <= 5 active buckets, got {}",
            folder.bucket_count()
        );
        assert_eq!(folder.bucket_count(), 5);
        assert_eq!(dns_written, [WARN_FOLD_BURST_ALLOW; 4]);
        assert_eq!(tun_written, WARN_FOLD_BURST_ALLOW);

        let flushed = folder.flush_expired(t0 + WARN_FOLD_WINDOW + Duration::from_secs(5));
        assert_eq!(flushed.len(), 5);
        let total_suppressed: usize = flushed.iter().map(|s| s.suppressed).sum();
        assert_eq!(total_suppressed, (50 - 20) + (15 - 5));
        assert!(flushed
            .iter()
            .all(|s| s.message.starts_with("[同类告警已折叠 ")));
        assert_eq!(folder.bucket_count(), 0);
    }

    #[test]
    fn go_net_operror_single_arrow_ephemeral_ports_fold_into_single_bucket() {
        let mut folder = MihomoWarnFolder::new();
        let t0 = Instant::now();
        let mut written = 0usize;
        let expected_sig = Some("conn:223.5.5.5:443: i/o timeout".to_string());

        for i in 0..50usize {
            let payload = format!(
                "dial tcp 198.51.100.10:{}->223.5.5.5:443: i/o timeout",
                50001 + i
            );
            assert_eq!(normalize_warn_signature(&payload), expected_sig);
            let out = folder.observe(
                "warning",
                &payload,
                "2026-12-06T08:01:00Z",
                t0 + Duration::from_millis((i as u64) * 50),
            );
            assert!(out.summaries.is_empty());
            if out.should_write_line {
                written += 1;
            }
        }

        assert_eq!(folder.bucket_count(), 1);
        assert_eq!(written, WARN_FOLD_BURST_ALLOW);

        let summaries = folder.flush_expired(t0 + WARN_FOLD_WINDOW);
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].suppressed, 45);
        assert_eq!(summaries[0].level, "warning");
        assert!(summaries[0]
            .message
            .starts_with("[同类告警已折叠 45 条，样本："));
    }

    #[test]
    fn cold_buckets_expire_silently_without_empty_summary_or_evicting_active_spam() {
        let mut folder = MihomoWarnFolder::new();
        let t0 = Instant::now();

        for i in 1..=WARN_FOLD_MAX_BUCKETS {
            let payload = format!(
                "[TCP] dial group-node-{i} failed: connect error: err-kind-{i}"
            );
            let out = folder.observe("warning", &payload, "2026-12-06T08:02:00Z", t0);
            assert!(out.should_write_line);
            assert!(out.summaries.is_empty());
        }
        assert_eq!(folder.bucket_count(), WARN_FOLD_MAX_BUCKETS);
        assert!(folder.next_flush_deadline().is_none());

        let t1 = t0 + WARN_FOLD_WINDOW;
        let mut spam_written = 0usize;
        for i in 0..12usize {
            let payload = format!(
                "dial tcp 198.51.100.20:{}->203.0.113.10:443: i/o timeout",
                51000 + i
            );
            let out = folder.observe(
                "warning",
                &payload,
                "2026-12-06T08:02:10Z",
                t1 + Duration::from_millis((i as u64) * 100),
            );
            assert!(
                out.summaries.is_empty(),
                "expired cold buckets must never emit empty summaries"
            );
            if out.should_write_line {
                spam_written += 1;
            }
        }

        assert_eq!(folder.bucket_count(), 1);
        assert_eq!(spam_written, WARN_FOLD_BURST_ALLOW);

        let summaries = folder.flush_expired(t1 + WARN_FOLD_WINDOW);
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].suppressed, 7);
    }

    #[test]
    fn non_foldable_warn_does_not_interrupt_active_bucket_and_error_level_preserved() {
        let mut folder = MihomoWarnFolder::new();
        let t0 = Instant::now();
        let spam_payload =
            "[TUN] Auto detect interface for 198.51.100.10:52001 --> 203.0.113.20:443 failed: get empty name";
        let plain_warn = "config hint: deprecated dns fallback-filter option ignored";
        assert!(normalize_warn_signature(plain_warn).is_none());

        // First 5 warnings pass through; 6th is suppressed.
        for i in 0..6usize {
            let out = folder.observe(
                "warning",
                spam_payload,
                "2026-12-06T08:03:00Z",
                t0 + Duration::from_millis((i as u64) * 200),
            );
            assert_eq!(out.should_write_line, i < WARN_FOLD_BURST_ALLOW);
            assert!(out.summaries.is_empty());
        }

        // Insert a non-foldable warning mid-window: must pass through without flushing or resetting the bucket.
        let plain_out = folder.observe(
            "warning",
            plain_warn,
            "2026-12-06T08:03:02Z",
            t0 + Duration::from_secs(2),
        );
        assert!(plain_out.should_write_line);
        assert!(plain_out.summaries.is_empty());
        assert_eq!(folder.bucket_count(), 1);

        // Next line escalates bucket severity to `error`, followed by 2 more `warning` lines — all folded.
        let err_out = folder.observe(
            "error",
            spam_payload,
            "2026-12-06T08:03:03Z",
            t0 + Duration::from_secs(3),
        );
        assert!(!err_out.should_write_line);
        assert!(err_out.summaries.is_empty());

        for s in 4..=5u64 {
            let out = folder.observe(
                "warning",
                spam_payload,
                "2026-12-06T08:03:05Z",
                t0 + Duration::from_secs(s),
            );
            assert!(!out.should_write_line);
            assert!(out.summaries.is_empty());
        }

        let summaries = folder.flush_expired(t0 + WARN_FOLD_WINDOW);
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].suppressed, 4);
        assert_eq!(
            summaries[0].level, "error",
            "folded summary must preserve error severity when any line in bucket was error"
        );
    }

    #[test]
    fn next_flush_deadline_picks_earliest_suppressed_bucket_and_flush_all_drains() {
        let mut folder = MihomoWarnFolder::new();
        let t0 = Instant::now();
        assert!(folder.next_flush_deadline().is_none());

        let payload_a = "[TUN] interface not found for 198.51.100.10:53001";
        let payload_b = "dial tcp 198.51.100.10:53002->192.0.2.50:443: i/o timeout";
        let payload_c = "[DNS] resolve c.example.test via https://223.5.5.5/dns-query failed: EOF";

        // Bucket A starts at t0 with only 3 lines (cold, suppressed == 0) -> no wake deadline.
        for _ in 0..3 {
            let out = folder.observe("warning", payload_a, "2026-12-06T08:04:00Z", t0);
            assert!(out.should_write_line);
        }
        assert!(folder.next_flush_deadline().is_none());

        // Bucket B starts at t0 + 2s and suppresses 2 lines -> deadline is t0 + 12s.
        let t_b = t0 + Duration::from_secs(2);
        for _ in 0..7 {
            let _ = folder.observe("warning", payload_b, "2026-12-06T08:04:02Z", t_b);
        }
        assert_eq!(folder.next_flush_deadline(), Some(t_b + WARN_FOLD_WINDOW));

        // Bucket C starts at t0 + 5s and suppresses 1 line -> earliest deadline remains B (t0 + 12s).
        let t_c = t0 + Duration::from_secs(5);
        for _ in 0..6 {
            let _ = folder.observe("warning", payload_c, "2026-12-06T08:04:05Z", t_c);
        }
        assert_eq!(folder.next_flush_deadline(), Some(t_b + WARN_FOLD_WINDOW));

        // Bucket A receives 4 more lines at t0 + 6s (total 7 -> suppressed 2, window started at t0)
        // -> earliest deadline shifts to A (t0 + 10s).
        let t_a2 = t0 + Duration::from_secs(6);
        for _ in 0..4 {
            let _ = folder.observe("warning", payload_a, "2026-12-06T08:04:06Z", t_a2);
        }
        assert_eq!(folder.next_flush_deadline(), Some(t0 + WARN_FOLD_WINDOW));

        // Channel shutdown `flush_all` drains all 3 suppressed buckets in window_start order.
        let drained = folder.flush_all();
        assert_eq!(drained.len(), 3);
        assert_eq!(drained[0].suppressed, 2);
        assert_eq!(drained[1].suppressed, 2);
        assert_eq!(drained[2].suppressed, 1);
        assert_eq!(folder.bucket_count(), 0);
        assert!(folder.next_flush_deadline().is_none());
        assert!(folder.flush_all().is_empty());
    }

    #[test]
    fn multi_destination_dead_upstream_storm_folds_without_evicting_dns_or_tun_buckets() {
        let mut folder = MihomoWarnFolder::new();
        let t0 = Instant::now();
        let mut storm_written = 0usize;

        // Seed concurrent DNS and TUN buckets first.
        for i in 0..8usize {
            let now = t0 + Duration::from_millis((i as u64) * 50);
            let _ = folder.observe(
                "warning",
                &format!("[DNS] resolve d{i}.example.test via https://223.5.5.5/dns-query failed: i/o timeout"),
                "2026-12-06T08:05:00Z",
                now,
            );
            let _ = folder.observe(
                "warning",
                &format!("[TUN] Auto detect interface for 198.19.0.1:{} --> 223.5.5.5:443 failed: get empty name", 54000 + i),
                "2026-12-06T08:05:00Z",
                now,
            );
        }

        // Blast 32 distinct destination domains (real Mihomo dead-upstream format) + 198.19.* leading source.
        for i in 0..32usize {
            let now = t0 + Duration::from_millis(500 + (i as u64) * 50);
            let payload = format!(
                "[TCP] dial AI-Group (match Match/) 198.19.0.1:{} --> host-{i}.example.test:443 error: failed to create session: use of closed network connection",
                55000 + i
            );
            let out = folder.observe("warning", &payload, "2026-12-06T08:05:01Z", now);
            assert!(
                out.summaries.is_empty(),
                "multi-destination upstream storm must NOT evict concurrent DNS/TUN buckets"
            );
            if out.should_write_line {
                storm_written += 1;
            }
        }

        // Also verify leading `198.19.0.1:<ephemeral>` without arrow folds into a single bucket.
        for i in 0..8usize {
            let now = t0 + Duration::from_millis(2500 + (i as u64) * 30);
            let payload = format!("[TCP] 198.19.0.1:{} connect error: EOF", 56000 + i);
            let out = folder.observe("warning", &payload, "2026-12-06T08:05:03Z", now);
            assert!(out.summaries.is_empty());
        }

        assert_eq!(storm_written, WARN_FOLD_BURST_ALLOW);
        assert_eq!(folder.bucket_count(), 4);

        let flushed = folder.flush_expired(t0 + WARN_FOLD_WINDOW + Duration::from_secs(3));
        assert_eq!(flushed.len(), 4);
        assert!(flushed.iter().any(|s| s.suppressed == 27));
    }

    #[test]
    fn benign_dot_853_race_cancel_filters_only_direct_853_cancellations() {
        // Positive cases: IPv4, IPv6, lowercase/uppercase DIRECT, (match ...) variant, context canceled.
        assert!(is_benign_dot_853_race_cancel(
            "warning",
            "[TCP] dial DIRECT mihomo --> 223.6.6.6:853 error: dial tcp 198.51.100.10:51234->223.6.6.6:853: operation was canceled"
        ));
        assert!(is_benign_dot_853_race_cancel(
            "warn",
            "[TCP] dial direct (match Rule/) mihomo --> [2400:3200::1]:853 error: context canceled"
        ));
        assert!(is_benign_dot_853_race_cancel(
            "warning",
            "[TCP] dial DIRECT mihomo --> 120.53.53.53:853 error: operation was canceled"
        ));

        // Negative cases: error level, non-853 (:8530 or :443), source port 853, proxy dial, real timeout/TLS error.
        assert!(!is_benign_dot_853_race_cancel(
            "error",
            "[TCP] dial DIRECT mihomo --> 223.6.6.6:853 error: operation was canceled"
        ));
        assert!(!is_benign_dot_853_race_cancel(
            "warning",
            "[TCP] dial DIRECT mihomo --> 223.6.6.6:8530 error: operation was canceled"
        ));
        assert!(!is_benign_dot_853_race_cancel(
            "warning",
            "[TCP] dial DIRECT 198.19.0.1:853 --> 223.5.5.5:443 error: operation was canceled"
        ));
        assert!(!is_benign_dot_853_race_cancel(
            "warning",
            "[TCP] dial 台湾多选组 (match Match/) 198.19.0.1:50000 --> 1.1.1.1:853 error: operation was canceled"
        ));
        assert!(!is_benign_dot_853_race_cancel(
            "warning",
            "[TCP] dial DIRECT mihomo --> 223.6.6.6:853 error: i/o timeout"
        ));
        assert!(!is_benign_dot_853_race_cancel(
            "warning",
            "[TCP] dial DIRECT mihomo --> 223.6.6.6:853 error: x509: certificate signed by unknown authority"
        ));
        // Custom proxy nodes/groups prefixed with `DIRECT` (e.g. `DIRECT-HK`) and regular client
        // direct `:853` dials (not Mihomo internal resolver) MUST NOT be swallowed.
        assert!(!is_benign_dot_853_race_cancel(
            "warning",
            "[TCP] dial DIRECT-HK mihomo --> 1.1.1.1:853 error: operation was canceled"
        ));
        assert!(!is_benign_dot_853_race_cancel(
            "warning",
            "[TCP] dial DIRECT-HK (match Rule/) mihomo --> 223.6.6.6:853 error: context canceled"
        ));
        assert!(!is_benign_dot_853_race_cancel(
            "warning",
            "[TCP] dial DIRECT 198.19.0.1:51234 --> 223.6.6.6:853 error: operation was canceled"
        ));
    }

    #[test]
    fn telemetry_state_tracks_visibility_transition_and_keeps_totals_monotonic() {
        let mut st = TelemetryForwarderState::new(1, false);
        assert!(!st.observe_window_visibility(false));
        assert!(st.observe_window_visibility(true));
        assert!(!st.observe_window_visibility(true));
        assert!(!st.observe_window_visibility(false));
        assert!(st.observe_window_visibility(true));

        // Simulate traffic deltas accumulated while hidden, followed by a smaller snapshot value.
        st.auth_up_total = 1_000;
        st.auth_down_total = 2_000;
        st.delta_up_since_snap = 500;
        st.delta_down_since_snap = 800;
        assert_eq!(st.effective_totals_monotonic(), (1_500, 2_800));

        // Snapshot reports slightly lower cumulative counters than already-emitted delta sum:
        // totals MUST stay monotonic (never jump backwards).
        assert_eq!(st.reconcile_connections_totals(1_400, 2_600), (1_500, 2_800));
        assert_eq!(st.effective_totals_monotonic(), (1_500, 2_800));

        // Higher snapshot advances monotonically.
        assert_eq!(st.reconcile_connections_totals(2_000, 4_000), (2_000, 4_000));

        // New core session generation resets monotonic floor cleanly.
        st.reset_if_gen_changed(2);
        assert_eq!(st.effective_totals_monotonic(), (0, 0));
    }

    #[test]
    fn p2_6_hidden_im_bypass_skips_when_disabled_and_rejects_cross_generation_snapshots() {
        let mut enabled_cfg = catcloud_core::models::AppConfig::default();
        enabled_cfg.tun.enabled = true;
        enabled_cfg.tun.auto_route = true;
        enabled_cfg.tun.bypass_domestic_im_tun = true;
        enabled_cfg.rules_override.domestic_direct_enabled = true;
        enabled_cfg.rules_override.custom_rules_only = false;

        // 1. Pre-poll gate skips controller access when switch/TUN/runtime/interval not eligible.
        assert!(should_poll_hidden_im_bypass(true, true, true, &enabled_cfg));
        assert!(!should_poll_hidden_im_bypass(false, true, true, &enabled_cfg));
        assert!(!should_poll_hidden_im_bypass(true, false, true, &enabled_cfg));
        assert!(!should_poll_hidden_im_bypass(true, true, false, &enabled_cfg));

        let mut bypass_off = enabled_cfg.clone();
        bypass_off.tun.bypass_domestic_im_tun = false;
        assert!(
            !should_poll_hidden_im_bypass(true, true, true, &bypass_off),
            "hidden polling must skip list_connections when bypass switch is off"
        );

        let mut tun_off = enabled_cfg.clone();
        tun_off.tun.enabled = false;
        assert!(!should_poll_hidden_im_bypass(true, true, true, &tun_off));

        let mut custom_only = enabled_cfg.clone();
        custom_only.rules_override.custom_rules_only = true;
        assert!(!should_poll_hidden_im_bypass(true, true, true, &custom_only));

        // 2. Post-await generation check rejects snapshots spanning a core restart (even if both
        //    generations have TUN and bypass enabled) or completed after stop/TUN teardown.
        assert!(should_accept_connections_snapshot_for_session(7, 7, true));
        assert!(!should_accept_connections_snapshot_for_session(7, 8, true));
        assert!(!should_accept_connections_snapshot_for_session(7, 7, false));

        assert!(should_accept_im_bypass_snapshot(7, 7, true, true, &enabled_cfg));
        assert!(
            !should_accept_im_bypass_snapshot(7, 8, true, true, &enabled_cfg),
            "cross-restart snapshot MUST be discarded instead of entering new session cache"
        );
        assert!(!should_accept_im_bypass_snapshot(7, 7, false, true, &enabled_cfg));
        assert!(!should_accept_im_bypass_snapshot(7, 7, true, false, &enabled_cfg));
        assert!(!should_accept_im_bypass_snapshot(7, 7, true, true, &bypass_off));
    }
}
