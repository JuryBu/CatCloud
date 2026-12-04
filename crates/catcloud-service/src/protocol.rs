//! Shared wire protocol, security primitives, and strict validators for `catcloud-service`.
//!
//! This module compiles on all platforms so protocol serialization, constant-time token
//! comparison, SID syntax validation, and MS-CRT argument escaping are continuously covered
//! by cross-platform unit tests.

use catcloud_windivert::GlobalPreAccelScope;
use rand::TryRngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use url::{Host, Url};

/// Registered Windows SCM service name.
pub const HELPER_SERVICE_NAME: &str = "CatCloudHelperService";

/// Human-readable service display name.
pub const HELPER_SERVICE_DISPLAY_NAME: &str = "CatCloud Helper Service";

/// Service description registered with SCM.
pub const HELPER_SERVICE_DESCRIPTION: &str = "CatCloud Lightweight TUN Helper Service";

/// Production Named Pipe endpoint.
pub const HELPER_SERVICE_PIPE_NAME: &str = r"\\.\pipe\catcloud-helper-service-v1";

/// Required prefix for isolated `--console-test-pipe` endpoints.
pub const TEST_HELPER_PIPE_PREFIX: &str = r"\\.\pipe\catcloud-test-";

/// Wire protocol major version.
pub const HELPER_PROTOCOL_VERSION: u32 = 1;

/// Maximum JSON-line RPC request size in bytes (64 KiB).
pub const MAX_RPC_LINE_BYTES: usize = 65_536;

/// Expected length of a 32-byte lowercase hexadecimal authentication token.
pub const AUTH_TOKEN_HEX_LEN: usize = 64;

/// Expected length of a 16-byte lowercase hexadecimal result nonce.
pub const RESULT_NONCE_HEX_LEN: usize = 32;

/// Expected length of a 32-byte lowercase hexadecimal one-time handoff token.
pub const HANDOFF_TOKEN_HEX_LEN: usize = 64;

/// Minimum allowed zero-downtime handoff grace window (seconds).
pub const MIN_HANDOFF_GRACE_SECS: u64 = 5;

/// Maximum allowed zero-downtime handoff grace window (seconds).
pub const MAX_HANDOFF_GRACE_SECS: u64 = 60;

/// Default zero-downtime handoff grace window (seconds).
pub const DEFAULT_HANDOFF_GRACE_SECS: u64 = 30;

/// Maximum number of relay IPv4 addresses accepted by `StartGlobalPreAccel`.
pub const MAX_GLOBAL_PREACCEL_RELAY_IPS: usize = 32;

/// Maximum number of target or excluded process names accepted by `StartGlobalPreAccel`.
pub const MAX_GLOBAL_PREACCEL_PROCESS_LIST: usize = 64;

/// Maximum UTF-8 byte length of a single process basename in global pre-acceleration lists.
pub const MAX_GLOBAL_PREACCEL_PROCESS_NAME_LEN: usize = 64;

/// Maximum number of excluded PIDs accepted by `StartGlobalPreAccel`.
pub const MAX_GLOBAL_PREACCEL_EXCLUDED_PIDS: usize = 64;

/// Maximum number of HTTP 204 probe URLs accepted by `StartGlobalPreAccel` / `ReverifyGlobalPreAccel`.
pub const MAX_GLOBAL_PREACCEL_PROBE_URLS: usize = 4;

/// Maximum UTF-8 byte length of a single probe URL.
pub const MAX_GLOBAL_PREACCEL_PROBE_URL_LEN: usize = 256;

/// Maximum number of per-process telemetry rows returned inside `ServiceGlobalPreAccelSnapshot`.
pub const MAX_GLOBAL_PREACCEL_SNAPSHOT_PROCESS_STATS: usize = 32;

/// Maximum UTF-8 byte length for free-text diagnostic fields inside `ServiceGlobalPreAccelSnapshot`.
pub const MAX_GLOBAL_PREACCEL_SNAPSHOT_TEXT_BYTES: usize = 1024;

/// Default domestic non-443 HTTP 204 probe URLs used when a caller omits `probe_urls`.
pub const DEFAULT_GLOBAL_PREACCEL_PROBE_URLS: &[&str] = &[
    "http://connectivitycheck.platform.hicloud.com/generate_204",
    "http://connect.rom.miui.com/generate_204",
];

/// Service crate version compiled into the binary.
pub const SERVICE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Persistent service state file (`state.json`) stored inside the protected service root.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceStateFile {
    pub service_version: String,
    pub protocol_version: u32,
    pub service_sha256: String,
    pub mihomo_sha256: String,
    pub mihomo_version: String,
    pub authorized_user_sid: String,
    pub installed_at: String,
}

/// Persistent high-entropy authentication token file (`auth.json`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceAuthFile {
    pub auth_token: String,
}

/// Structured result written by `--install`, `--sync-core`, and `--uninstall`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HelperActionResult {
    pub ok: bool,
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default)]
    pub service_version: Option<String>,
    #[serde(default)]
    pub mihomo_version: Option<String>,
    #[serde(default)]
    pub mihomo_sha256: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
}

impl HelperActionResult {
    pub fn success(
        action: impl Into<String>,
        mihomo_version: Option<String>,
        mihomo_sha256: Option<String>,
    ) -> Self {
        Self {
            ok: true,
            action: action.into(),
            code: None,
            service_version: Some(SERVICE_VERSION.to_string()),
            mihomo_version,
            mihomo_sha256,
            error: None,
        }
    }

    pub fn failure(action: impl Into<String>, error: impl Into<String>) -> Self {
        Self {
            ok: false,
            action: action.into(),
            code: None,
            service_version: Some(SERVICE_VERSION.to_string()),
            mihomo_version: None,
            mihomo_sha256: None,
            error: Some(error.into()),
        }
    }
}

fn default_gomemlimit_mib() -> u64 {
    256
}

fn default_gogc() -> u32 {
    50
}

fn default_true() -> bool {
    true
}

fn default_handoff_grace_secs() -> u64 {
    DEFAULT_HANDOFF_GRACE_SECS
}

fn default_global_preaccel_scope() -> String {
    "proxy_apps_only".to_string()
}

/// Structured validation error returned by protocol-level input validators.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolValidationError {
    pub code: &'static str,
    pub message: String,
}

impl ProtocolValidationError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ProtocolValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for ProtocolValidationError {}

/// Per-process telemetry row reported inside [`ServiceGlobalPreAccelSnapshot`].
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ServiceGlobalPreAccelProcessStat {
    pub process_name: String,
    pub pid: u32,
    pub detected_by: String,
    pub active_connections: usize,
    pub total_connections: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub last_seen_ms: u64,
}

/// Bounded snapshot of the service-hosted standalone WinDivert pre-acceleration engine.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ServiceGlobalPreAccelSnapshot {
    pub running: bool,
    pub mode: String,
    pub is_windivert_active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub socks_port: Option<u16>,
    pub active_connections: u64,
    pub total_connections: u64,
    pub up_bytes: u64,
    pub down_bytes: u64,
    #[serde(default)]
    pub accelerated_processes: Vec<String>,
    #[serde(default)]
    pub process_stats: Vec<ServiceGlobalPreAccelProcessStat>,
    pub verify_state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verify_latency_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verify_message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verify_checked_at_ms: Option<u64>,
    #[serde(default)]
    pub detected_security_products: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub security_guidance: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bound_physical_interface: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

impl ServiceGlobalPreAccelSnapshot {
    /// Enforce hard wire-size bounds so RPC responses never approach the 64 KiB pipe limit.
    pub fn into_bounded(mut self) -> Self {
        self.accelerated_processes
            .truncate(MAX_GLOBAL_PREACCEL_SNAPSHOT_PROCESS_STATS);
        for name in &mut self.accelerated_processes {
            *name = truncate_utf8_bytes(name, 128);
        }
        self.process_stats
            .truncate(MAX_GLOBAL_PREACCEL_SNAPSHOT_PROCESS_STATS);
        for row in &mut self.process_stats {
            row.process_name = truncate_utf8_bytes(&row.process_name, 128);
            row.detected_by = truncate_utf8_bytes(&row.detected_by, 32);
        }
        self.detected_security_products.truncate(16);
        for prod in &mut self.detected_security_products {
            *prod = truncate_utf8_bytes(prod, 128);
        }
        self.verify_message = self
            .verify_message
            .map(|s| truncate_utf8_bytes(&s, MAX_GLOBAL_PREACCEL_SNAPSHOT_TEXT_BYTES));
        self.security_guidance = self
            .security_guidance
            .map(|s| truncate_utf8_bytes(&s, MAX_GLOBAL_PREACCEL_SNAPSHOT_TEXT_BYTES));
        self.last_error = self
            .last_error
            .map(|s| truncate_utf8_bytes(&s, MAX_GLOBAL_PREACCEL_SNAPSHOT_TEXT_BYTES));
        self.bound_physical_interface = self
            .bound_physical_interface
            .map(|s| truncate_utf8_bytes(&s, 256));
        self
    }
}

/// Truncate a UTF-8 string cleanly at a valid char boundary so its encoded length is `<= max_bytes`.
pub fn truncate_utf8_bytes(raw: &str, max_bytes: usize) -> String {
    if raw.len() <= max_bytes {
        return raw.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    raw[..end].to_string()
}

/// Flat JSON-line RPC request envelope (`auth_token` + tagged command).
///
/// Deserialization accepts either `"action"` or `"op"` as the command tag so both
/// `catcloud-core` clients and external JSON-line test harnesses interoperate seamlessly.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct HelperRpcRequest {
    pub auth_token: String,
    #[serde(flatten)]
    pub command: HelperRpcCommand,
}

impl<'de> Deserialize<'de> for HelperRpcRequest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let mut raw = serde_json::Value::deserialize(deserializer)?;
        let Some(obj) = raw.as_object_mut() else {
            return Err(serde::de::Error::custom("RPC request must be a JSON object"));
        };
        let auth_token = obj
            .remove("auth_token")
            .and_then(|v| v.as_str().map(ToOwned::to_owned))
            .ok_or_else(|| serde::de::Error::missing_field("auth_token"))?;

        // Accept both `"action"` and `"op"` as the wire command discriminator.
        if !obj.contains_key("action") {
            if let Some(op_val) = obj.remove("op") {
                obj.insert("action".to_string(), op_val);
            }
        }

        let command: HelperRpcCommand =
            serde_json::from_value(raw).map_err(serde::de::Error::custom)?;
        Ok(Self {
            auth_token,
            command,
        })
    }
}

/// Supported helper service RPC commands.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum HelperRpcCommand {
    Ping,
    StartCore {
        working_dir: String,
        config_path: String,
        controller_port: u16,
        client_controller_secret: String,
        #[serde(default)]
        expected_mihomo_sha256: Option<String>,
        #[serde(default = "default_gomemlimit_mib")]
        gomemlimit_mib: u64,
        #[serde(default = "default_gogc")]
        gogc: u32,
        #[serde(default)]
        watch_owner_pid: bool,
    },
    ReloadCore {
        working_dir: String,
        config_path: String,
        #[serde(default, alias = "client_controller_secret")]
        next_controller_secret: Option<String>,
        #[serde(default)]
        expected_pid: Option<u32>,
    },
    StopCore {
        #[serde(default = "default_true")]
        disable_tun_first: bool,
        #[serde(default)]
        expected_pid: Option<u32>,
        #[serde(default)]
        expected_working_dir: Option<String>,
    },
    PrepareHandoff {
        #[serde(default)]
        expected_pid: Option<u32>,
        #[serde(default)]
        expected_working_dir: Option<String>,
        #[serde(default = "default_handoff_grace_secs")]
        grace_secs: u64,
    },
    ClaimHandoff {
        handoff_token: String,
        next_controller_secret: String,
        #[serde(default)]
        expected_working_dir: Option<String>,
        #[serde(default = "default_true")]
        watch_owner_pid: bool,
    },
    Status,
    GetStderrTail,
    #[serde(rename = "start_global_preaccel", alias = "start_global_pre_accel")]
    StartGlobalPreAccel {
        source_windivert_dir: String,
        socks_port: u16,
        tunnel_pid: u32,
        relay_ipv4s: Vec<String>,
        #[serde(default = "default_true")]
        skip_443_native: bool,
        #[serde(default = "default_global_preaccel_scope")]
        scope: String,
        #[serde(default)]
        target_processes: Vec<String>,
        #[serde(default)]
        excluded_processes: Vec<String>,
        #[serde(default)]
        excluded_pids: Vec<u32>,
        #[serde(default)]
        main_core_pid: Option<u32>,
        #[serde(default)]
        system_proxy_port: Option<u16>,
        #[serde(default)]
        probe_urls: Vec<String>,
    },
    #[serde(rename = "stop_global_preaccel", alias = "stop_global_pre_accel")]
    StopGlobalPreAccel {
        #[serde(default = "default_true")]
        teardown_service: bool,
    },
    #[serde(rename = "status_global_preaccel", alias = "status_global_pre_accel")]
    StatusGlobalPreAccel,
    #[serde(rename = "reverify_global_preaccel", alias = "reverify_global_pre_accel")]
    ReverifyGlobalPreAccel {
        #[serde(default)]
        probe_urls: Vec<String>,
    },
    #[serde(
        rename = "sync_global_preaccel_runtime",
        alias = "sync_global_pre_accel_runtime"
    )]
    SyncGlobalPreAccelRuntime {
        #[serde(default)]
        main_core_pid: Option<u32>,
        #[serde(default)]
        system_proxy_port: Option<u16>,
    },
}

/// Unified flat JSON-line RPC response.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct HelperRpcResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mihomo_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mihomo_sha256: Option<String>,
    pub running: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_start_time_unix: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub working_dir: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub controller_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stopped_pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stderr_tail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handoff_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handoff_expires_in_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub supports_global_preaccel: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub global_preaccel_running: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub global_preaccel: Option<ServiceGlobalPreAccelSnapshot>,
}

impl HelperRpcResponse {
    pub fn err(code: impl Into<String>, error: impl Into<String>) -> Self {
        Self {
            ok: false,
            code: Some(code.into()),
            error: Some(error.into()),
            service_version: Some(SERVICE_VERSION.to_string()),
            protocol_version: Some(HELPER_PROTOCOL_VERSION),
            ..Self::default()
        }
    }
}

/// Check whether `s` consists strictly of `expected_len` ASCII hexadecimal characters
/// without any surrounding or embedded whitespace.
pub fn is_valid_hex_token(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Check whether `s` consists strictly of `expected_len` lowercase ASCII hexadecimal characters.
pub fn is_valid_lowercase_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len
        && s.bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Constant-time comparison for 64-hex authentication tokens.
///
/// Rejects blank strings, whitespace, or any input whose length is not 64 hex characters.
/// Both inputs are hashed with SHA-256 and compared via 32-byte XOR accumulation wrapped
/// in `std::hint::black_box` to avoid timing side-channels.
pub fn constant_time_token_eq(a: &str, b: &str) -> bool {
    if !is_valid_hex_token(a, AUTH_TOKEN_HEX_LEN) || !is_valid_hex_token(b, AUTH_TOKEN_HEX_LEN) {
        return false;
    }
    constant_time_hash_eq(a.as_bytes(), b.as_bytes())
}

/// Constant-time comparison for arbitrary non-empty secrets (such as controller bearer secrets).
///
/// Rejects empty or whitespace-only secrets, hashes both sides with SHA-256, and compares
/// all 32 digest bytes via XOR accumulation guarded by `std::hint::black_box`.
pub fn constant_time_secret_eq(a: &str, b: &str) -> bool {
    if a.is_empty() || b.is_empty() || a.trim().is_empty() || b.trim().is_empty() {
        return false;
    }
    constant_time_hash_eq(a.as_bytes(), b.as_bytes())
}

fn constant_time_hash_eq(a: &[u8], b: &[u8]) -> bool {
    let da = Sha256::digest(a);
    let db = Sha256::digest(b);
    let mut diff: u8 = 0;
    for (&x, &y) in da.iter().zip(db.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

/// Generate `byte_len` cryptographically secure random bytes from the OS CSPRNG
/// encoded as lowercase hexadecimal.
pub fn generate_random_hex(byte_len: usize) -> Result<String, String> {
    let mut buf = vec![0u8; byte_len];
    OsRng
        .try_fill_bytes(&mut buf)
        .map_err(|e| format!("OS CSPRNG failed: {e}"))?;
    Ok(hex::encode(buf))
}

/// Strictly validate Windows local/domain user SID syntax without regex dependencies:
/// `^S-1-5-21-[0-9]{1,10}-[0-9]{1,10}-[0-9]{1,10}-[0-9]{1,10}$`
/// with final RID strictly equal to `500` or `>= 1000`.
///
/// Rejects well-known/group SIDs (`S-1-1-0`, `S-1-5-32-545`, `S-1-5-18`), whitespace,
/// semicolons, parentheses, and any other SDDL injection characters.
pub fn validate_user_sid_syntax(sid: &str) -> bool {
    let Some(rest) = sid.strip_prefix("S-1-5-21-") else {
        return false;
    };
    let mut parts = rest.split('-');
    let mut nums = [0u32; 4];
    for slot in &mut nums {
        let Some(seg) = parts.next() else {
            return false;
        };
        if seg.is_empty() || seg.len() > 10 {
            return false;
        }
        if !seg.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        // Reject multi-digit leading zeros (e.g., "01000") to enforce canonical SID form.
        if seg.len() > 1 && seg.starts_with('0') {
            return false;
        }
        let Ok(parsed) = seg.parse::<u32>() else {
            return false;
        };
        *slot = parsed;
    }
    if parts.next().is_some() {
        return false;
    }
    let rid = nums[3];
    rid == 500 || rid >= 1000
}

/// Validate `--result-nonce` (must be strictly 32 lowercase hex characters).
pub fn validate_result_nonce(nonce: &str) -> bool {
    is_valid_lowercase_hex(nonce, RESULT_NONCE_HEX_LEN)
}

/// Validate `--uninstall --result-file` basename:
/// strictly `^catcloud-svc-result-[0-9a-f]{32}\.json$`.
pub fn validate_uninstall_result_filename(file_name: &str) -> bool {
    let Some(rest) = file_name.strip_prefix("catcloud-svc-result-") else {
        return false;
    };
    let Some(hex_part) = rest.strip_suffix(".json") else {
        return false;
    };
    is_valid_lowercase_hex(hex_part, RESULT_NONCE_HEX_LEN)
}

/// Escape a single argument according to Windows MS-CRT `CommandLineToArgvW` rules.
pub fn quote_win32_arg(arg: &str) -> String {
    if !arg.is_empty()
        && !arg
            .chars()
            .any(|c| c == ' ' || c == '\t' || c == '"' || c == '\n' || c == '\r')
    {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Compute lowercase hex SHA-256 of a file using bounded streaming reads.
pub fn compute_sha256_file(path: &Path) -> std::io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

// ============================================================================
// Strict Cross-Platform Global Pre-Acceleration RPC Validators
// ============================================================================

/// Validate that a standalone pre-acceleration SOCKS5 or system proxy port is in `1024..=65535`.
pub fn validate_global_preaccel_socks_port(port: u16) -> Result<u16, ProtocolValidationError> {
    if port < 1024 {
        return Err(ProtocolValidationError::new(
            "ERR:INVALID_PORT",
            format!("port {port} must be within 1024..=65535"),
        ));
    }
    Ok(port)
}

/// Return `true` when `ip` falls inside a non-routable / private / loopback / CGNAT / link-local /
/// Fake-IP / multicast / reserved range.
///
/// Explicitly allows RFC 5737 documentation/test networks (`192.0.2.0/24`, `198.51.100.0/24`,
/// `203.0.113.0/24`) for deterministic offline tests.
fn is_forbidden_global_preaccel_ipv4(ip: Ipv4Addr) -> bool {
    let oct = ip.octets();
    // 0.0.0.0/8
    if oct[0] == 0 {
        return true;
    }
    // 10.0.0.0/8
    if oct[0] == 10 {
        return true;
    }
    // 100.64.0.0/10 (RFC 6598 CGNAT)
    if oct[0] == 100 && (oct[1] & 0xC0) == 64 {
        return true;
    }
    // 127.0.0.0/8 (loopback)
    if oct[0] == 127 {
        return true;
    }
    // 169.254.0.0/16 (link-local APIPA)
    if oct[0] == 169 && oct[1] == 254 {
        return true;
    }
    // 172.16.0.0/12
    if oct[0] == 172 && (16..=31).contains(&oct[1]) {
        return true;
    }
    // 192.168.0.0/16
    if oct[0] == 192 && oct[1] == 168 {
        return true;
    }
    // 198.18.0.0/15 (Fake-IP / RFC 2544 benchmark range)
    if oct[0] == 198 && (oct[1] == 18 || oct[1] == 19) {
        return true;
    }
    // 224.0.0.0/3 (multicast, reserved, broadcast 255.255.255.255)
    if oct[0] >= 224 {
        return true;
    }
    false
}

fn is_forbidden_global_preaccel_ipv6(v6: Ipv6Addr) -> bool {
    if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
        return true;
    }
    let seg0 = v6.segments()[0];
    // fe80::/10 link-local or fc00::/7 unique-local
    if (seg0 & 0xffc0) == 0xfe80 || (seg0 & 0xfe00) == 0xfc00 {
        return true;
    }
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_forbidden_global_preaccel_ipv4(mapped);
    }
    if let Some(compat) = v6.to_ipv4() {
        return is_forbidden_global_preaccel_ipv4(compat);
    }
    false
}

/// Validate `1..=32` domestic relay IPv4 strings for kernel anti-loop filter generation.
///
/// Rejects `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`,
/// `172.16.0.0/12`, `192.168.0.0/16`, `198.18.0.0/15`, multicast (`>= 224.0.0.0`), and broadcast,
/// while explicitly allowing RFC 5737 test ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).
pub fn validate_global_preaccel_relay_ipv4s(
    raw_ips: &[String],
) -> Result<Vec<Ipv4Addr>, ProtocolValidationError> {
    if raw_ips.is_empty() || raw_ips.len() > MAX_GLOBAL_PREACCEL_RELAY_IPS {
        return Err(ProtocolValidationError::new(
            "ERR:INVALID_RELAY_IP",
            format!(
                "relay_ipv4s count {} must be within 1..={MAX_GLOBAL_PREACCEL_RELAY_IPS}",
                raw_ips.len()
            ),
        ));
    }
    let mut parsed = Vec::with_capacity(raw_ips.len());
    for raw in raw_ips {
        if raw.is_empty() || raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(ProtocolValidationError::new(
                "ERR:INVALID_RELAY_IP",
                format!("relay IPv4 `{raw}` contains invalid whitespace or control characters"),
            ));
        }
        let ip = raw.parse::<Ipv4Addr>().map_err(|_| {
            ProtocolValidationError::new(
                "ERR:INVALID_RELAY_IP",
                format!("invalid IPv4 address `{raw}`"),
            )
        })?;
        if is_forbidden_global_preaccel_ipv4(ip) {
            return Err(ProtocolValidationError::new(
                "ERR:INVALID_RELAY_IP",
                format!("relay IPv4 `{ip}` falls inside a forbidden non-public range"),
            ));
        }
        if !parsed.contains(&ip) {
            parsed.push(ip);
        }
    }
    Ok(parsed)
}

/// Validate a target or excluded process basename list (`<= max_items`, each entry `1..=64` bytes,
/// pure executable basename with no `/`, `\`, `:`, `..`, whitespace, or control characters).
pub fn validate_global_preaccel_process_list(
    items: &[String],
    max_items: usize,
) -> Result<Vec<String>, ProtocolValidationError> {
    if items.len() > max_items {
        return Err(ProtocolValidationError::new(
            "ERR:INVALID_PROCESS_NAME",
            format!("process list length {} exceeds limit {max_items}", items.len()),
        ));
    }
    let mut out = Vec::with_capacity(items.len());
    for raw in items {
        if raw.is_empty() || raw.len() > MAX_GLOBAL_PREACCEL_PROCESS_NAME_LEN {
            return Err(ProtocolValidationError::new(
                "ERR:INVALID_PROCESS_NAME",
                format!(
                    "process name `{raw}` must be 1..={MAX_GLOBAL_PREACCEL_PROCESS_NAME_LEN} bytes"
                ),
            ));
        }
        if raw.contains('/')
            || raw.contains('\\')
            || raw.contains(':')
            || raw.contains("..")
            || raw.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(ProtocolValidationError::new(
                "ERR:INVALID_PROCESS_NAME",
                format!("process name `{raw}` must be a plain basename without separators or control chars"),
            ));
        }
        out.push(raw.clone());
    }
    Ok(out)
}

/// Validate excluded PID list (`<= max_items`, every PID `> 0`).
pub fn validate_global_preaccel_excluded_pids(
    pids: &[u32],
    max_items: usize,
) -> Result<Vec<u32>, ProtocolValidationError> {
    if pids.len() > max_items {
        return Err(ProtocolValidationError::new(
            "ERR:INVALID_PID",
            format!("excluded_pids length {} exceeds limit {max_items}", pids.len()),
        ));
    }
    let mut out = Vec::with_capacity(pids.len());
    for &pid in pids {
        if pid == 0 {
            return Err(ProtocolValidationError::new(
                "ERR:INVALID_PID",
                "excluded PID must be greater than 0",
            ));
        }
        if !out.contains(&pid) {
            out.push(pid);
        }
    }
    Ok(out)
}

fn parse_legacy_numeric_ipv4(host: &str) -> Option<Ipv4Addr> {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut vals = Vec::with_capacity(parts.len());
    for part in &parts {
        if part.is_empty() {
            return None;
        }
        let v = if let Some(hex_str) = part
            .strip_prefix("0x")
            .or_else(|| part.strip_prefix("0X"))
        {
            if hex_str.is_empty() {
                return None;
            }
            u64::from_str_radix(hex_str, 16).ok()?
        } else if part.len() > 1 && part.starts_with('0') {
            u64::from_str_radix(&part[1..], 8).ok()?
        } else {
            part.parse::<u64>().ok()?
        };
        vals.push(v);
    }

    let addr_u32 = match vals.as_slice() {
        [a] if *a <= u32::MAX as u64 => *a as u32,
        [a, b] if *a <= 0xFF && *b <= 0x00FF_FFFF => ((*a as u32) << 24) | (*b as u32),
        [a, b, c] if *a <= 0xFF && *b <= 0xFF && *c <= 0xFFFF => {
            ((*a as u32) << 24) | ((*b as u32) << 16) | (*c as u32)
        }
        [a, b, c, d] if *a <= 0xFF && *b <= 0xFF && *c <= 0xFF && *d <= 0xFF => {
            ((*a as u32) << 24) | ((*b as u32) << 16) | ((*c as u32) << 8) | (*d as u32)
        }
        _ => return None,
    };
    Some(Ipv4Addr::from(addr_u32))
}

/// Validate self-test probe URLs (`<= max_items`, each `<= 256` bytes, no whitespace/control chars,
/// no `user:pass@`, strictly `http://`, port `80` or `1024..=65535`, and no localhost/private/loopback/unspecified host).
pub fn validate_global_preaccel_probe_urls(
    urls: &[String],
    max_items: usize,
) -> Result<Vec<String>, ProtocolValidationError> {
    if urls.len() > max_items {
        return Err(ProtocolValidationError::new(
            "ERR:INVALID_PROBE_URL",
            format!("probe_urls length {} exceeds limit {max_items}", urls.len()),
        ));
    }

    let mut out = Vec::with_capacity(urls.len());
    for raw in urls {
        if raw.is_empty() || raw.len() > MAX_GLOBAL_PREACCEL_PROBE_URL_LEN {
            return Err(ProtocolValidationError::new(
                "ERR:INVALID_PROBE_URL",
                format!(
                    "probe URL length {} must be within 1..={MAX_GLOBAL_PREACCEL_PROBE_URL_LEN}",
                    raw.len()
                ),
            ));
        }
        if raw.chars().any(|c| c.is_whitespace() || c.is_control()) || raw.contains('\\') {
            return Err(ProtocolValidationError::new(
                "ERR:INVALID_PROBE_URL",
                "probe URL must not contain whitespace, control characters, or backslashes",
            ));
        }
        if raw.len() < 7 || !raw[..7].eq_ignore_ascii_case("http://") {
            return Err(ProtocolValidationError::new(
                "ERR:INVALID_PROBE_URL",
                "probe URL must strictly use the http:// scheme",
            ));
        }
        let authority = raw[7..].split(['/', '?', '#']).next().unwrap_or("");
        if authority.is_empty() || authority.contains('@') {
            return Err(ProtocolValidationError::new(
                "ERR:INVALID_PROBE_URL",
                "probe URL must have a valid host and must not contain userinfo (`@`)",
            ));
        }

        let parsed = Url::parse(raw).map_err(|e| {
            ProtocolValidationError::new("ERR:INVALID_PROBE_URL", format!("invalid probe URL: {e}"))
        })?;
        if parsed.scheme() != "http" || !parsed.username().is_empty() || parsed.password().is_some()
        {
            return Err(ProtocolValidationError::new(
                "ERR:INVALID_PROBE_URL",
                "probe URL must be plain http:// without credentials",
            ));
        }

        let port = parsed.port_or_known_default().unwrap_or(80);
        if port != 80 && port < 1024 {
            return Err(ProtocolValidationError::new(
                "ERR:INVALID_PROBE_URL",
                format!("probe URL port {port} must be 80 or within 1024..=65535"),
            ));
        }

        let Some(host) = parsed.host() else {
            return Err(ProtocolValidationError::new(
                "ERR:INVALID_PROBE_URL",
                "probe URL is missing a host",
            ));
        };
        match host {
            Host::Ipv4(v4) => {
                if is_forbidden_global_preaccel_ipv4(v4) {
                    return Err(ProtocolValidationError::new(
                        "ERR:INVALID_PROBE_URL",
                        format!("probe URL IPv4 `{v4}` is private, loopback, or reserved"),
                    ));
                }
            }
            Host::Ipv6(v6) => {
                if is_forbidden_global_preaccel_ipv6(v6) {
                    return Err(ProtocolValidationError::new(
                        "ERR:INVALID_PROBE_URL",
                        format!("probe URL IPv6 `{v6}` is loopback, link-local, or private"),
                    ));
                }
            }
            Host::Domain(domain) => {
                let host_lower = domain.trim_end_matches('.').to_ascii_lowercase();
                if host_lower.is_empty()
                    || host_lower == "localhost"
                    || host_lower.ends_with(".localhost")
                    || host_lower == "localhost.localdomain"
                    || host_lower == "ip6-localhost"
                    || host_lower.ends_with(".local")
                {
                    return Err(ProtocolValidationError::new(
                        "ERR:INVALID_PROBE_URL",
                        format!("probe URL host `{domain}` is forbidden"),
                    ));
                }
                if let Ok(ip) = host_lower.parse::<IpAddr>() {
                    let bad = match ip {
                        IpAddr::V4(v4) => is_forbidden_global_preaccel_ipv4(v4),
                        IpAddr::V6(v6) => is_forbidden_global_preaccel_ipv6(v6),
                    };
                    if bad {
                        return Err(ProtocolValidationError::new(
                            "ERR:INVALID_PROBE_URL",
                            format!("probe URL host `{domain}` resolves to a forbidden IP literal"),
                        ));
                    }
                } else if let Some(v4) = parse_legacy_numeric_ipv4(&host_lower) {
                    if is_forbidden_global_preaccel_ipv4(v4) {
                        return Err(ProtocolValidationError::new(
                            "ERR:INVALID_PROBE_URL",
                            format!("probe URL legacy numeric IP `{domain}` is forbidden"),
                        ));
                    }
                }
            }
        }

        out.push(raw.clone());
    }
    Ok(out)
}

/// Strictly validate the global pre-acceleration scope string (`"proxy_apps_only"` | `"all_non_443_tcp"`).
pub fn validate_global_preaccel_scope(
    raw: &str,
) -> Result<GlobalPreAccelScope, ProtocolValidationError> {
    GlobalPreAccelScope::parse_canonical(raw).ok_or_else(|| {
        ProtocolValidationError::new(
            "ERR:INVALID_SCOPE",
            format!("scope `{raw}` must be `proxy_apps_only` or `all_non_443_tcp`"),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_token_eq_accepts_exact_64_hex_and_rejects_invalid() {
        let tok_a = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let tok_b = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdee";
        assert!(constant_time_token_eq(tok_a, tok_a));
        assert!(!constant_time_token_eq(tok_a, tok_b));
        assert!(!constant_time_token_eq("", ""));
        assert!(!constant_time_token_eq("   ", "   "));
        assert!(!constant_time_token_eq("short", "short"));
        // Leading/trailing whitespace must be rejected even if trimmed len is 64.
        let padded = format!(" {tok_a}");
        assert!(!constant_time_token_eq(&padded, &padded));
        // Non-hex of length 64 must be rejected.
        let non_hex = "z".repeat(64);
        assert!(!constant_time_token_eq(&non_hex, &non_hex));
    }

    #[test]
    fn constant_time_secret_eq_handles_arbitrary_non_empty_secrets() {
        assert!(constant_time_secret_eq("secret-token-1", "secret-token-1"));
        assert!(!constant_time_secret_eq("secret-token-1", "secret-token-2"));
        assert!(!constant_time_secret_eq("", ""));
        assert!(!constant_time_secret_eq("   ", "   "));
    }

    #[test]
    fn validate_user_sid_syntax_enforces_domain_user_rid_and_blocks_sddl_injection() {
        assert!(validate_user_sid_syntax(
            "S-1-5-21-3623811015-3361044348-30300820-1001"
        ));
        assert!(validate_user_sid_syntax(
            "S-1-5-21-100-200-300-500"
        ));
        assert!(validate_user_sid_syntax(
            "S-1-5-21-0-1-4294967295-1000"
        ));

        // Built-in / Everyone / SYSTEM / Users group / low RIDs must be rejected.
        assert!(!validate_user_sid_syntax("S-1-1-0"));
        assert!(!validate_user_sid_syntax("S-1-5-18"));
        assert!(!validate_user_sid_syntax("S-1-5-32-544"));
        assert!(!validate_user_sid_syntax("S-1-5-32-545"));
        assert!(!validate_user_sid_syntax("S-1-5-21-1-2-3-501")); // Guest RID
        assert!(!validate_user_sid_syntax("S-1-5-21-1-2-3-999"));
        assert!(!validate_user_sid_syntax("S-1-5-21-1-2-3-01000")); // Leading zero
        assert!(!validate_user_sid_syntax("S-1-5-21-1-2-3-4294967296")); // u32 overflow
        assert!(!validate_user_sid_syntax("S-1-5-21-1-2-3-1001-1")); // Extra segment
        assert!(!validate_user_sid_syntax("S-1-5-21-1-2-1001")); // Missing segment
        // SDDL injection payloads.
        assert!(!validate_user_sid_syntax(
            "S-1-5-21-1-2-3-1001)(A;;FA;;;WD"
        ));
        assert!(!validate_user_sid_syntax(
            "S-1-5-21-1-2-3-1001;WD"
        ));
        assert!(!validate_user_sid_syntax(
            " S-1-5-21-1-2-3-1001"
        ));
        assert!(!validate_user_sid_syntax(
            "s-1-5-21-1-2-3-1001"
        ));
    }

    #[test]
    fn validate_nonce_and_uninstall_result_filename() {
        let valid_nonce = "0123456789abcdef0123456789abcdef";
        assert!(validate_result_nonce(valid_nonce));
        assert!(!validate_result_nonce("0123456789ABCDEF0123456789ABCDEF"));
        assert!(!validate_result_nonce("012345"));

        let valid_name = format!("catcloud-svc-result-{valid_nonce}.json");
        assert!(validate_uninstall_result_filename(&valid_name));
        assert!(!validate_uninstall_result_filename("catcloud-svc-result-short.json"));
        assert!(!validate_uninstall_result_filename(&format!(
            "../catcloud-svc-result-{valid_nonce}.json"
        )));
        assert!(!validate_uninstall_result_filename(&format!(
            "catcloud-svc-result-{valid_nonce}.json.exe"
        )));
    }

    #[test]
    fn rpc_request_and_response_roundtrip() {
        let tok = generate_random_hex(32).expect("csprng");
        assert_eq!(tok.len(), 64);

        let req = HelperRpcRequest {
            auth_token: tok.clone(),
            command: HelperRpcCommand::StartCore {
                working_dir: r"C:\CatCloudTest\profile".to_string(),
                config_path: r"C:\CatCloudTest\profile\runtime.yaml".to_string(),
                controller_port: 19090,
                client_controller_secret: "client-secret".to_string(),
                expected_mihomo_sha256: Some("a".repeat(64)),
                gomemlimit_mib: 256,
                gogc: 50,
                watch_owner_pid: true,
            },
        };
        let wire = serde_json::to_string(&req).expect("serialize");
        assert!(wire.contains(r#""action":"start_core""#));
        assert!(wire.contains(r#""controller_port":19090"#));
        let parsed: HelperRpcRequest = serde_json::from_str(&wire).expect("deserialize");
        assert_eq!(parsed, req);

        // Flat wire JSON with `"op"` discriminator and `client_controller_secret` alias must deserialize cleanly.
        let op_reload = format!(
            r#"{{"auth_token":"{tok}","op":"reload_core","working_dir":"C:\\CatCloudTest","config_path":"C:\\CatCloudTest\\runtime.yaml","client_controller_secret":"rotated-sec","expected_pid":4321}}"#
        );
        let parsed_reload: HelperRpcRequest =
            serde_json::from_str(&op_reload).expect("op reload_core");
        assert_eq!(
            parsed_reload.command,
            HelperRpcCommand::ReloadCore {
                working_dir: r"C:\CatCloudTest".to_string(),
                config_path: r"C:\CatCloudTest\runtime.yaml".to_string(),
                next_controller_secret: Some("rotated-sec".to_string()),
                expected_pid: Some(4321),
            }
        );

        let flat_ping = format!(r#"{{"auth_token":"{tok}","action":"ping","working_dir":null}}"#);
        let parsed_ping: HelperRpcRequest = serde_json::from_str(&flat_ping).expect("flat ping");
        assert_eq!(parsed_ping.command, HelperRpcCommand::Ping);

        let resp = HelperRpcResponse::err("ERR:UNAUTHORIZED", "invalid token");
        let resp_json = serde_json::to_string(&resp).expect("serialize resp");
        let resp_back: HelperRpcResponse = serde_json::from_str(&resp_json).expect("deser resp");
        assert!(!resp_back.ok);
        assert_eq!(resp_back.code.as_deref(), Some("ERR:UNAUTHORIZED"));
    }

    #[test]
    fn quote_win32_arg_follows_ms_crt_rules() {
        assert_eq!(quote_win32_arg("--run-service"), "--run-service");
        assert_eq!(quote_win32_arg(""), "\"\"");
        assert_eq!(
            quote_win32_arg(r"C:\Program Files\CatCloud\"),
            r#""C:\Program Files\CatCloud\\""#
        );
        assert_eq!(
            quote_win32_arg(r#"a"b\c\"d"#),
            r#""a\"b\c\\\"d""#
        );
        assert_eq!(
            quote_win32_arg(r#"foo \"bar\""#),
            r#""foo \\\"bar\\\"""#
        );
    }

    #[test]
    fn handoff_rpc_commands_and_response_roundtrip() {
        let tok = generate_random_hex(32).expect("csprng");
        let handoff_tok = generate_random_hex(32).expect("handoff token");

        let prep_raw = format!(
            r#"{{"auth_token":"{tok}","op":"prepare_handoff","expected_pid":9001,"expected_working_dir":"C:\\CatCloudTest"}}"#
        );
        let prep_parsed: HelperRpcRequest =
            serde_json::from_str(&prep_raw).expect("prepare_handoff");
        assert_eq!(
            prep_parsed.command,
            HelperRpcCommand::PrepareHandoff {
                expected_pid: Some(9001),
                expected_working_dir: Some(r"C:\CatCloudTest".to_string()),
                grace_secs: DEFAULT_HANDOFF_GRACE_SECS,
            }
        );

        let claim = HelperRpcRequest {
            auth_token: tok,
            command: HelperRpcCommand::ClaimHandoff {
                handoff_token: handoff_tok.clone(),
                next_controller_secret: "next-secret-123".to_string(),
                expected_working_dir: Some(r"C:\CatCloudTest".to_string()),
                watch_owner_pid: true,
            },
        };
        let wire = serde_json::to_string(&claim).expect("serialize claim");
        assert!(wire.contains(r#""action":"claim_handoff""#));
        let claim_back: HelperRpcRequest = serde_json::from_str(&wire).expect("deser claim");
        assert_eq!(claim_back, claim);

        let resp = HelperRpcResponse {
            ok: true,
            running: true,
            pid: Some(9001),
            handoff_token: Some(handoff_tok.clone()),
            handoff_expires_in_secs: Some(30),
            ..HelperRpcResponse::default()
        };
        let resp_wire = serde_json::to_string(&resp).expect("serialize handoff resp");
        let resp_back: HelperRpcResponse =
            serde_json::from_str(&resp_wire).expect("deser handoff resp");
        assert_eq!(resp_back.handoff_token.as_deref(), Some(handoff_tok.as_str()));
        assert_eq!(resp_back.handoff_expires_in_secs, Some(30));
    }

    #[test]
    fn global_preaccel_rpc_commands_and_snapshot_roundtrip_preserve_protocol_v1() {
        assert_eq!(HELPER_PROTOCOL_VERSION, 1);
        let tok = generate_random_hex(32).expect("csprng");

        let start_req = HelperRpcRequest {
            auth_token: tok.clone(),
            command: HelperRpcCommand::StartGlobalPreAccel {
                source_windivert_dir: r"C:\CatCloudTest\bin".to_string(),
                socks_port: 17895,
                tunnel_pid: 4321,
                relay_ipv4s: vec!["203.0.113.10".to_string()],
                skip_443_native: true,
                scope: "proxy_apps_only".to_string(),
                target_processes: vec!["mihomo.exe".to_string()],
                excluded_processes: vec!["qq.exe".to_string()],
                excluded_pids: vec![1001, 1002],
                main_core_pid: Some(5555),
                system_proxy_port: Some(7897),
                probe_urls: vec!["http://connect.rom.miui.com/generate_204".to_string()],
            },
        };
        let wire = serde_json::to_string(&start_req).expect("serialize start_global_preaccel");
        assert!(wire.contains(r#""action":"start_global_preaccel""#));
        let parsed: HelperRpcRequest = serde_json::from_str(&wire).expect("deserialize");
        assert_eq!(parsed, start_req);

        // Verify StopGlobalPreAccel defaults `teardown_service = true` when omitted (and accepts alias).
        let stop_raw = format!(r#"{{"auth_token":"{tok}","action":"stop_global_preaccel"}}"#);
        let stop_parsed: HelperRpcRequest = serde_json::from_str(&stop_raw).expect("stop");
        assert_eq!(
            stop_parsed.command,
            HelperRpcCommand::StopGlobalPreAccel {
                teardown_service: true
            }
        );
        let stop_alias = format!(r#"{{"auth_token":"{tok}","action":"stop_global_pre_accel"}}"#);
        assert_eq!(
            serde_json::from_str::<HelperRpcRequest>(&stop_alias)
                .unwrap()
                .command,
            HelperRpcCommand::StopGlobalPreAccel {
                teardown_service: true
            }
        );

        let status_raw = format!(r#"{{"auth_token":"{tok}","op":"status_global_preaccel"}}"#);
        assert_eq!(
            serde_json::from_str::<HelperRpcRequest>(&status_raw)
                .unwrap()
                .command,
            HelperRpcCommand::StatusGlobalPreAccel
        );

        let reverify_raw = format!(
            r#"{{"auth_token":"{tok}","action":"reverify_global_preaccel","probe_urls":["http://connect.rom.miui.com/generate_204"]}}"#
        );
        assert!(matches!(
            serde_json::from_str::<HelperRpcRequest>(&reverify_raw)
                .unwrap()
                .command,
            HelperRpcCommand::ReverifyGlobalPreAccel { .. }
        ));

        let sync_raw = format!(
            r#"{{"auth_token":"{tok}","action":"sync_global_preaccel_runtime","main_core_pid":8888,"system_proxy_port":7897}}"#
        );
        assert_eq!(
            serde_json::from_str::<HelperRpcRequest>(&sync_raw)
                .unwrap()
                .command,
            HelperRpcCommand::SyncGlobalPreAccelRuntime {
                main_core_pid: Some(8888),
                system_proxy_port: Some(7897),
            }
        );

        // Snapshot truncation bounds guarantee response stays compact.
        let oversized = ServiceGlobalPreAccelSnapshot {
            running: true,
            mode: "windivert".to_string(),
            is_windivert_active: true,
            socks_port: Some(17895),
            verify_state: "verified".to_string(),
            verify_message: Some("汉".repeat(600)),
            security_guidance: Some("x".repeat(2048)),
            last_error: Some("e".repeat(2048)),
            process_stats: (0..50)
                .map(|i| ServiceGlobalPreAccelProcessStat {
                    process_name: format!("proc{i}.exe"),
                    pid: 1000 + i,
                    detected_by: "manual".to_string(),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        }
        .into_bounded();
        assert_eq!(oversized.process_stats.len(), 32);
        assert!(oversized.verify_message.as_ref().unwrap().len() <= 1024);
        assert!(oversized.security_guidance.as_ref().unwrap().len() <= 1024);
        assert!(oversized.last_error.as_ref().unwrap().len() <= 1024);

        // Ping/Status backward compatibility: `global_preaccel` omitted when None.
        let ping_resp = HelperRpcResponse {
            ok: true,
            supports_global_preaccel: Some(true),
            global_preaccel_running: Some(false),
            ..Default::default()
        };
        let ping_json = serde_json::to_string(&ping_resp).unwrap();
        assert!(ping_json.contains(r#""supports_global_preaccel":true"#));
        assert!(ping_json.contains(r#""global_preaccel_running":false"#));
        assert!(!ping_json.contains(r#""global_preaccel":"#));
    }

    #[test]
    fn global_preaccel_validators_enforce_all_security_boundaries_and_allow_rfc5737() {
        // 1. Port validation
        assert_eq!(validate_global_preaccel_socks_port(0).unwrap_err().code, "ERR:INVALID_PORT");
        assert_eq!(validate_global_preaccel_socks_port(1023).unwrap_err().code, "ERR:INVALID_PORT");
        assert_eq!(validate_global_preaccel_socks_port(1024).unwrap(), 1024);
        assert_eq!(validate_global_preaccel_socks_port(65535).unwrap(), 65535);

        // 2. Relay IPv4 validation (RFC 5737 explicitly allowed; all private/loopback/CGNAT/Fake-IP/multicast rejected)
        assert_eq!(
            validate_global_preaccel_relay_ipv4s(&[]).unwrap_err().code,
            "ERR:INVALID_RELAY_IP"
        );
        let too_many: Vec<String> = (1..=33).map(|i| format!("203.0.113.{i}")).collect();
        assert_eq!(
            validate_global_preaccel_relay_ipv4s(&too_many).unwrap_err().code,
            "ERR:INVALID_RELAY_IP"
        );
        let allowed_rfc5737 = vec![
            "192.0.2.10".to_string(),
            "198.51.100.20".to_string(),
            "203.0.113.30".to_string(),
        ];
        assert_eq!(
            validate_global_preaccel_relay_ipv4s(&allowed_rfc5737)
                .expect("RFC 5737 test ranges must be accepted")
                .len(),
            3
        );
        for bad_ip in [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "169.254.1.1",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.254",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::1",
            "not-an-ip",
            " 203.0.113.1",
        ] {
            assert_eq!(
                validate_global_preaccel_relay_ipv4s(&[bad_ip.to_string()])
                    .expect_err(&format!("expected relay IP `{bad_ip}` rejected"))
                    .code,
                "ERR:INVALID_RELAY_IP"
            );
        }

        // 3. Process list validation
        assert!(
            validate_global_preaccel_process_list(&["mihomo.exe".to_string(), "ssh.exe".to_string()], 64)
                .is_ok()
        );
        for bad_proc in [
            "",
            "C:\\Windows\\mihomo.exe",
            "sub/mihomo.exe",
            "..\\mihomo.exe",
            "mihomo..exe",
            "bad:name.exe",
            "bad name.exe",
            "bad\nname.exe",
            &"a".repeat(65),
        ] {
            assert_eq!(
                validate_global_preaccel_process_list(&[bad_proc.to_string()], 64)
                    .expect_err(&format!("expected process `{bad_proc}` rejected"))
                    .code,
                "ERR:INVALID_PROCESS_NAME"
            );
        }
        let too_many_procs = vec!["a.exe".to_string(); 65];
        assert_eq!(
            validate_global_preaccel_process_list(&too_many_procs, 64)
                .unwrap_err()
                .code,
            "ERR:INVALID_PROCESS_NAME"
        );

        // 4. Excluded PIDs validation
        assert_eq!(
            validate_global_preaccel_excluded_pids(&[100, 200, 100], 64).unwrap(),
            vec![100, 200]
        );
        assert_eq!(
            validate_global_preaccel_excluded_pids(&[0], 64)
                .unwrap_err()
                .code,
            "ERR:INVALID_PID"
        );
        let too_many_pids: Vec<u32> = (1..=65).collect();
        assert_eq!(
            validate_global_preaccel_excluded_pids(&too_many_pids, 64)
                .unwrap_err()
                .code,
            "ERR:INVALID_PID"
        );

        // 5. Probe URL validation
        assert!(
            validate_global_preaccel_probe_urls(
                &[
                    "http://connectivitycheck.platform.hicloud.com/generate_204".to_string(),
                    "http://connect.rom.miui.com:80/generate_204".to_string(),
                    "http://203.0.113.5:8080/generate_204".to_string(),
                ],
                4
            )
            .is_ok()
        );
        let too_many_urls = vec!["http://connect.rom.miui.com/generate_204".to_string(); 5];
        assert_eq!(
            validate_global_preaccel_probe_urls(&too_many_urls, 4)
                .unwrap_err()
                .code,
            "ERR:INVALID_PROBE_URL"
        );
        let too_long_url = format!("http://example.com/{}", "a".repeat(250));
        for bad_url in [
            "",
            &too_long_url,
            "https://connectivitycheck.platform.hicloud.com/generate_204",
            "http://user:pass@connect.rom.miui.com/generate_204",
            "http://connect.rom.miui.com:443/generate_204",
            "http://connect.rom.miui.com:53/generate_204",
            "http://connect.rom.miui.com:22/generate_204",
            "http://localhost/generate_204",
            "http://sub.localhost/generate_204",
            "http://127.0.0.1/generate_204",
            "http://10.0.0.1/generate_204",
            "http://192.168.1.1/generate_204",
            "http://172.16.0.1/generate_204",
            "http://169.254.169.254/latest/meta-data/",
            "http://100.64.0.1/generate_204",
            "http://198.18.0.1/generate_204",
            "http://0.0.0.0/generate_204",
            "http://2130706433/generate_204",
            "http://0x7f000001/generate_204",
            "http://[::1]/generate_204",
            "http://[fe80::1]/generate_204",
            "http://connect.rom.miui.com/gen 204",
            "http://connect.rom.miui.com/gen\r\n204",
        ] {
            assert_eq!(
                validate_global_preaccel_probe_urls(&[bad_url.to_string()], 4)
                    .expect_err(&format!("expected probe URL `{bad_url}` rejected"))
                    .code,
                "ERR:INVALID_PROBE_URL"
            );
        }

        // 6. Scope validation
        assert_eq!(
            validate_global_preaccel_scope("proxy_apps_only").unwrap(),
            GlobalPreAccelScope::ProxyAppsOnly
        );
        assert_eq!(
            validate_global_preaccel_scope("all_non_443_tcp").unwrap(),
            GlobalPreAccelScope::AllNon443Tcp
        );
        assert_eq!(
            validate_global_preaccel_scope("all_non443_tcp")
                .unwrap_err()
                .code,
            "ERR:INVALID_SCOPE"
        );
        assert_eq!(
            validate_global_preaccel_scope("everything")
                .unwrap_err()
                .code,
            "ERR:INVALID_SCOPE"
        );
    }
}
