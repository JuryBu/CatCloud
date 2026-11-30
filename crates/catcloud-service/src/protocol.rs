//! Shared wire protocol, security primitives, and strict validators for `catcloud-service`.
//!
//! This module compiles on all platforms so protocol serialization, constant-time token
//! comparison, SID syntax validation, and MS-CRT argument escaping are continuously covered
//! by cross-platform unit tests.

use rand::TryRngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::Path;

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
}
