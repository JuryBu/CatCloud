use crate::error::{CatError, CatResult};
use crate::paths::{AppPaths, normalize_os_path};
use serde::{Deserialize, Serialize};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

/// Canonical Windows SCM service name for CatCloud's lightweight TUN helper service.
pub const HELPER_SERVICE_NAME: &str = "CatCloudHelperService";

/// Production Named Pipe endpoint served by `CatCloudHelperService`.
pub const HELPER_SERVICE_PIPE_NAME: &str = r"\\.\pipe\catcloud-helper-service-v1";

/// Wire RPC protocol version shared with `catcloud-service`.
pub const HELPER_PROTOCOL_VERSION: u32 = 1;

/// Bundled helper service executable filename on Windows.
pub const HELPER_BINARY_NAME: &str = "catcloud-service.exe";

/// Environment variable overriding the helper Named Pipe strictly for isolated `%TEMP%` tests.
pub const HELPER_TEST_PIPE_ENV: &str = "CATCLOUD_TEST_HELPER_PIPE";

/// Environment variable overriding the helper service root strictly for isolated `%TEMP%` tests.
pub const HELPER_TEST_ROOT_ENV: &str = "CATCLOUD_TEST_HELPER_ROOT";

/// Mandatory pipe prefix required whenever test override mode is enabled.
pub const HELPER_TEST_PIPE_PREFIX: &str = r"\\.\pipe\catcloud-test-";

/// Maximum accepted response line length (64 KiB) from the helper service pipe.
pub const HELPER_MAX_RESPONSE_BYTES: usize = 64 * 1024;

/// Default non-blocking probe / ping RPC timeout (600 ms).
pub const HELPER_RPC_PROBE_TIMEOUT: Duration = Duration::from_millis(600);

/// Fast readiness probe timeout used during startup routing decisions (450 ms).
pub const HELPER_RPC_FAST_PROBE_TIMEOUT: Duration = Duration::from_millis(450);

/// Default short cross-IL liveness status query timeout (500 ms).
pub const HELPER_RPC_STATUS_TIMEOUT: Duration = Duration::from_millis(500);

/// Strict upper bound (600 ms) for `StopCore` RPC to protect the Windows `WM_ENDSESSION` budget.
pub const HELPER_RPC_STOP_MAX_TIMEOUT: Duration = Duration::from_millis(600);

/// Default timeout for `StartCore` RPC (includes GeoData copy, YAML sanitization, and spawn).
pub const HELPER_RPC_START_TIMEOUT: Duration = Duration::from_millis(4_500);

/// Default timeout for `ReloadCore` RPC (includes YAML sanitization and internal controller reload).
pub const HELPER_RPC_RELOAD_TIMEOUT: Duration = Duration::from_millis(4_500);

/// Default timeout for `GetStderrTail` RPC.
pub const HELPER_RPC_STDERR_TIMEOUT: Duration = Duration::from_millis(500);

/// Default timeout for `PrepareHandoff` / `ClaimHandoff` RPCs.
pub const HELPER_RPC_HANDOFF_TIMEOUT: Duration = Duration::from_millis(1_500);

/// Timeout for `StartGlobalPreAccel` / `ReverifyGlobalPreAccel` RPCs (covers staged SHA-256 copy,
/// driver init, and `<= 4.5s` bounded 204 dataplane self-test).
pub const HELPER_RPC_GLOBAL_PREACCEL_START_TIMEOUT: Duration = Duration::from_secs(8);

/// Bounded timeout for `StopGlobalPreAccel` RPC (`<= 900ms`).
pub const HELPER_RPC_GLOBAL_PREACCEL_STOP_TIMEOUT: Duration = Duration::from_millis(900);

/// Bounded timeout for `StatusGlobalPreAccel` and `SyncGlobalPreAccelRuntime` RPCs.
pub const HELPER_RPC_GLOBAL_PREACCEL_STATUS_TIMEOUT: Duration = Duration::from_millis(600);

/// Lifecycle and compatibility status of the Windows `CatCloudHelperService`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunServiceStatus {
    /// Helper service is only supported on Windows.
    Unsupported,
    /// Service is not registered in Windows SCM.
    NotInstalled,
    /// Service is running, authenticated, protocol-compatible, and matches the expected core binary.
    Running,
    /// Service is registered in SCM but currently stopped or transitioning.
    Stopped,
    /// Managed `mihomo.exe` SHA-256 differs from the expected application core binary.
    CoreMismatch,
    /// Managed `catcloud-service.exe` SHA-256 or protocol version is outdated relative to bundled service.
    ServiceOutdated,
    /// Service is running, but the current user cannot read the protected `auth.json` token.
    AuthUnavailable,
    /// Transient or fatal error encountered while probing the service.
    Error(String),
}

impl TunServiceStatus {
    /// Stable wire representation for IPC DTOs and CLI JSON outputs.
    pub fn as_wire_str(&self) -> &'static str {
        match self {
            Self::Unsupported => "unsupported",
            Self::NotInstalled => "not_installed",
            Self::Running => "running",
            Self::Stopped => "stopped",
            Self::CoreMismatch => "core_mismatch",
            Self::ServiceOutdated => "service_outdated",
            Self::AuthUnavailable => "auth_unavailable",
            Self::Error(_) => "error",
        }
    }

    /// Returns `true` strictly when the helper service is ready to manage TUN cores.
    pub fn is_ready(&self) -> bool {
        matches!(self, Self::Running)
    }
}

/// Authoritative snapshot returned when probing `CatCloudHelperService`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunServiceSnapshot {
    pub status: TunServiceStatus,
    pub service_available: bool,
    pub service_binary_path: Option<PathBuf>,
    pub service_version: Option<String>,
    pub protocol_version: Option<u32>,
    pub mihomo_version: Option<String>,
    pub mihomo_sha256: Option<String>,
    pub running_core_pid: Option<u32>,
    #[serde(default)]
    pub supports_global_preaccel: bool,
    pub detail: Option<String>,
}

impl TunServiceSnapshot {
    /// Snapshot for platforms where Windows helper service is unsupported.
    pub fn unsupported() -> Self {
        Self {
            status: TunServiceStatus::Unsupported,
            service_available: false,
            service_binary_path: None,
            service_version: None,
            protocol_version: None,
            mihomo_version: None,
            mihomo_sha256: None,
            running_core_pid: None,
            supports_global_preaccel: false,
            detail: None,
        }
    }

    /// Returns `true` strictly when `status` is `TunServiceStatus::Running`.
    pub fn is_ready(&self) -> bool {
        self.status.is_ready()
    }

    /// Returns `true` strictly when the installed helper service is operational AND explicitly
    /// advertised `supports_global_preaccel == true` (never sending new global pre-accel RPCs
    /// to older helper services).
    pub fn can_host_global_preaccel(&self) -> bool {
        self.can_operate_tun() && self.supports_global_preaccel
    }

    /// Returns `true` when the helper service can safely operate TUN right now:
    /// either fully up-to-date (`Running`), or a running service from a prior shell version
    /// after a zero-downtime hot-swap whose wire `protocol_version` still matches
    /// `HELPER_PROTOCOL_VERSION` and whose managed `mihomo` binary reported a non-empty verified
    /// SHA-256 (`ServiceOutdated` with matching protocol version).
    pub fn can_operate_tun(&self) -> bool {
        match self.status {
            TunServiceStatus::Running => true,
            TunServiceStatus::ServiceOutdated => {
                self.protocol_version == Some(HELPER_PROTOCOL_VERSION)
                    && self
                        .mihomo_sha256
                        .as_deref()
                        .is_some_and(|s| !s.trim().is_empty())
            }
            _ => false,
        }
    }
}

/// Source of OS privilege enabling TUN virtual NIC creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TunPrivilegeSource {
    #[default]
    None,
    Service,
    ElevatedProcess,
    LinuxCap,
}

impl TunPrivilegeSource {
    pub fn as_wire_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Service => "service",
            Self::ElevatedProcess => "elevated_process",
            Self::LinuxCap => "linux_cap",
        }
    }
}

/// Bounded per-process traffic stat entry mirrored from `catcloud-service`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ServiceGlobalPreAccelProcessStat {
    pub process_name: String,
    pub pid: u32,
    pub detected_by: String,
    pub active_connections: u64,
    pub total_connections: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub last_seen_ms: u64,
}

/// Bounded runtime snapshot of the helper-service-hosted standalone WinDivert engine.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ServiceGlobalPreAccelSnapshot {
    pub running: bool,
    pub mode: String,
    pub is_windivert_active: bool,
    pub socks_port: Option<u16>,
    pub active_connections: u64,
    pub total_connections: u64,
    pub up_bytes: u64,
    pub down_bytes: u64,
    pub accelerated_processes: Vec<String>,
    pub process_stats: Vec<ServiceGlobalPreAccelProcessStat>,
    pub verify_state: String,
    pub verify_latency_ms: Option<u64>,
    pub verify_message: Option<String>,
    pub verify_checked_at_ms: Option<u64>,
    pub detected_security_products: Vec<String>,
    pub security_guidance: Option<String>,
    pub bound_physical_interface: Option<String>,
    pub last_error: Option<String>,
}

/// Wire JSON response shared verbatim with `crates/catcloud-service`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub running: Option<bool>,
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
    /// Returns `true` strictly when the service explicitly reported `running == Some(true)`.
    pub fn is_running(&self) -> bool {
        self.running == Some(true)
    }
}

/// Parameters for the `StartCore` helper service RPC.
#[derive(Clone)]
pub struct StartCoreRpcParams {
    pub working_dir: PathBuf,
    pub config_path: PathBuf,
    pub controller_port: u16,
    pub client_controller_secret: String,
    pub expected_mihomo_sha256: Option<String>,
    pub gomemlimit_mib: u64,
    pub gogc: u32,
    pub watch_owner_pid: bool,
}

impl std::fmt::Debug for StartCoreRpcParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StartCoreRpcParams")
            .field("working_dir", &self.working_dir)
            .field("config_path", &self.config_path)
            .field("controller_port", &self.controller_port)
            .field("client_controller_secret", &"<REDACTED>")
            .field("expected_mihomo_sha256", &self.expected_mihomo_sha256)
            .field("gomemlimit_mib", &self.gomemlimit_mib)
            .field("gogc", &self.gogc)
            .field("watch_owner_pid", &self.watch_owner_pid)
            .finish()
    }
}

/// Parameters for the `ReloadCore` helper service RPC.
#[derive(Clone)]
pub struct ReloadCoreRpcParams {
    pub working_dir: PathBuf,
    pub config_path: PathBuf,
    pub next_controller_secret: Option<String>,
    pub expected_pid: Option<u32>,
}

impl std::fmt::Debug for ReloadCoreRpcParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReloadCoreRpcParams")
            .field("working_dir", &self.working_dir)
            .field("config_path", &self.config_path)
            .field(
                "next_controller_secret",
                &self.next_controller_secret.as_ref().map(|_| "<REDACTED>"),
            )
            .field("expected_pid", &self.expected_pid)
            .finish()
    }
}

/// Parameters for the `StopCore` helper service RPC.
#[derive(Debug, Clone, Default)]
pub struct StopCoreRpcParams {
    pub expected_pid: Option<u32>,
    pub expected_working_dir: Option<PathBuf>,
    pub disable_tun_first: bool,
}

/// Parameters for the `PrepareHandoff` helper service RPC.
#[derive(Debug, Clone)]
pub struct PrepareHandoffRpcParams {
    pub expected_pid: Option<u32>,
    pub expected_working_dir: Option<PathBuf>,
    pub grace_secs: u64,
}

impl Default for PrepareHandoffRpcParams {
    fn default() -> Self {
        Self {
            expected_pid: None,
            expected_working_dir: None,
            grace_secs: 30,
        }
    }
}

/// Parameters for the `ClaimHandoff` helper service RPC.
#[derive(Clone)]
pub struct ClaimHandoffRpcParams {
    pub handoff_token: String,
    pub next_controller_secret: String,
    pub expected_working_dir: Option<PathBuf>,
    pub watch_owner_pid: bool,
}

impl std::fmt::Debug for ClaimHandoffRpcParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClaimHandoffRpcParams")
            .field("handoff_token", &"<REDACTED>")
            .field("next_controller_secret", &"<REDACTED>")
            .field("expected_working_dir", &self.expected_working_dir)
            .field("watch_owner_pid", &self.watch_owner_pid)
            .finish()
    }
}

/// Parameters for the `StartGlobalPreAccel` helper service RPC.
#[derive(Debug, Clone)]
pub struct StartGlobalPreAccelRpcParams {
    pub source_windivert_dir: PathBuf,
    pub socks_port: u16,
    pub tunnel_pid: u32,
    pub relay_ipv4s: Vec<String>,
    pub skip_443_native: bool,
    pub scope: String,
    pub target_processes: Vec<String>,
    pub excluded_processes: Vec<String>,
    pub excluded_pids: Vec<u32>,
    pub main_core_pid: Option<u32>,
    pub system_proxy_port: Option<u16>,
    pub probe_urls: Vec<String>,
}

#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
struct HelperRpcRequest {
    auth_token: String,
    #[serde(flatten)]
    command: HelperRpcCommand,
}

#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "action", rename_all = "snake_case")]
enum HelperRpcCommand {
    Ping,
    StartCore {
        working_dir: String,
        config_path: String,
        controller_port: u16,
        client_controller_secret: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        expected_mihomo_sha256: Option<String>,
        gomemlimit_mib: u64,
        gogc: u32,
        watch_owner_pid: bool,
    },
    ReloadCore {
        working_dir: String,
        config_path: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        next_controller_secret: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        expected_pid: Option<u32>,
    },
    StopCore {
        disable_tun_first: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        expected_pid: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        expected_working_dir: Option<String>,
    },
    PrepareHandoff {
        #[serde(skip_serializing_if = "Option::is_none")]
        expected_pid: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        expected_working_dir: Option<String>,
        grace_secs: u64,
    },
    ClaimHandoff {
        handoff_token: String,
        next_controller_secret: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        expected_working_dir: Option<String>,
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
        skip_443_native: bool,
        scope: String,
        target_processes: Vec<String>,
        excluded_processes: Vec<String>,
        excluded_pids: Vec<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        main_core_pid: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        system_proxy_port: Option<u16>,
        probe_urls: Vec<String>,
    },
    #[serde(rename = "stop_global_preaccel", alias = "stop_global_pre_accel")]
    StopGlobalPreAccel {
        teardown_service: bool,
    },
    #[serde(rename = "status_global_preaccel", alias = "status_global_pre_accel")]
    StatusGlobalPreAccel,
    #[serde(rename = "reverify_global_preaccel", alias = "reverify_global_pre_accel")]
    ReverifyGlobalPreAccel {
        probe_urls: Vec<String>,
    },
    #[serde(
        rename = "sync_global_preaccel_runtime",
        alias = "sync_global_pre_accel_runtime"
    )]
    SyncGlobalPreAccelRuntime {
        #[serde(skip_serializing_if = "Option::is_none")]
        main_core_pid: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        system_proxy_port: Option<u16>,
    },
}

/// Resolved pipe and service root (either production `%ProgramData%\CatCloud\service`
/// or a strictly validated isolated `%TEMP%` test override).
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HelperEndpointConfig {
    pub pipe_name: String,
    pub service_root: PathBuf,
    pub is_test_override: bool,
}

/// Return the production Windows helper service root (`%ProgramData%\CatCloud\service`).
pub fn production_service_root() -> PathBuf {
    let base = std::env::var_os("ProgramData")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join("CatCloud").join("service")
}

/// Escape a single argument according to the Microsoft C/C++ `CommandLineToArgvW` quoting rules.
///
/// Rejects NUL (`\0`) and CR/LF (`\r`, `\n`) control characters so elevated command lines cannot
/// be injected or truncated.
pub fn quote_windows_arg(arg: &str) -> CatResult<String> {
    if arg.contains('\0') || arg.contains('\r') || arg.contains('\n') {
        return Err(CatError::Validation(
            "Windows command argument contains forbidden control character (NUL/CR/LF)".into(),
        ));
    }
    if arg.is_empty() {
        return Ok("\"\"".to_string());
    }
    let needs_quotes = arg
        .chars()
        .any(|c| c == ' ' || c == '\t' || c == '"');
    if !needs_quotes {
        return Ok(arg.to_string());
    }

    let mut out = String::with_capacity(arg.len() + 4);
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
            out.push(ch);
            backslashes = 0;
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    Ok(out)
}

#[cfg_attr(not(windows), allow(dead_code))]
fn is_valid_test_pipe_name(pipe: &str) -> bool {
    let Some(suffix) = pipe.strip_prefix(HELPER_TEST_PIPE_PREFIX) else {
        return false;
    };
    if suffix.is_empty() || suffix.len() > 120 {
        return false;
    }
    suffix
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

#[cfg_attr(not(windows), allow(dead_code))]
fn is_single_path_reparse_or_symlink(path: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_REPARSE_POINT, GetFileAttributesW, INVALID_FILE_ATTRIBUTES,
        };
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: `wide` is a valid NUL-terminated UTF-16 path string.
        let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
        if attrs == INVALID_FILE_ATTRIBUTES {
            return true;
        }
        (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        match std::fs::symlink_metadata(path) {
            Ok(meta) => meta.file_type().is_symlink(),
            Err(_) => true,
        }
    }
}

fn path_components_eq_ci(a: &Component<'_>, b: &Component<'_>) -> bool {
    #[cfg(windows)]
    {
        match (a, b) {
            (Component::Normal(x), Component::Normal(y)) => {
                x.to_string_lossy().eq_ignore_ascii_case(&y.to_string_lossy())
            }
            (Component::Prefix(x), Component::Prefix(y)) => x
                .as_os_str()
                .to_string_lossy()
                .eq_ignore_ascii_case(&y.as_os_str().to_string_lossy()),
            _ => a == b,
        }
    }
    #[cfg(not(windows))]
    {
        a == b
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
fn is_strictly_within_dir(candidate: &Path, base_dir: &Path) -> bool {
    let cand_comps: Vec<Component<'_>> = candidate.components().collect();
    let base_comps: Vec<Component<'_>> = base_dir.components().collect();
    if base_comps.is_empty() || cand_comps.len() <= base_comps.len() {
        return false;
    }
    base_comps
        .iter()
        .zip(cand_comps.iter())
        .all(|(b, c)| path_components_eq_ci(b, c))
}

fn paths_equal_ci(a: &Path, b: &Path) -> bool {
    let a_comps: Vec<Component<'_>> = a.components().collect();
    let b_comps: Vec<Component<'_>> = b.components().collect();
    if a_comps.is_empty() || a_comps.len() != b_comps.len() {
        return false;
    }
    a_comps
        .iter()
        .zip(b_comps.iter())
        .all(|(x, y)| path_components_eq_ci(x, y))
}

/// Compare two normalized paths (case-insensitive on Windows).
pub(crate) fn helper_paths_match(a: &Path, b: &Path) -> bool {
    let norm_a = normalize_os_path(&std::fs::canonicalize(a).unwrap_or_else(|_| a.to_path_buf()));
    let norm_b = normalize_os_path(&std::fs::canonicalize(b).unwrap_or_else(|_| b.to_path_buf()));
    paths_equal_ci(&norm_a, &norm_b)
}

/// Validate dual-constraint test override rules (B-P1-2):
/// test mode activates ONLY when BOTH `CATCLOUD_TEST_HELPER_PIPE` and `CATCLOUD_TEST_HELPER_ROOT`
/// are non-empty, the pipe starts with `\\.\pipe\catcloud-test-`, and the root directory
/// canonicalizes strictly beneath `%TEMP%` with zero reparse points / symlinks.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn resolve_helper_endpoint_with(
    pipe_env: Option<&str>,
    root_env: Option<&str>,
    temp_dir: &Path,
    prod_root: &Path,
) -> HelperEndpointConfig {
    let prod = HelperEndpointConfig {
        pipe_name: HELPER_SERVICE_PIPE_NAME.to_string(),
        service_root: prod_root.to_path_buf(),
        is_test_override: false,
    };

    let (Some(pipe_raw), Some(root_raw)) = (
        pipe_env.map(str::trim).filter(|s| !s.is_empty()),
        root_env.map(str::trim).filter(|s| !s.is_empty()),
    ) else {
        return prod;
    };

    if !is_valid_test_pipe_name(pipe_raw) {
        return prod;
    }
    if root_raw.chars().any(char::is_control) {
        return prod;
    }

    let raw_root_path = PathBuf::from(root_raw);
    if raw_root_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return prod;
    }

    let Ok(meta) = std::fs::symlink_metadata(&raw_root_path) else {
        return prod;
    };
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return prod;
    }
    if is_single_path_reparse_or_symlink(&raw_root_path) {
        return prod;
    }

    let Ok(canon_temp_raw) = std::fs::canonicalize(temp_dir) else {
        return prod;
    };
    let Ok(canon_root_raw) = std::fs::canonicalize(&raw_root_path) else {
        return prod;
    };
    let canon_temp = normalize_os_path(&canon_temp_raw);
    let canon_root = normalize_os_path(&canon_root_raw);

    if !is_strictly_within_dir(&canon_root, &canon_temp) {
        return prod;
    }

    // Walk every directory segment strictly under `temp_dir` down to `raw_root_path` to ensure no
    // intermediate junction / symlink exists between `%TEMP%` and the test root.
    let mut cursor = Some(raw_root_path.as_path());
    while let Some(curr) = cursor {
        if let Ok(curr_canon) = std::fs::canonicalize(curr) {
            if paths_equal_ci(&normalize_os_path(&curr_canon), &canon_temp) {
                break;
            }
        }
        if is_single_path_reparse_or_symlink(curr) {
            return prod;
        }
        cursor = curr.parent();
    }

    HelperEndpointConfig {
        pipe_name: pipe_raw.to_string(),
        service_root: canon_root,
        is_test_override: true,
    }
}

#[cfg(windows)]
pub(crate) fn resolve_helper_endpoint() -> HelperEndpointConfig {
    let pipe_env = std::env::var(HELPER_TEST_PIPE_ENV).ok();
    let root_env = std::env::var(HELPER_TEST_ROOT_ENV).ok();
    let temp_dir = std::env::temp_dir();
    let prod_root = production_service_root();
    resolve_helper_endpoint_with(
        pipe_env.as_deref(),
        root_env.as_deref(),
        &temp_dir,
        &prod_root,
    )
}

/// Resolve only a bundled `catcloud-service.exe` next to the application/CLI executable
/// (excludes `%ProgramData%\CatCloud\service\catcloud-service.exe` so update detection never
/// compares an already-installed service binary against itself).
pub fn resolve_bundled_helper_service_binary(exe_dir: Option<&Path>) -> Option<PathBuf> {
    #[cfg(not(windows))]
    {
        let _ = exe_dir;
        None
    }
    #[cfg(windows)]
    {
        let base_dir = exe_dir.map(Path::to_path_buf).or_else(|| {
            std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(Path::to_path_buf))
        });
        let dir = base_dir?;
        let mut candidates = Vec::with_capacity(4);
        candidates.push(dir.join("resources").join("service").join(HELPER_BINARY_NAME));
        if let Some(parent) = dir.parent() {
            // Portable CLI layout: `<root>/cli/catcloud.exe` -> `<root>/resources/service/catcloud-service.exe`
            candidates.push(
                parent
                    .join("resources")
                    .join("service")
                    .join(HELPER_BINARY_NAME),
            );
            // Installed CLI layout: `<root>/resources/cli/catcloud.exe` -> `<root>/resources/service/catcloud-service.exe`
            candidates.push(parent.join("service").join(HELPER_BINARY_NAME));
        }
        candidates.push(dir.join(HELPER_BINARY_NAME));

        for cand in candidates {
            if cand.is_file() {
                let canonical = std::fs::canonicalize(&cand).unwrap_or(cand);
                return Some(normalize_os_path(&canonical));
            }
        }
        None
    }
}

/// Resolve `catcloud-service.exe` in strict priority order:
/// 1. `<exe_dir>/resources/service/catcloud-service.exe`
/// 2. `<exe_dir>/../resources/service/catcloud-service.exe` (and `<exe_dir>/../service/catcloud-service.exe`)
/// 3. `<exe_dir>/catcloud-service.exe`
/// 4. `%ProgramData%\CatCloud\service\catcloud-service.exe`
pub fn resolve_helper_service_binary(paths: &AppPaths, exe_dir: Option<&Path>) -> Option<PathBuf> {
    let _ = paths;
    #[cfg(not(windows))]
    {
        let _ = exe_dir;
        None
    }
    #[cfg(windows)]
    {
        if let Some(bundled) = resolve_bundled_helper_service_binary(exe_dir) {
            return Some(bundled);
        }
        let installed = production_service_root().join(HELPER_BINARY_NAME);
        if installed.is_file() {
            let canonical = std::fs::canonicalize(&installed).unwrap_or(installed);
            return Some(normalize_os_path(&canonical));
        }
        None
    }
}

// ============================================================================
// Windows Native Implementation (SCM + Named Pipe + B-P0-3 Identity Verification + UAC)
// ============================================================================

#[cfg(windows)]
mod win_impl {
    use super::*;
    use crate::core_adapter::binary_resolver::compute_file_sha256_cached;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::AsRawHandle;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient};
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, ERROR_CANCELLED, ERROR_FILE_NOT_FOUND,
        ERROR_INSUFFICIENT_BUFFER, ERROR_PIPE_BUSY, ERROR_SERVICE_DOES_NOT_EXIST, GetLastError,
        HANDLE, HLOCAL, LocalFree, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{
        EqualSid, GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
    };
    use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_HANDLE,
        SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
        SERVICE_STATUS_PROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetExitCodeProcess, OpenProcess, OpenProcessToken,
        PROCESS_QUERY_LIMITED_INFORMATION, WaitForSingleObject,
    };
    use windows_sys::Win32::UI::Shell::{
        SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    #[derive(Debug, Deserialize)]
    struct AuthTokenFile {
        #[serde(alias = "token")]
        auth_token: String,
    }

    #[derive(Debug, Default, Deserialize)]
    #[serde(default)]
    struct ActionResultFile {
        ok: bool,
        #[serde(alias = "message", alias = "detail")]
        error: Option<String>,
        code: Option<String>,
    }

    #[derive(Debug)]
    enum AuthReadError {
        PermissionDenied,
        NotFound,
        Invalid(String),
    }

    struct ScHandleGuard(SC_HANDLE);
    impl Drop for ScHandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is a valid non-null SCM/service handle owned by this guard.
                unsafe {
                    let _ = CloseServiceHandle(self.0);
                }
            }
        }
    }

    struct WinHandleGuard(HANDLE);
    impl Drop for WinHandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is a valid non-null kernel handle owned by this guard.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    struct LocalFreeGuard(HLOCAL);
    impl Drop for LocalFreeGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `ConvertSidToStringSidW` via `LocalAlloc`.
                unsafe {
                    let _ = LocalFree(self.0);
                }
            }
        }
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    pub(super) enum ScmQueryResult {
        NotInstalled,
        Status(SERVICE_STATUS_PROCESS),
        Error(String),
    }

    pub(super) fn query_scm_service_process_info(service_name: &str) -> ScmQueryResult {
        // SAFETY: Medium IL read-only SCM connect + service status query with RAII handle closing.
        unsafe {
            let scm_raw = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
            if scm_raw.is_null() {
                let err = GetLastError();
                return ScmQueryResult::Error(format!(
                    "OpenSCManagerW failed with Win32 error {err}"
                ));
            }
            let scm = ScHandleGuard(scm_raw);

            let wide_name = to_wide_null(service_name);
            let svc_raw = OpenServiceW(scm.0, wide_name.as_ptr(), SERVICE_QUERY_STATUS);
            if svc_raw.is_null() {
                let err = GetLastError();
                if err == ERROR_SERVICE_DOES_NOT_EXIST {
                    return ScmQueryResult::NotInstalled;
                }
                return ScmQueryResult::Error(format!(
                    "OpenServiceW({service_name}) failed with Win32 error {err}"
                ));
            }
            let svc = ScHandleGuard(svc_raw);

            let mut ssp: SERVICE_STATUS_PROCESS = std::mem::zeroed();
            let mut bytes_needed: u32 = 0;
            let ok = QueryServiceStatusEx(
                svc.0,
                SC_STATUS_PROCESS_INFO,
                (&mut ssp as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
                std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
                &mut bytes_needed,
            );
            if ok == 0 {
                let err = GetLastError();
                return ScmQueryResult::Error(format!(
                    "QueryServiceStatusEx({service_name}) failed with Win32 error {err}"
                ));
            }
            ScmQueryResult::Status(ssp)
        }
    }

    fn query_token_user_buffer(token: HANDLE) -> CatResult<Vec<u8>> {
        // SAFETY: Two-pass `GetTokenInformation(TokenUser)` into an owned buffer of exact size.
        unsafe {
            let mut needed: u32 = 0;
            let _ = GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
            let err = GetLastError();
            if needed == 0 || (err != ERROR_INSUFFICIENT_BUFFER && err != 0) {
                return Err(CatError::Security(format!(
                    "GetTokenInformation(TokenUser) size query failed (win32_err={err})"
                )));
            }
            let mut buf = vec![0u8; needed as usize];
            let ok = GetTokenInformation(
                token,
                TokenUser,
                buf.as_mut_ptr().cast(),
                needed,
                &mut needed,
            );
            if ok == 0 {
                let e = GetLastError();
                return Err(CatError::Security(format!(
                    "GetTokenInformation(TokenUser) failed (win32_err={e})"
                )));
            }
            if buf.len() < std::mem::size_of::<TOKEN_USER>() {
                return Err(CatError::Security(
                    "GetTokenInformation(TokenUser) returned truncated buffer".into(),
                ));
            }
            Ok(buf)
        }
    }

    fn verify_process_same_user_sid(server_pid: u32) -> CatResult<()> {
        if server_pid == 0 {
            return Err(CatError::Security(
                "refusing test helper pipe with invalid server PID 0".into(),
            ));
        }
        // SAFETY: Opens server process & token read-only, compares TokenUser SIDs via `EqualSid`,
        // and releases all kernel handles via RAII guards before returning.
        unsafe {
            let proc_raw = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, server_pid);
            if proc_raw.is_null() {
                let err = GetLastError();
                return Err(CatError::Security(format!(
                    "OpenProcess(test server pid={server_pid}) failed (win32_err={err})"
                )));
            }
            let proc_guard = WinHandleGuard(proc_raw);

            let mut srv_tok_raw: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(proc_guard.0, TOKEN_QUERY, &mut srv_tok_raw) == 0
                || srv_tok_raw.is_null()
            {
                let err = GetLastError();
                return Err(CatError::Security(format!(
                    "OpenProcessToken(test server pid={server_pid}) failed (win32_err={err})"
                )));
            }
            let srv_tok = WinHandleGuard(srv_tok_raw);

            let mut self_tok_raw: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut self_tok_raw) == 0
                || self_tok_raw.is_null()
            {
                let err = GetLastError();
                return Err(CatError::Security(format!(
                    "OpenProcessToken(current process) failed (win32_err={err})"
                )));
            }
            let self_tok = WinHandleGuard(self_tok_raw);

            let srv_buf = query_token_user_buffer(srv_tok.0)?;
            let self_buf = query_token_user_buffer(self_tok.0)?;
            let srv_tu = &*(srv_buf.as_ptr() as *const TOKEN_USER);
            let self_tu = &*(self_buf.as_ptr() as *const TOKEN_USER);

            if srv_tu.User.Sid.is_null()
                || self_tu.User.Sid.is_null()
                || EqualSid(srv_tu.User.Sid, self_tu.User.Sid) == 0
            {
                return Err(CatError::Security(
                    "test helper pipe server SID does not match current user SID".into(),
                ));
            }
            Ok(())
        }
    }

    pub(super) fn get_current_user_sid_string() -> CatResult<String> {
        // SAFETY: Queries current process token user SID, converts via `ConvertSidToStringSidW`,
        // copies UTF-16 into a Rust `String`, and frees both token handle and SID string buffer.
        unsafe {
            let mut tok_raw: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok_raw) == 0
                || tok_raw.is_null()
            {
                let err = GetLastError();
                return Err(CatError::Security(format!(
                    "OpenProcessToken(current process) failed (win32_err={err})"
                )));
            }
            let tok = WinHandleGuard(tok_raw);
            let buf = query_token_user_buffer(tok.0)?;
            let tu = &*(buf.as_ptr() as *const TOKEN_USER);
            if tu.User.Sid.is_null() {
                return Err(CatError::Security(
                    "current process TokenUser SID is null".into(),
                ));
            }

            let mut wide_ptr: *mut u16 = std::ptr::null_mut();
            if ConvertSidToStringSidW(tu.User.Sid, &mut wide_ptr) == 0 || wide_ptr.is_null() {
                let err = GetLastError();
                return Err(CatError::Security(format!(
                    "ConvertSidToStringSidW failed (win32_err={err})"
                )));
            }
            let _free_guard = LocalFreeGuard(wide_ptr.cast());

            let mut len = 0usize;
            while *wide_ptr.add(len) != 0 {
                len += 1;
                if len > 256 {
                    return Err(CatError::Security("SID string exceeded 256 wide chars".into()));
                }
            }
            let slice = std::slice::from_raw_parts(wide_ptr, len);
            let sid = String::from_utf16_lossy(slice);
            if !sid.starts_with("S-1-") {
                return Err(CatError::Security(format!(
                    "unexpected user SID format `{sid}`"
                )));
            }
            Ok(sid)
        }
    }

    /// Authoritative Medium IL server identity verification (B-P0-3) executed BEFORE transmitting
    /// any byte or auth token over the connected Named Pipe.
    fn verify_pipe_server_identity(
        client: &NamedPipeClient,
        endpoint: &HelperEndpointConfig,
    ) -> CatResult<()> {
        let raw_handle: HANDLE = client.as_raw_handle().cast();
        let mut server_pid: u32 = 0;
        // SAFETY: `raw_handle` is a live Named Pipe client handle; `server_pid` is a valid out ptr.
        let ok = unsafe { GetNamedPipeServerProcessId(raw_handle, &mut server_pid) };
        if ok == 0 || server_pid == 0 {
            let err = unsafe { GetLastError() };
            return Err(CatError::Security(format!(
                "GetNamedPipeServerProcessId failed (win32_err={err}); refusing to send credentials"
            )));
        }

        if endpoint.is_test_override {
            let pid_path = endpoint.service_root.join("test-server.pid");
            if is_single_path_reparse_or_symlink(&pid_path) {
                return Err(CatError::Security(
                    "refusing test-server.pid reparse point or missing file".into(),
                ));
            }
            let pid_raw = std::fs::read_to_string(&pid_path).map_err(|e| {
                CatError::Security(format!("failed to read test-server.pid: {e}"))
            })?;
            let expected_pid: u32 = pid_raw.trim().parse().map_err(|e| {
                CatError::Security(format!("invalid test-server.pid content: {e}"))
            })?;
            if expected_pid == 0 || server_pid != expected_pid {
                return Err(CatError::Security(format!(
                    "test helper pipe server PID mismatch (observed={server_pid}, expected={expected_pid}); refusing to send credentials"
                )));
            }
            verify_process_same_user_sid(server_pid)?;
            return Ok(());
        }

        // Production mode: verify server PID authoritatively against Windows SCM.
        match query_scm_service_process_info(HELPER_SERVICE_NAME) {
            ScmQueryResult::Status(ssp) => {
                if ssp.dwCurrentState != SERVICE_RUNNING || ssp.dwProcessId == 0 {
                    return Err(CatError::Security(format!(
                        "SCM reports {HELPER_SERVICE_NAME} is not running (state={}, pid={}); refusing pipe connection",
                        ssp.dwCurrentState, ssp.dwProcessId
                    )));
                }
                if server_pid != ssp.dwProcessId {
                    return Err(CatError::Security(format!(
                        "Named Pipe server PID mismatch against SCM (pipe_pid={server_pid}, scm_pid={}); possible pipe squat detected, refusing to send credentials",
                        ssp.dwProcessId
                    )));
                }
                Ok(())
            }
            ScmQueryResult::NotInstalled => Err(CatError::Security(format!(
                "{HELPER_SERVICE_NAME} is not registered in SCM; refusing untrusted pipe endpoint"
            ))),
            ScmQueryResult::Error(msg) => Err(CatError::Security(format!(
                "failed to verify {HELPER_SERVICE_NAME} PID via SCM ({msg}); refusing to send credentials"
            ))),
        }
    }

    fn read_auth_token(endpoint: &HelperEndpointConfig) -> Result<String, AuthReadError> {
        let auth_path = endpoint.service_root.join("auth.json");
        if is_single_path_reparse_or_symlink(&auth_path) {
            match std::fs::symlink_metadata(&auth_path) {
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    return Err(AuthReadError::PermissionDenied);
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Err(AuthReadError::NotFound);
                }
                Err(e) => return Err(AuthReadError::Invalid(e.to_string())),
                Ok(_) => {
                    return Err(AuthReadError::Invalid(
                        "auth.json is a symlink or reparse point".into(),
                    ));
                }
            }
        }
        let raw = match std::fs::read_to_string(&auth_path) {
            Ok(s) => s,
            Err(e) => {
                if e.kind() == std::io::ErrorKind::PermissionDenied
                    || e.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32)
                {
                    return Err(AuthReadError::PermissionDenied);
                }
                if e.kind() == std::io::ErrorKind::NotFound
                    || e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32)
                {
                    return Err(AuthReadError::NotFound);
                }
                return Err(AuthReadError::Invalid(e.to_string()));
            }
        };
        let parsed: AuthTokenFile = serde_json::from_str(&raw)
            .map_err(|e| AuthReadError::Invalid(format!("invalid auth.json: {e}")))?;
        let token = parsed.auth_token.trim().to_string();
        if token.is_empty() || token.chars().any(char::is_control) {
            return Err(AuthReadError::Invalid(
                "auth.json contains empty or malformed token".into(),
            ));
        }
        Ok(token)
    }

    async fn open_pipe_with_qos(pipe_name: &str) -> CatResult<NamedPipeClient> {
        let mut opts = ClientOptions::new();
        opts.security_qos_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION);
        loop {
            match opts.open(pipe_name) {
                Ok(client) => return Ok(client),
                Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
                Err(err) => {
                    if err.kind() == std::io::ErrorKind::PermissionDenied
                        || err.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32)
                    {
                        return Err(CatError::Security(format!(
                            "access denied opening helper service pipe `{pipe_name}`: {err}"
                        )));
                    }
                    return Err(CatError::Process(format!(
                        "failed to connect to helper service pipe `{pipe_name}`: {err}"
                    )));
                }
            }
        }
    }

    pub(super) async fn send_rpc_with_endpoint(
        endpoint: &HelperEndpointConfig,
        command: HelperRpcCommand,
        timeout: Duration,
    ) -> CatResult<HelperRpcResponse> {
        let fut = async move {
            // 1. Connect with SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION.
            let mut client = open_pipe_with_qos(&endpoint.pipe_name).await?;

            // 2. B-P0-3: Authoritatively verify server PID BEFORE reading/sending auth_token.
            verify_pipe_server_identity(&client, endpoint)?;

            // 3. Only after server identity is verified, load auth_token and transmit request.
            let auth_token = read_auth_token(endpoint).map_err(|e| match e {
                AuthReadError::PermissionDenied => CatError::Security(
                    "helper service auth.json is not readable by the current user".into(),
                ),
                AuthReadError::NotFound => {
                    CatError::NotFound("helper service auth.json not found".into())
                }
                AuthReadError::Invalid(msg) => CatError::Security(msg),
            })?;

            let req = HelperRpcRequest {
                auth_token,
                command,
            };
            let mut payload = serde_json::to_vec(&req)?;
            if payload.contains(&b'\n') || payload.contains(&b'\r') {
                return Err(CatError::Validation(
                    "serialized helper RPC request contains unexpected newline".into(),
                ));
            }
            payload.push(b'\n');

            client.write_all(&payload).await?;
            client.flush().await?;

            let mut response_bytes = Vec::with_capacity(512);
            let mut limited = (&mut client).take((HELPER_MAX_RESPONSE_BYTES + 1) as u64);
            let mut chunk = [0u8; 2048];
            loop {
                let n = limited.read(&mut chunk).await?;
                if n == 0 {
                    break;
                }
                if let Some(pos) = chunk[..n].iter().position(|&b| b == b'\n') {
                    response_bytes.extend_from_slice(&chunk[..pos]);
                    break;
                }
                response_bytes.extend_from_slice(&chunk[..n]);
                if response_bytes.len() > HELPER_MAX_RESPONSE_BYTES {
                    return Err(CatError::Core(
                        "helper service response exceeded 64 KiB limit".into(),
                    ));
                }
            }

            if response_bytes.is_empty() {
                return Err(CatError::Core(
                    "helper service closed pipe without returning a response".into(),
                ));
            }
            let parsed: HelperRpcResponse = serde_json::from_slice(&response_bytes)?;
            Ok(parsed)
        };

        tokio::time::timeout(timeout, fut).await.map_err(|_| {
            CatError::Process(format!(
                "helper service RPC timed out after {}ms",
                timeout.as_millis()
            ))
        })?
    }

    pub(super) async fn send_rpc(
        command: HelperRpcCommand,
        timeout: Duration,
    ) -> CatResult<HelperRpcResponse> {
        let endpoint = resolve_helper_endpoint();
        send_rpc_with_endpoint(&endpoint, command, timeout).await
    }

    pub(super) fn run_pipe_future_sync<F, T>(fut: F) -> CatResult<T>
    where
        F: std::future::Future<Output = CatResult<T>> + Send + 'static,
        T: Send + 'static,
    {
        let exec = move || -> CatResult<T> {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| {
                    CatError::Process(format!("failed to build helper RPC runtime: {e}"))
                })?;
            rt.block_on(fut)
        };
        if tokio::runtime::Handle::try_current().is_ok() {
            std::thread::Builder::new()
                .name("catcloud-helper-rpc".to_string())
                .spawn(exec)
                .map_err(|e| CatError::Process(format!("failed to spawn helper RPC thread: {e}")))?
                .join()
                .map_err(|_| CatError::Process("helper RPC thread panicked".into()))?
        } else {
            exec()
        }
    }

    pub(super) fn probe_snapshot(
        paths: &AppPaths,
        expected_mihomo_path: Option<&Path>,
        exe_dir: Option<&Path>,
    ) -> TunServiceSnapshot {
        let bundled_bin = resolve_bundled_helper_service_binary(exe_dir);
        let service_binary_path = bundled_bin
            .clone()
            .or_else(|| resolve_helper_service_binary(paths, exe_dir));
        let service_available = service_binary_path.is_some();

        let make_snap = |status: TunServiceStatus, detail: Option<String>| TunServiceSnapshot {
            status,
            service_available,
            service_binary_path: service_binary_path.clone(),
            service_version: None,
            protocol_version: None,
            mihomo_version: None,
            mihomo_sha256: None,
            running_core_pid: None,
            supports_global_preaccel: false,
            detail,
        };

        let endpoint = resolve_helper_endpoint();
        if !endpoint.is_test_override {
            match query_scm_service_process_info(HELPER_SERVICE_NAME) {
                ScmQueryResult::NotInstalled => {
                    return make_snap(TunServiceStatus::NotInstalled, None);
                }
                ScmQueryResult::Error(msg) => {
                    return make_snap(TunServiceStatus::Error(msg.clone()), Some(msg));
                }
                ScmQueryResult::Status(ssp) => {
                    if ssp.dwCurrentState != SERVICE_RUNNING {
                        return make_snap(
                            TunServiceStatus::Stopped,
                            Some(format!("SCM service state={}", ssp.dwCurrentState)),
                        );
                    }
                }
            }
        } else if !endpoint.service_root.join("test-server.pid").is_file() {
            return make_snap(TunServiceStatus::NotInstalled, None);
        }

        // Check auth token readability before issuing ping so we report `AuthUnavailable` precisely.
        match read_auth_token(&endpoint) {
            Ok(_) => {}
            Err(AuthReadError::PermissionDenied) => {
                return make_snap(
                    TunServiceStatus::AuthUnavailable,
                    Some("当前用户无权读取后台服务认证凭证（auth.json）".into()),
                );
            }
            Err(AuthReadError::NotFound) => {
                return make_snap(
                    TunServiceStatus::AuthUnavailable,
                    Some("后台服务认证凭证（auth.json）缺失".into()),
                );
            }
            Err(AuthReadError::Invalid(msg)) => {
                return make_snap(TunServiceStatus::Error(msg.clone()), Some(msg));
            }
        }

        let endpoint_clone = endpoint.clone();
        let ping_res = run_pipe_future_sync(async move {
            send_rpc_with_endpoint(&endpoint_clone, HelperRpcCommand::Ping, HELPER_RPC_PROBE_TIMEOUT)
                .await
        });

        let ping = match ping_res {
            Ok(resp) => resp,
            Err(CatError::Security(msg)) if msg.contains("auth.json") || msg.contains("access denied") => {
                return make_snap(TunServiceStatus::AuthUnavailable, Some(msg));
            }
            Err(err) => {
                let msg = err.to_string();
                return make_snap(TunServiceStatus::Error(msg.clone()), Some(msg));
            }
        };

        if !ping.ok {
            let err_msg = match (
                ping.code.as_deref().map(str::trim).filter(|s| !s.is_empty()),
                ping.error.as_deref().map(str::trim).filter(|s| !s.is_empty()),
            ) {
                (Some(c), Some(e)) if !e.contains(c) => format!("[{c}] {e}"),
                (_, Some(e)) => e.to_string(),
                (Some(c), None) => format!("[{c}]"),
                (None, None) => "helper service Ping returned ok=false".to_string(),
            };
            let status = if ping
                .code
                .as_deref()
                .is_some_and(|c| c.eq_ignore_ascii_case("UNAUTHORIZED") || c.eq_ignore_ascii_case("ERR:UNAUTHORIZED"))
            {
                TunServiceStatus::AuthUnavailable
            } else {
                TunServiceStatus::Error(err_msg.clone())
            };
            let running_core_pid = ping.is_running().then_some(ping.pid).flatten();
            return TunServiceSnapshot {
                status,
                service_available,
                service_binary_path,
                service_version: ping.service_version,
                protocol_version: ping.protocol_version,
                mihomo_version: ping.mihomo_version,
                mihomo_sha256: ping.mihomo_sha256,
                running_core_pid,
                supports_global_preaccel: ping.supports_global_preaccel == Some(true),
                detail: Some(err_msg),
            };
        }

        // 1. Verify wire protocol compatibility and managed `mihomo.exe` SHA-256 parity BEFORE
        //    checking whether the bundled `catcloud-service.exe` binary changed across shell versions.
        //    This ensures `ServiceOutdated` with matching `HELPER_PROTOCOL_VERSION` strictly implies
        //    both protocol compatibility and `mihomo.exe` SHA-256 parity (so zero-downtime shell
        //    hot-swaps never silently drop an active TUN NIC while still surfacing optional service
        //    upgrades in Settings).
        let mut status = TunServiceStatus::Running;
        let mut detail: Option<String> = None;

        if ping.protocol_version != Some(HELPER_PROTOCOL_VERSION) {
            status = TunServiceStatus::ServiceOutdated;
            detail = Some(format!(
                "protocol version mismatch (service={:?}, expected={HELPER_PROTOCOL_VERSION})",
                ping.protocol_version
            ));
        }

        // 2. Check managed mihomo.exe SHA-256 -> CoreMismatch / Error whenever protocol is
        //    compatible (strictly fail-closed on missing/unreadable local binary or empty service hash).
        if status == TunServiceStatus::Running {
            let service_mihomo_sha = ping
                .mihomo_sha256
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if service_mihomo_sha.is_none() {
                status = TunServiceStatus::CoreMismatch;
                detail = Some("managed service reported missing mihomo.exe SHA-256".into());
            } else if let Some(expected_mihomo) = expected_mihomo_path {
                if !expected_mihomo.is_file() {
                    let msg = "expected local mihomo.exe binary is missing; refusing TUN verification"
                        .to_string();
                    status = TunServiceStatus::Error(msg.clone());
                    detail = Some(msg);
                } else {
                    match compute_file_sha256_cached(expected_mihomo) {
                        Ok(expected_sha) => {
                            let matches_core = service_mihomo_sha
                                .is_some_and(|actual| actual.eq_ignore_ascii_case(&expected_sha));
                            if !matches_core {
                                status = TunServiceStatus::CoreMismatch;
                                detail = Some(
                                    "managed service mihomo.exe SHA-256 differs from active core binary"
                                        .into(),
                                );
                            }
                        }
                        Err(err) => {
                            let msg = format!(
                                "failed to hash expected mihomo.exe binary for service parity check: {err}"
                            );
                            status = TunServiceStatus::Error(msg.clone());
                            detail = Some(msg);
                        }
                    }
                }
            }
        }

        let supports_global_preaccel = ping.supports_global_preaccel == Some(true);

        // 3. Check bundled service binary SHA-256 and global pre-accel capability -> ServiceOutdated
        //    (protocol & mihomo already verified, so TUN continues operating seamlessly).
        if status == TunServiceStatus::Running {
            if let (Some(bundled), Some(running_svc_sha)) =
                (bundled_bin.as_deref(), ping.service_sha256.as_deref())
            {
                if let Ok(expected_svc_sha) = compute_file_sha256_cached(bundled) {
                    if !expected_svc_sha.eq_ignore_ascii_case(running_svc_sha.trim()) {
                        status = TunServiceStatus::ServiceOutdated;
                        detail = Some(
                            "installed helper service binary differs from bundled version".into(),
                        );
                    }
                }
            }
            #[cfg(all(windows, not(target_arch = "aarch64")))]
            if status == TunServiceStatus::Running && !supports_global_preaccel {
                status = TunServiceStatus::ServiceOutdated;
                detail = Some(
                    "installed helper service does not support standalone global pre-acceleration yet"
                        .into(),
                );
            }
        }

        let running_core_pid = ping.is_running().then_some(ping.pid).flatten();
        TunServiceSnapshot {
            status,
            service_available,
            service_binary_path,
            service_version: ping.service_version,
            protocol_version: ping.protocol_version,
            mihomo_version: ping.mihomo_version,
            mihomo_sha256: ping.mihomo_sha256,
            running_core_pid,
            supports_global_preaccel,
            detail,
        }
    }

    pub(super) fn supports_global_preaccel_fast() -> bool {
        #[cfg(target_arch = "aarch64")]
        {
            false
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            let endpoint = resolve_helper_endpoint();
            if !endpoint.is_test_override {
                match query_scm_service_process_info(HELPER_SERVICE_NAME) {
                    ScmQueryResult::Status(ssp) if ssp.dwCurrentState == SERVICE_RUNNING => {}
                    _ => return false,
                }
            } else if !endpoint.service_root.join("test-server.pid").is_file() {
                return false;
            }
            let endpoint_clone = endpoint.clone();
            let Ok(ping) = run_pipe_future_sync(async move {
                send_rpc_with_endpoint(
                    &endpoint_clone,
                    HelperRpcCommand::Ping,
                    HELPER_RPC_FAST_PROBE_TIMEOUT,
                )
                .await
            }) else {
                return false;
            };
            ping.ok
                && ping.protocol_version == Some(HELPER_PROTOCOL_VERSION)
                && ping.supports_global_preaccel == Some(true)
        }
    }

    pub(super) fn is_ready_fast(expected_mihomo_path: Option<&Path>) -> bool {
        let endpoint = resolve_helper_endpoint();
        if !endpoint.is_test_override {
            match query_scm_service_process_info(HELPER_SERVICE_NAME) {
                ScmQueryResult::Status(ssp) if ssp.dwCurrentState == SERVICE_RUNNING => {}
                _ => return false,
            }
        } else if !endpoint.service_root.join("test-server.pid").is_file() {
            return false;
        }

        let endpoint_clone = endpoint.clone();
        let Ok(ping) = run_pipe_future_sync(async move {
            send_rpc_with_endpoint(
                &endpoint_clone,
                HelperRpcCommand::Ping,
                HELPER_RPC_FAST_PROBE_TIMEOUT,
            )
            .await
        }) else {
            return false;
        };

        if !ping.ok || ping.protocol_version != Some(HELPER_PROTOCOL_VERSION) {
            return false;
        }

        // After a zero-downtime shell hot-swap, the installed helper service may still be running
        // the prior shell's binary with an identical wire protocol and matching managed `mihomo`
        // SHA-256. Keep it operational for TUN/L3 restarts while `probe_status_sync` continues to
        // report `TunServiceStatus::ServiceOutdated` for optional in-app upgrades.
        let Some(service_mihomo_sha) = ping
            .mihomo_sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return false;
        };
        if let Some(expected_mihomo) = expected_mihomo_path {
            if !expected_mihomo.is_file() {
                return false;
            }
            let Ok(expected_sha) = compute_file_sha256_cached(expected_mihomo) else {
                return false;
            };
            if !service_mihomo_sha.eq_ignore_ascii_case(&expected_sha) {
                return false;
            }
        }

        true
    }

    fn generate_32_hex_nonce() -> String {
        let mut bytes = [0u8; 16];
        rand::fill(&mut bytes[..]);
        hex::encode(bytes)
    }

    fn join_quoted_windows_args(args: &[String]) -> CatResult<String> {
        let mut quoted = Vec::with_capacity(args.len());
        for arg in args {
            quoted.push(quote_windows_arg(arg)?);
        }
        Ok(quoted.join(" "))
    }

    /// Invoke `exe_path` elevated via `ShellExecuteExW("runas")` and wait for process exit.
    /// Returns `Ok(None)` when the user cancels the UAC prompt (`ERROR_CANCELLED = 1223`).
    fn run_elevated_and_wait(
        exe_path: &Path,
        args: &[String],
        wait_timeout_ms: u32,
    ) -> CatResult<Option<u32>> {
        if !exe_path.is_file() {
            return Err(CatError::NotFound(format!(
                "helper service executable not found at `{}`",
                exe_path.display()
            )));
        }
        let norm_exe = normalize_os_path(
            &std::fs::canonicalize(exe_path).unwrap_or_else(|_| exe_path.to_path_buf()),
        );
        let work_dir = norm_exe
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        let params_str = join_quoted_windows_args(args)?;

        let verb_w = to_wide_null("runas");
        let file_w = to_wide_null(&norm_exe.to_string_lossy());
        let params_w = to_wide_null(&params_str);
        let dir_w = to_wide_null(&work_dir.to_string_lossy());

        // SAFETY: All wide string buffers remain alive throughout the `ShellExecuteExW` call,
        // and the returned `hProcess` handle is unconditionally closed by `WinHandleGuard`.
        unsafe {
            let mut sei: SHELLEXECUTEINFOW = std::mem::zeroed();
            sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
            sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
            sei.lpVerb = verb_w.as_ptr();
            sei.lpFile = file_w.as_ptr();
            sei.lpParameters = params_w.as_ptr();
            sei.lpDirectory = dir_w.as_ptr();
            sei.nShow = SW_HIDE;

            if ShellExecuteExW(&mut sei) == 0 {
                let err = GetLastError();
                if err == ERROR_CANCELLED {
                    return Ok(None);
                }
                return Err(CatError::Process(format!(
                    "ShellExecuteExW(runas) failed for `{}` (win32_err={err})",
                    norm_exe.display()
                )));
            }

            if sei.hProcess.is_null() {
                return Err(CatError::Process(
                    "ShellExecuteExW succeeded without returning a process handle".into(),
                ));
            }
            let proc_guard = WinHandleGuard(sei.hProcess);

            let wait_res = WaitForSingleObject(proc_guard.0, wait_timeout_ms);
            if wait_res == WAIT_TIMEOUT {
                return Err(CatError::Process(format!(
                    "elevated helper service operation timed out after {}s",
                    wait_timeout_ms / 1000
                )));
            }
            if wait_res != WAIT_OBJECT_0 {
                let err = GetLastError();
                return Err(CatError::Process(format!(
                    "WaitForSingleObject failed for elevated helper service (status={wait_res}, win32_err={err})"
                )));
            }

            let mut exit_code: u32 = 1;
            if GetExitCodeProcess(proc_guard.0, &mut exit_code) == 0 {
                let err = GetLastError();
                return Err(CatError::Process(format!(
                    "GetExitCodeProcess failed for elevated helper service (win32_err={err})"
                )));
            }
            Ok(Some(exit_code))
        }
    }

    fn interpret_action_result(
        action_label: &str,
        candidate_paths: &[PathBuf],
        exit_code: u32,
    ) -> CatResult<bool> {
        for result_path in candidate_paths {
            if let Ok(raw) = std::fs::read_to_string(result_path) {
                if let Ok(parsed) = serde_json::from_str::<ActionResultFile>(&raw) {
                    if parsed.ok && exit_code == 0 {
                        return Ok(true);
                    }
                    let detail = match (
                        parsed.code.as_deref().map(str::trim).filter(|s| !s.is_empty()),
                        parsed.error.as_deref().map(str::trim).filter(|s| !s.is_empty()),
                    ) {
                        (Some(c), Some(e)) if !e.contains(c) => format!("[{c}] {e}"),
                        (_, Some(e)) => e.to_string(),
                        (Some(c), None) => format!("[{c}]"),
                        (None, None) => format!("exit code {exit_code}"),
                    };
                    return Err(CatError::Process(format!(
                        "{action_label} failed: {detail}"
                    )));
                }
            }
        }

        if exit_code == 0 {
            Ok(true)
        } else {
            Err(CatError::Process(format!(
                "{action_label} exited with code {exit_code}"
            )))
        }
    }

    fn action_result_candidate_paths(nonce: &str) -> Vec<PathBuf> {
        let prod_root = production_service_root();
        let filename = format!("last-result-{nonce}.json");
        let mut out = vec![prod_root.join(&filename)];
        if let Some(parent) = prod_root.parent() {
            out.push(parent.join(&filename));
        }
        out
    }

    pub(super) fn install_or_upgrade_elevated(
        service_exe: &Path,
        mihomo_exe: &Path,
    ) -> CatResult<bool> {
        if !mihomo_exe.is_file() {
            return Err(CatError::NotFound(format!(
                "Mihomo binary not found at `{}`",
                mihomo_exe.display()
            )));
        }
        let norm_mihomo = normalize_os_path(
            &std::fs::canonicalize(mihomo_exe).unwrap_or_else(|_| mihomo_exe.to_path_buf()),
        );
        let user_sid = get_current_user_sid_string()?;
        let nonce = generate_32_hex_nonce();
        let args = vec![
            "--install".to_string(),
            "--source-mihomo".to_string(),
            norm_mihomo.to_string_lossy().into_owned(),
            "--user-sid".to_string(),
            user_sid,
            "--result-nonce".to_string(),
            nonce.clone(),
        ];

        let Some(exit_code) = run_elevated_and_wait(service_exe, &args, 30_000)? else {
            return Ok(false);
        };
        let candidates = action_result_candidate_paths(&nonce);
        interpret_action_result(
            "install/upgrade CatCloudHelperService",
            &candidates,
            exit_code,
        )
    }

    pub(super) fn sync_core_elevated(service_exe: &Path, mihomo_exe: &Path) -> CatResult<bool> {
        if !mihomo_exe.is_file() {
            return Err(CatError::NotFound(format!(
                "Mihomo binary not found at `{}`",
                mihomo_exe.display()
            )));
        }
        let norm_mihomo = normalize_os_path(
            &std::fs::canonicalize(mihomo_exe).unwrap_or_else(|_| mihomo_exe.to_path_buf()),
        );
        let nonce = generate_32_hex_nonce();
        let args = vec![
            "--sync-core".to_string(),
            "--source-mihomo".to_string(),
            norm_mihomo.to_string_lossy().into_owned(),
            "--result-nonce".to_string(),
            nonce.clone(),
        ];

        let Some(exit_code) = run_elevated_and_wait(service_exe, &args, 30_000)? else {
            return Ok(false);
        };
        let candidates = action_result_candidate_paths(&nonce);
        interpret_action_result("sync CatCloudHelperService core", &candidates, exit_code)
    }

    pub(super) fn uninstall_elevated(service_exe: &Path) -> CatResult<bool> {
        let nonce = generate_32_hex_nonce();
        let prod_root = production_service_root();
        let parent_dir = prod_root
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or(prod_root);
        let result_path = parent_dir.join(format!("last-uninstall-result-{nonce}.json"));

        // Use `--result-nonce` under `%ProgramData%\CatCloud` so Over-the-Shoulder UAC
        // (standard user authenticating with a different administrator account) never fails
        // cross-account `%TEMP%` validation.
        let args = vec![
            "--uninstall".to_string(),
            "--result-nonce".to_string(),
            nonce,
        ];

        let Some(exit_code) = run_elevated_and_wait(service_exe, &args, 30_000)? else {
            return Ok(false);
        };
        interpret_action_result(
            "uninstall CatCloudHelperService",
            &[result_path],
            exit_code,
        )
    }
}

// ============================================================================
// Public Cross-Platform API Surface
// ============================================================================

/// Probe `CatCloudHelperService` status, version, protocol compatibility, and managed core SHA-256
/// within a strict non-blocking short timeout (`600ms`).
pub fn probe_tun_service_snapshot(
    paths: &AppPaths,
    expected_mihomo_path: Option<&Path>,
    exe_dir: Option<&Path>,
) -> TunServiceSnapshot {
    #[cfg(windows)]
    {
        win_impl::probe_snapshot(paths, expected_mihomo_path, exe_dir)
    }
    #[cfg(not(windows))]
    {
        let _ = (paths, expected_mihomo_path, exe_dir);
        TunServiceSnapshot::unsupported()
    }
}

/// Fast readiness probe checking whether `CatCloudHelperService` is running, protocol-compatible,
/// and matching `expected_mihomo_path` (if provided).
pub fn is_helper_service_ready_fast(expected_mihomo_path: Option<&Path>) -> bool {
    #[cfg(windows)]
    {
        win_impl::is_ready_fast(expected_mihomo_path)
    }
    #[cfg(not(windows))]
    {
        let _ = expected_mihomo_path;
        false
    }
}

/// Send a `Ping` RPC to `CatCloudHelperService` with short timeout (`600ms`).
pub async fn rpc_ping() -> CatResult<HelperRpcResponse> {
    #[cfg(windows)]
    {
        win_impl::send_rpc(HelperRpcCommand::Ping, HELPER_RPC_PROBE_TIMEOUT).await
    }
    #[cfg(not(windows))]
    {
        Err(CatError::Process(
            "CatCloudHelperService is only supported on Windows".into(),
        ))
    }
}

/// Send a `StartCore` RPC to `CatCloudHelperService`.
pub async fn rpc_start_core(params: &StartCoreRpcParams) -> CatResult<HelperRpcResponse> {
    #[cfg(windows)]
    {
        let norm_work = normalize_os_path(&params.working_dir);
        let norm_cfg = normalize_os_path(&params.config_path);
        let cmd = HelperRpcCommand::StartCore {
            working_dir: norm_work.to_string_lossy().into_owned(),
            config_path: norm_cfg.to_string_lossy().into_owned(),
            controller_port: params.controller_port,
            client_controller_secret: params.client_controller_secret.clone(),
            expected_mihomo_sha256: params.expected_mihomo_sha256.clone(),
            gomemlimit_mib: params.gomemlimit_mib,
            gogc: params.gogc,
            watch_owner_pid: params.watch_owner_pid,
        };
        win_impl::send_rpc(cmd, HELPER_RPC_START_TIMEOUT).await
    }
    #[cfg(not(windows))]
    {
        let _ = params;
        Err(CatError::Process(
            "CatCloudHelperService is only supported on Windows".into(),
        ))
    }
}

/// Send a `ReloadCore` RPC to `CatCloudHelperService` (re-sanitizes YAML and atomically rotates
/// the filtered controller proxy secret).
pub async fn rpc_reload_core(params: &ReloadCoreRpcParams) -> CatResult<HelperRpcResponse> {
    #[cfg(windows)]
    {
        let norm_work = normalize_os_path(&params.working_dir);
        let norm_cfg = normalize_os_path(&params.config_path);
        let cmd = HelperRpcCommand::ReloadCore {
            working_dir: norm_work.to_string_lossy().into_owned(),
            config_path: norm_cfg.to_string_lossy().into_owned(),
            next_controller_secret: params.next_controller_secret.clone(),
            expected_pid: params.expected_pid,
        };
        win_impl::send_rpc(cmd, HELPER_RPC_RELOAD_TIMEOUT).await
    }
    #[cfg(not(windows))]
    {
        let _ = params;
        Err(CatError::Process(
            "CatCloudHelperService is only supported on Windows".into(),
        ))
    }
}

/// Send a `StopCore` RPC to `CatCloudHelperService` with a strict total timeout `<= 600ms`
/// to preserve the Windows `WM_ENDSESSION` shutdown budget.
pub async fn rpc_stop_core(params: &StopCoreRpcParams) -> CatResult<HelperRpcResponse> {
    #[cfg(windows)]
    {
        let expected_working_dir = params
            .expected_working_dir
            .as_deref()
            .map(|p| normalize_os_path(p).to_string_lossy().into_owned());
        let cmd = HelperRpcCommand::StopCore {
            expected_pid: params.expected_pid,
            expected_working_dir,
            disable_tun_first: params.disable_tun_first,
        };
        win_impl::send_rpc(cmd, HELPER_RPC_STOP_MAX_TIMEOUT).await
    }
    #[cfg(not(windows))]
    {
        let _ = params;
        Err(CatError::Process(
            "CatCloudHelperService is only supported on Windows".into(),
        ))
    }
}

/// Send a `PrepareHandoff` RPC to `CatCloudHelperService` to arm a bounded zero-downtime core
/// handoff window and obtain a single-use `handoff_token`.
pub async fn rpc_prepare_handoff(params: &PrepareHandoffRpcParams) -> CatResult<HelperRpcResponse> {
    #[cfg(windows)]
    {
        let expected_working_dir = params
            .expected_working_dir
            .as_deref()
            .map(|p| normalize_os_path(p).to_string_lossy().into_owned());
        let cmd = HelperRpcCommand::PrepareHandoff {
            expected_pid: params.expected_pid,
            expected_working_dir,
            grace_secs: params.grace_secs.clamp(5, 60),
        };
        win_impl::send_rpc(cmd, HELPER_RPC_HANDOFF_TIMEOUT).await
    }
    #[cfg(not(windows))]
    {
        let _ = params;
        Err(CatError::Process(
            "CatCloudHelperService is only supported on Windows".into(),
        ))
    }
}

/// Send a `ClaimHandoff` RPC to `CatCloudHelperService` to reclaim an armed live core, atomically
/// rotate its filtered controller secret, and bind the new desktop shell's owner watchdog.
pub async fn rpc_claim_handoff(params: &ClaimHandoffRpcParams) -> CatResult<HelperRpcResponse> {
    #[cfg(windows)]
    {
        let expected_working_dir = params
            .expected_working_dir
            .as_deref()
            .map(|p| normalize_os_path(p).to_string_lossy().into_owned());
        let cmd = HelperRpcCommand::ClaimHandoff {
            handoff_token: params.handoff_token.clone(),
            next_controller_secret: params.next_controller_secret.clone(),
            expected_working_dir,
            watch_owner_pid: params.watch_owner_pid,
        };
        win_impl::send_rpc(cmd, HELPER_RPC_HANDOFF_TIMEOUT).await
    }
    #[cfg(not(windows))]
    {
        let _ = params;
        Err(CatError::Process(
            "CatCloudHelperService is only supported on Windows".into(),
        ))
    }
}

/// Send a `Status` RPC to `CatCloudHelperService` with a caller-bounded timeout (clamped `<= 600ms`).
pub async fn rpc_status(timeout: Duration) -> CatResult<HelperRpcResponse> {
    #[cfg(windows)]
    {
        let clamped = timeout.min(HELPER_RPC_PROBE_TIMEOUT);
        win_impl::send_rpc(HelperRpcCommand::Status, clamped).await
    }
    #[cfg(not(windows))]
    {
        let _ = timeout;
        Err(CatError::Process(
            "CatCloudHelperService is only supported on Windows".into(),
        ))
    }
}

/// Synchronous wrapper around `Status` RPC for cross-IL `runtime-controller.json` verification
/// (safe to call both outside and inside an active Tokio runtime).
pub fn rpc_status_sync(timeout: Duration) -> CatResult<HelperRpcResponse> {
    #[cfg(windows)]
    {
        let clamped = timeout.min(HELPER_RPC_PROBE_TIMEOUT);
        win_impl::run_pipe_future_sync(async move {
            win_impl::send_rpc(HelperRpcCommand::Status, clamped).await
        })
    }
    #[cfg(not(windows))]
    {
        let _ = timeout;
        Err(CatError::Process(
            "CatCloudHelperService is only supported on Windows".into(),
        ))
    }
}

/// Fast check returning `true` strictly when `CatCloudHelperService` is running, authenticated,
/// protocol-compatible, AND explicitly advertised `supports_global_preaccel == true`.
pub fn is_tun_service_global_preaccel_ready_fast() -> bool {
    #[cfg(windows)]
    {
        win_impl::supports_global_preaccel_fast()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Fetch bounded trailing stderr lines captured in-memory by `CatCloudHelperService`.
pub async fn rpc_get_stderr_tail() -> CatResult<HelperRpcResponse> {
    #[cfg(windows)]
    {
        win_impl::send_rpc(HelperRpcCommand::GetStderrTail, HELPER_RPC_STDERR_TIMEOUT).await
    }
    #[cfg(not(windows))]
    {
        Err(CatError::Process(
            "CatCloudHelperService is only supported on Windows".into(),
        ))
    }
}

/// Start helper-service-hosted standalone WinDivert transparent pre-acceleration.
pub async fn rpc_start_global_preaccel(
    params: &StartGlobalPreAccelRpcParams,
) -> CatResult<HelperRpcResponse> {
    #[cfg(windows)]
    {
        let norm_dir = normalize_os_path(&params.source_windivert_dir);
        let cmd = HelperRpcCommand::StartGlobalPreAccel {
            source_windivert_dir: norm_dir.to_string_lossy().into_owned(),
            socks_port: params.socks_port,
            tunnel_pid: params.tunnel_pid,
            relay_ipv4s: params.relay_ipv4s.clone(),
            skip_443_native: params.skip_443_native,
            scope: params.scope.clone(),
            target_processes: params.target_processes.clone(),
            excluded_processes: params.excluded_processes.clone(),
            excluded_pids: params.excluded_pids.clone(),
            main_core_pid: params.main_core_pid,
            system_proxy_port: params.system_proxy_port,
            probe_urls: params.probe_urls.clone(),
        };
        win_impl::send_rpc(cmd, HELPER_RPC_GLOBAL_PREACCEL_START_TIMEOUT).await
    }
    #[cfg(not(windows))]
    {
        let _ = params;
        Err(CatError::Process(
            "CatCloudHelperService is only supported on Windows".into(),
        ))
    }
}

/// Stop helper-service-hosted standalone WinDivert transparent pre-acceleration.
pub async fn rpc_stop_global_preaccel(teardown_service: bool) -> CatResult<HelperRpcResponse> {
    #[cfg(windows)]
    {
        win_impl::send_rpc(
            HelperRpcCommand::StopGlobalPreAccel { teardown_service },
            HELPER_RPC_GLOBAL_PREACCEL_STOP_TIMEOUT,
        )
        .await
    }
    #[cfg(not(windows))]
    {
        let _ = teardown_service;
        Err(CatError::Process(
            "CatCloudHelperService is only supported on Windows".into(),
        ))
    }
}

/// Query live stats and verification status of helper-service-hosted WinDivert.
pub async fn rpc_status_global_preaccel() -> CatResult<HelperRpcResponse> {
    #[cfg(windows)]
    {
        win_impl::send_rpc(
            HelperRpcCommand::StatusGlobalPreAccel,
            HELPER_RPC_GLOBAL_PREACCEL_STATUS_TIMEOUT,
        )
        .await
    }
    #[cfg(not(windows))]
    {
        Err(CatError::Process(
            "CatCloudHelperService is only supported on Windows".into(),
        ))
    }
}

/// Trigger an on-demand dataplane 204 re-verification inside `CatCloudHelperService`.
pub async fn rpc_reverify_global_preaccel(probe_urls: Vec<String>) -> CatResult<HelperRpcResponse> {
    #[cfg(windows)]
    {
        win_impl::send_rpc(
            HelperRpcCommand::ReverifyGlobalPreAccel { probe_urls },
            HELPER_RPC_GLOBAL_PREACCEL_START_TIMEOUT,
        )
        .await
    }
    #[cfg(not(windows))]
    {
        let _ = probe_urls;
        Err(CatError::Process(
            "CatCloudHelperService is only supported on Windows".into(),
        ))
    }
}

/// Synchronize dynamic `main_core_pid` and user-session `system_proxy_port` into `CatCloudHelperService`.
pub async fn rpc_sync_global_preaccel_runtime(
    main_core_pid: Option<u32>,
    system_proxy_port: Option<u16>,
) -> CatResult<HelperRpcResponse> {
    #[cfg(windows)]
    {
        win_impl::send_rpc(
            HelperRpcCommand::SyncGlobalPreAccelRuntime {
                main_core_pid,
                system_proxy_port,
            },
            HELPER_RPC_GLOBAL_PREACCEL_STATUS_TIMEOUT,
        )
        .await
    }
    #[cfg(not(windows))]
    {
        let _ = (main_core_pid, system_proxy_port);
        Err(CatError::Process(
            "CatCloudHelperService is only supported on Windows".into(),
        ))
    }
}

/// Install or upgrade `CatCloudHelperService` via a single UAC prompt (`ShellExecuteExW("runas")`).
/// Returns `Ok(true)` on success, `Ok(false)` when the user cancels UAC, or `Err` on failure.
pub fn install_or_upgrade_tun_service_elevated(
    service_exe: &Path,
    mihomo_exe: &Path,
) -> CatResult<bool> {
    #[cfg(windows)]
    {
        win_impl::install_or_upgrade_elevated(service_exe, mihomo_exe)
    }
    #[cfg(not(windows))]
    {
        let _ = (service_exe, mihomo_exe);
        Err(CatError::Process(
            "CatCloudHelperService installation is only supported on Windows".into(),
        ))
    }
}

/// Sync a newer `mihomo.exe` into the protected helper service directory via a single UAC prompt
/// without rotating `auth.json` or reinstalling SCM registration.
/// Returns `Ok(true)` on success, `Ok(false)` when the user cancels UAC, or `Err` on failure.
pub fn sync_tun_service_core_elevated(service_exe: &Path, mihomo_exe: &Path) -> CatResult<bool> {
    #[cfg(windows)]
    {
        win_impl::sync_core_elevated(service_exe, mihomo_exe)
    }
    #[cfg(not(windows))]
    {
        let _ = (service_exe, mihomo_exe);
        Err(CatError::Process(
            "CatCloudHelperService core sync is only supported on Windows".into(),
        ))
    }
}

/// Uninstall `CatCloudHelperService` and clean `%ProgramData%\CatCloud\service` via a single UAC
/// prompt. Returns `Ok(true)` on success, `Ok(false)` when the user cancels UAC, or `Err` on failure.
pub fn uninstall_tun_service_elevated(service_exe: &Path) -> CatResult<bool> {
    #[cfg(windows)]
    {
        win_impl::uninstall_elevated(service_exe)
    }
    #[cfg(not(windows))]
    {
        let _ = service_exe;
        Err(CatError::Process(
            "CatCloudHelperService uninstall is only supported on Windows".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn quote_windows_arg_follows_ms_crt_rules_and_rejects_control_chars() {
        // Simple unquoted token
        assert_eq!(quote_windows_arg("--install").unwrap(), "--install");
        assert_eq!(
            quote_windows_arg(r"C:\CatCloud\mihomo.exe").unwrap(),
            r"C:\CatCloud\mihomo.exe"
        );

        // Empty string
        assert_eq!(quote_windows_arg("").unwrap(), "\"\"");

        // Spaces and trailing backslash (must double trailing backslash so closing quote isn't escaped)
        assert_eq!(
            quote_windows_arg(r"C:\Program Files\Cat Cloud\").unwrap(),
            r#""C:\Program Files\Cat Cloud\\""#
        );

        // Embedded quotes and backslashes preceding quotes
        assert_eq!(quote_windows_arg(r#"a"b"#).unwrap(), r#""a\"b""#);
        assert_eq!(quote_windows_arg(r#"a\"b"#).unwrap(), r#""a\\\"b""#);
        assert_eq!(quote_windows_arg(r#"a\\"b"#).unwrap(), r#""a\\\\\"b""#);
        assert_eq!(quote_windows_arg("tab\targ").unwrap(), "\"tab\targ\"");

        // Backslashes not followed by quote or end stay intact inside quotes
        assert_eq!(
            quote_windows_arg(r"C:\My Folder\sub\file.exe").unwrap(),
            r#""C:\My Folder\sub\file.exe""#
        );

        // Forbidden control characters rejected
        assert!(quote_windows_arg("foo\0bar").is_err());
        assert!(quote_windows_arg("foo\nbar").is_err());
        assert!(quote_windows_arg("foo\rbar").is_err());
    }

    #[test]
    fn test_override_enforces_b_p1_2_dual_constraints_and_temp_containment() {
        let temp_base = std::env::temp_dir().join(format!(
            "catcloud-helper-override-base-{}",
            Uuid::new_v4()
        ));
        let valid_root = temp_base.join("svc-test-root");
        let outside_root = std::env::temp_dir().join(format!(
            "catcloud-helper-outside-{}",
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&valid_root).unwrap();
        std::fs::create_dir_all(&outside_root).unwrap();

        let prod_root = PathBuf::from(r"C:\ProgramData\CatCloud\service");
        let valid_pipe = r"\\.\pipe\catcloud-test-e2e_01";

        // 1. Both unset -> production
        let r0 = resolve_helper_endpoint_with(None, None, &temp_base, &prod_root);
        assert!(!r0.is_test_override);
        assert_eq!(r0.pipe_name, HELPER_SERVICE_PIPE_NAME);
        assert_eq!(r0.service_root, prod_root);

        // 2. Only pipe set (root missing) -> production
        let r1 = resolve_helper_endpoint_with(Some(valid_pipe), None, &temp_base, &prod_root);
        assert!(!r1.is_test_override);

        // 3. Only root set (pipe missing) -> production
        let valid_root_str = valid_root.to_string_lossy().into_owned();
        let r2 = resolve_helper_endpoint_with(None, Some(&valid_root_str), &temp_base, &prod_root);
        assert!(!r2.is_test_override);

        // 4. Pipe missing required `\\.\pipe\catcloud-test-` prefix -> production
        let r3 = resolve_helper_endpoint_with(
            Some(r"\\.\pipe\catcloud-helper-service-v1"),
            Some(&valid_root_str),
            &temp_base,
            &prod_root,
        );
        assert!(!r3.is_test_override);

        // 5. Pipe with traversal/slash suffix -> production
        let r4 = resolve_helper_endpoint_with(
            Some(r"\\.\pipe\catcloud-test-bad\sub"),
            Some(&valid_root_str),
            &temp_base,
            &prod_root,
        );
        assert!(!r4.is_test_override);

        // 6. Root equal to temp_base itself (not strictly beneath) -> production
        let temp_base_str = temp_base.to_string_lossy().into_owned();
        let r5 = resolve_helper_endpoint_with(
            Some(valid_pipe),
            Some(&temp_base_str),
            &temp_base,
            &prod_root,
        );
        assert!(!r5.is_test_override);

        // 7. Root outside temp_base -> production
        let outside_str = outside_root.to_string_lossy().into_owned();
        let r6 = resolve_helper_endpoint_with(
            Some(valid_pipe),
            Some(&outside_str),
            &temp_base,
            &prod_root,
        );
        assert!(!r6.is_test_override);

        // 8. Root containing `..` traversal component -> production
        let traversal = valid_root
            .join("..")
            .join(valid_root.file_name().unwrap());
        let traversal_str = traversal.to_string_lossy().into_owned();
        let r7 = resolve_helper_endpoint_with(
            Some(valid_pipe),
            Some(&traversal_str),
            &temp_base,
            &prod_root,
        );
        assert!(!r7.is_test_override);

        // 9. Valid dual override strictly under temp_base -> enabled!
        let r8 = resolve_helper_endpoint_with(
            Some(valid_pipe),
            Some(&valid_root_str),
            &temp_base,
            &prod_root,
        );
        assert!(r8.is_test_override);
        assert_eq!(r8.pipe_name, valid_pipe);
        assert!(helper_paths_match(&r8.service_root, &valid_root));

        let _ = std::fs::remove_dir_all(&temp_base);
        let _ = std::fs::remove_dir_all(&outside_root);
    }

    #[test]
    fn tun_service_status_and_privilege_source_wire_strings_and_serde_roundtrip() {
        let cases = [
            (TunServiceStatus::Unsupported, "unsupported", false),
            (TunServiceStatus::NotInstalled, "not_installed", false),
            (TunServiceStatus::Running, "running", true),
            (TunServiceStatus::Stopped, "stopped", false),
            (TunServiceStatus::CoreMismatch, "core_mismatch", false),
            (TunServiceStatus::ServiceOutdated, "service_outdated", false),
            (TunServiceStatus::AuthUnavailable, "auth_unavailable", false),
            (TunServiceStatus::Error("pipe timeout".into()), "error", false),
        ];

        for (status, expected_wire, expected_ready) in cases {
            assert_eq!(status.as_wire_str(), expected_wire);
            assert_eq!(status.is_ready(), expected_ready);
            let encoded = serde_json::to_string(&status).expect("serialize TunServiceStatus");
            let decoded: TunServiceStatus =
                serde_json::from_str(&encoded).expect("deserialize TunServiceStatus");
            assert_eq!(decoded, status);
        }

        assert_eq!(TunPrivilegeSource::None.as_wire_str(), "none");
        assert_eq!(TunPrivilegeSource::Service.as_wire_str(), "service");
        assert_eq!(
            TunPrivilegeSource::ElevatedProcess.as_wire_str(),
            "elevated_process"
        );
        assert_eq!(TunPrivilegeSource::LinuxCap.as_wire_str(), "linux_cap");

        let running_snap = TunServiceSnapshot {
            status: TunServiceStatus::Running,
            protocol_version: Some(HELPER_PROTOCOL_VERSION),
            ..TunServiceSnapshot::unsupported()
        };
        assert!(running_snap.can_operate_tun());

        let compat_outdated_snap = TunServiceSnapshot {
            status: TunServiceStatus::ServiceOutdated,
            protocol_version: Some(HELPER_PROTOCOL_VERSION),
            mihomo_sha256: Some("deadbeef".to_string()),
            ..TunServiceSnapshot::unsupported()
        };
        assert!(!compat_outdated_snap.is_ready());
        assert!(compat_outdated_snap.can_operate_tun());

        let missing_hash_outdated_snap = TunServiceSnapshot {
            status: TunServiceStatus::ServiceOutdated,
            protocol_version: Some(HELPER_PROTOCOL_VERSION),
            mihomo_sha256: None,
            ..TunServiceSnapshot::unsupported()
        };
        assert!(!missing_hash_outdated_snap.can_operate_tun());

        let blank_hash_outdated_snap = TunServiceSnapshot {
            status: TunServiceStatus::ServiceOutdated,
            protocol_version: Some(HELPER_PROTOCOL_VERSION),
            mihomo_sha256: Some("   ".to_string()),
            ..TunServiceSnapshot::unsupported()
        };
        assert!(!blank_hash_outdated_snap.can_operate_tun());

        let incompat_outdated_snap = TunServiceSnapshot {
            status: TunServiceStatus::ServiceOutdated,
            protocol_version: Some(HELPER_PROTOCOL_VERSION + 1),
            ..TunServiceSnapshot::unsupported()
        };
        assert!(!incompat_outdated_snap.can_operate_tun());

        let core_mismatch_snap = TunServiceSnapshot {
            status: TunServiceStatus::CoreMismatch,
            protocol_version: Some(HELPER_PROTOCOL_VERSION),
            ..TunServiceSnapshot::unsupported()
        };
        assert!(!core_mismatch_snap.can_operate_tun());
        assert!(!core_mismatch_snap.can_host_global_preaccel());

        // Old helper service (v0.2.9) lacks `supports_global_preaccel`: TUN stays operational,
        // while global pre-accel RPCs remain strictly gated until the user upgrades the service.
        let legacy_v029_snap = TunServiceSnapshot {
            status: TunServiceStatus::ServiceOutdated,
            protocol_version: Some(HELPER_PROTOCOL_VERSION),
            mihomo_sha256: Some("deadbeef".to_string()),
            supports_global_preaccel: false,
            ..TunServiceSnapshot::unsupported()
        };
        assert!(legacy_v029_snap.can_operate_tun());
        assert!(!legacy_v029_snap.can_host_global_preaccel());

        let upgraded_snap = TunServiceSnapshot {
            status: TunServiceStatus::Running,
            protocol_version: Some(HELPER_PROTOCOL_VERSION),
            mihomo_sha256: Some("deadbeef".to_string()),
            supports_global_preaccel: true,
            ..TunServiceSnapshot::unsupported()
        };
        assert!(upgraded_snap.can_operate_tun());
        assert!(upgraded_snap.can_host_global_preaccel());
    }

    #[test]
    fn helper_rpc_response_and_request_wire_contract_roundtrip() {
        let raw = r#"{
            "ok": true,
            "service_version": "0.1.6",
            "protocol_version": 1,
            "service_sha256": "abcd",
            "mihomo_version": "v1.19.34",
            "mihomo_sha256": "1234",
            "running": true,
            "pid": 8888,
            "process_start_time_unix": 1764200123,
            "working_dir": "C:\\Users\\Demo\\run",
            "config_path": "C:\\Users\\Demo\\run\\runtime.yaml",
            "controller_port": 9090,
            "started_at": "2026-11-29T12:00:00Z"
        }"#;
        let resp: HelperRpcResponse = serde_json::from_str(raw).expect("parse response");
        assert!(resp.ok);
        assert!(resp.is_running());
        assert_eq!(resp.running, Some(true));
        assert_eq!(resp.protocol_version, Some(HELPER_PROTOCOL_VERSION));
        assert_eq!(resp.pid, Some(8888));
        assert_eq!(resp.process_start_time_unix, Some(1_764_200_123));
        assert_eq!(resp.controller_port, Some(9090));
        assert!(resp.stopped_pid.is_none());
        assert!(resp.stderr_tail.is_none());

        // Wire request tags must match `crates/catcloud-service/src/protocol.rs` verbatim (`"action"`).
        let ping_req = HelperRpcRequest {
            auth_token: "a".repeat(64),
            command: HelperRpcCommand::Ping,
        };
        let ping_json: serde_json::Value =
            serde_json::to_value(&ping_req).expect("serialize ping request");
        assert_eq!(ping_json["action"], "ping");
        assert_eq!(ping_json["auth_token"], "a".repeat(64));

        let reload_req = HelperRpcRequest {
            auth_token: "b".repeat(64),
            command: HelperRpcCommand::ReloadCore {
                working_dir: "/tmp/run".into(),
                config_path: "/tmp/run/runtime.yaml".into(),
                next_controller_secret: Some("rot-secret".into()),
                expected_pid: Some(4242),
            },
        };
        let reload_json: serde_json::Value =
            serde_json::to_value(&reload_req).expect("serialize reload request");
        assert_eq!(reload_json["action"], "reload_core");
        assert_eq!(reload_json["next_controller_secret"], "rot-secret");
        assert_eq!(reload_json["expected_pid"], 4242);

        // Redacted Debug formatting on RPC params must never leak controller secrets.
        let start_params = StartCoreRpcParams {
            working_dir: PathBuf::from("/tmp/run"),
            config_path: PathBuf::from("/tmp/run/runtime.yaml"),
            controller_port: 9090,
            client_controller_secret: "super-secret-value-xyz".into(),
            expected_mihomo_sha256: None,
            gomemlimit_mib: 64,
            gogc: 25,
            watch_owner_pid: true,
        };
        assert!(!format!("{start_params:?}").contains("super-secret-value-xyz"));

        let reload_params = ReloadCoreRpcParams {
            working_dir: PathBuf::from("/tmp/run"),
            config_path: PathBuf::from("/tmp/run/runtime.yaml"),
            next_controller_secret: Some("rotated-secret-abc".into()),
            expected_pid: Some(4242),
        };
        assert!(!format!("{reload_params:?}").contains("rotated-secret-abc"));
    }
}
