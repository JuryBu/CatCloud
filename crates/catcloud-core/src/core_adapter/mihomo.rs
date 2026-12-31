use crate::core_adapter::helper_service::{
    ClaimHandoffRpcParams, PrepareHandoffRpcParams, ReloadCoreRpcParams, StartCoreRpcParams,
    StopCoreRpcParams, helper_paths_match, is_helper_service_ready_fast, rpc_claim_handoff,
    rpc_get_stderr_tail, rpc_prepare_handoff, rpc_reload_core, rpc_start_core, rpc_status,
    rpc_status_sync, rpc_stop_core,
};
use crate::core_adapter::port_guard::PortShiftNotice;
use crate::core_adapter::stream_client::{MihomoStreamClient, RawConnectionsResponse};
use crate::core_adapter::{
    ActiveConnection, BoxFuture, ConnectionsSnapshot, CoreAdapter, CoreRuntimeStatus,
    CoreStartRequest, ReloadLevel, format_http_base_url, percent_encode_path_segment,
};
use crate::error::{CatError, CatResult};
use crate::models::{AppConfig, CoreKind, ProxyMode};
use crate::paths::AppPaths;
use crate::process_guard::{CoreJobGuard, JobGuard, terminate_verified_local_process};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;
use url::Url;

mod chain_teardown;

pub use chain_teardown::{ChainLandingEndpoint, ChainRelayTeardownScope, FrozenChainConnections};

/// Maximum wait window for a local Mihomo core's external controller to come online after spawning.
const STARTUP_READY_TIMEOUT: Duration = Duration::from_secs(8);

/// Maximum wait window for a helper-service-managed Mihomo core (allows extra headroom for
/// Wintun/WFP/GeoData cold start while premature exits are still detected within ~300ms).
const SERVICE_STARTUP_READY_TIMEOUT: Duration = Duration::from_secs(14);

/// Minimum interval between `status` liveness RPCs while waiting for a helper-service core to start.
const SERVICE_LIVENESS_CHECK_INTERVAL: Duration = Duration::from_millis(300);

/// Timeout for helper-service `Status` Named Pipe RPC during managed core liveness probes.
const SERVICE_LIVENESS_RPC_TIMEOUT: Duration = Duration::from_millis(600);

/// Timeout for lock-free loopback controller `GET /version` fallback probes when the helper-service
/// Named Pipe `Status` RPC transiently errors or times out.
const SERVICE_LOOPBACK_LIVENESS_TIMEOUT: Duration = Duration::from_millis(600);

/// Polling interval while waiting for `/version` during core startup.
const STARTUP_POLL_INTERVAL: Duration = Duration::from_millis(80);

/// Bounded in-memory ring buffer capacity (16 KiB) capturing merged stdout+stderr for local cores.
const LOCAL_OUTPUT_RING_CAPACITY: usize = 16 * 1024;

/// Hard upper limit (64 KiB) for captured stdout/stderr during `mihomo -t` config verification.
const MAX_VERIFY_OUTPUT_BYTES: usize = 64 * 1024;

/// Maximum trailing stderr bytes attached to startup failure diagnostics.
const MAX_STARTUP_STDERR_TAIL_BYTES: usize = 4 * 1024;

/// Filename under `working_dir` capturing Mihomo stderr without blocking pipes.
const MIHOMO_STDERR_LOG_FILENAME: &str = "mihomo-stderr.log";

/// Ephemeral runtime controller metadata written under `data/run/runtime-controller.json`
/// while the managed core is active so sibling local CLI commands (`catcloud net doctor`,
/// `net connections`, `config reload`) can authenticate against the running core without
/// persisting ephemeral secrets into user `config.json`, while guarding against OS PID reuse.
pub const RUNTIME_CONTROLLER_META_FILENAME: &str = "runtime-controller.json";

/// Ephemeral one-time handoff ticket written under `<data_dir>/run/core-handoff.json` during a
/// zero-downtime portable shell swap so the replacement shell can seamlessly adopt the running
/// Mihomo core (both helper-service and direct local modes) without dropping active connections.
pub const CORE_HANDOFF_TICKET_FILENAME: &str = "core-handoff.json";

const CORE_HANDOFF_SCHEMA_VERSION: u32 = 1;
const MAX_HANDOFF_TICKET_BYTES: u64 = 64 * 1024;

/// Core ownership mode recorded in a zero-downtime handoff ticket.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CoreHandoffMode {
    Service,
    Local,
}

/// Ephemeral one-time handoff ticket transferred from the outgoing desktop shell to the newly
/// launched desktop shell during zero-downtime hot-swap.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CoreHandoffTicket {
    pub schema_version: u32,
    pub mode: CoreHandoffMode,
    pub pid: u32,
    #[serde(default)]
    pub process_start_time_unix: Option<u64>,
    pub working_dir: PathBuf,
    pub config_path: PathBuf,
    #[serde(default)]
    pub binary_path: Option<PathBuf>,
    pub bind_host: String,
    pub mixed_port: u16,
    pub controller_host: String,
    pub controller_port: u16,
    pub dns_listen_port: u16,
    #[serde(default)]
    pub controller_secret: Option<String>,
    #[serde(default)]
    pub service_handoff_token: Option<String>,
    pub proxy_mode: ProxyMode,
    #[serde(default)]
    pub rule_count: usize,
    #[serde(default)]
    pub node_count: usize,
    #[serde(default)]
    pub active_selections: BTreeMap<String, String>,
    #[serde(default)]
    pub tun_active_in_core: bool,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
}

impl std::fmt::Debug for CoreHandoffTicket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CoreHandoffTicket")
            .field("schema_version", &self.schema_version)
            .field("mode", &self.mode)
            .field("pid", &self.pid)
            .field("process_start_time_unix", &self.process_start_time_unix)
            .field("working_dir", &self.working_dir)
            .field("config_path", &self.config_path)
            .field("binary_path", &self.binary_path)
            .field("bind_host", &self.bind_host)
            .field("mixed_port", &self.mixed_port)
            .field("controller_host", &self.controller_host)
            .field("controller_port", &self.controller_port)
            .field("dns_listen_port", &self.dns_listen_port)
            .field(
                "controller_secret",
                &self.controller_secret.as_ref().map(|_| "<REDACTED>"),
            )
            .field(
                "service_handoff_token",
                &self.service_handoff_token.as_ref().map(|_| "<REDACTED>"),
            )
            .field("proxy_mode", &self.proxy_mode)
            .field("tun_active_in_core", &self.tun_active_in_core)
            .field("created_at_ms", &self.created_at_ms)
            .field("expires_at_ms", &self.expires_at_ms)
            .finish()
    }
}

fn current_unix_ms_u64() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn is_path_symlink_or_reparse(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

/// Peek an unconsumed zero-downtime handoff ticket under `run_dir` without deleting it.
pub fn peek_core_handoff_ticket(run_dir: &Path) -> Option<CoreHandoffTicket> {
    let path = run_dir.join(CORE_HANDOFF_TICKET_FILENAME);
    if !path.is_file() || is_path_symlink_or_reparse(&path) {
        return None;
    }
    let meta = std::fs::symlink_metadata(&path).ok()?;
    if meta.len() > MAX_HANDOFF_TICKET_BYTES {
        return None;
    }
    let bytes = std::fs::read(&path).ok()?;
    let ticket: CoreHandoffTicket = serde_json::from_slice(&bytes).ok()?;
    if ticket.schema_version != CORE_HANDOFF_SCHEMA_VERSION || ticket.pid == 0 {
        return None;
    }
    Some(ticket)
}

/// Read and immediately delete the zero-downtime handoff ticket under `run_dir` (single-use).
pub fn take_core_handoff_ticket(run_dir: &Path) -> Option<CoreHandoffTicket> {
    let path = run_dir.join(CORE_HANDOFF_TICKET_FILENAME);
    let ticket = peek_core_handoff_ticket(run_dir);
    let _ = std::fs::remove_file(&path);
    ticket
}

/// Clean up an abandoned zero-downtime handoff ticket (for example, if a swapper failed before the
/// replacement shell could launch), stopping any detached local or service core to prevent orphans.
pub fn cleanup_abandoned_core_handoff(run_dir: &Path) {
    let Some(ticket) = take_core_handoff_ticket(run_dir) else {
        return;
    };
    match ticket.mode {
        CoreHandoffMode::Local => {
            if is_runtime_controller_meta_pid_live(ticket.pid, ticket.process_start_time_unix) {
                if ticket.tun_active_in_core {
                    if let Some(secret) = ticket.controller_secret.as_deref() {
                        if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                            .enable_all()
                            .build()
                        {
                            let host = ticket.controller_host.clone();
                            let port = ticket.controller_port;
                            let secret_owned = secret.to_string();
                            let _ = rt.block_on(async move {
                                if let Ok(http) = build_controller_http_client() {
                                    let url = format!("{}/configs", format_http_base_url(&host, port));
                                    let _ = http
                                        .patch(&url)
                                        .bearer_auth(&secret_owned)
                                        .timeout(Duration::from_millis(500))
                                        .json(&serde_json::json!({ "tun": { "enable": false } }))
                                        .send()
                                        .await;
                                    tokio::time::sleep(Duration::from_millis(150)).await;
                                }
                            });
                        }
                    }
                }
                let _ = terminate_verified_local_process(ticket.pid, ticket.process_start_time_unix);
            }
            remove_runtime_controller_meta_if_pid_matches(&ticket.working_dir, ticket.pid);
        }
        CoreHandoffMode::Service => {
            if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                let pid = ticket.pid;
                let work_dir = ticket.working_dir.clone();
                let _ = rt.block_on(async move {
                    let _ = rpc_stop_core(&StopCoreRpcParams {
                        expected_pid: Some(pid),
                        expected_working_dir: Some(work_dir),
                        disable_tun_first: true,
                    })
                    .await;
                });
            }
            remove_runtime_controller_meta_if_pid_matches(&ticket.working_dir, ticket.pid);
        }
    }
}

/// Maximum clock skew (seconds) tolerated when matching a live process's OS creation time
/// against `RuntimeControllerMeta::process_start_time_unix` to guard against PID reuse.
const PID_START_TIME_TOLERANCE_SECS: u64 = 2;

/// Canonical pre-acceleration load-balance pool group name (aligned with `config_compiler`).
const PREACCEL_LB_POOL_GROUP_NAME: &str = "⚖️ 预加速多云均衡";

/// Ephemeral runtime metadata written to `data/run/runtime-controller.json`.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuntimeControllerMeta {
    pub host: String,
    pub port: u16,
    pub secret: String,
    pub pid: Option<u32>,
    #[serde(default)]
    pub mixed_port: Option<u16>,
    #[serde(default)]
    pub dns_port: Option<u16>,
    #[serde(default)]
    pub process_start_time_unix: Option<u64>,
    #[serde(default)]
    pub binary_path: Option<String>,
    #[serde(default)]
    pub managed_by_service: bool,
    pub updated_at: String,
}

impl std::fmt::Debug for RuntimeControllerMeta {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuntimeControllerMeta")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("secret", &"<REDACTED>")
            .field("pid", &self.pid)
            .field("mixed_port", &self.mixed_port)
            .field("dns_port", &self.dns_port)
            .field("process_start_time_unix", &self.process_start_time_unix)
            .field("binary_path", &self.binary_path)
            .field("managed_by_service", &self.managed_by_service)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// Origin of a [`ResolvedControllerEndpoint`], used to decide whether its secret is trusted
/// for authenticating privileged live-core state such as `GET /configs` (`tun.enable`).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ControllerEndpointSource {
    /// Verified live `data/run/runtime-controller.json` matching an alive core process.
    LiveRuntimeMeta,
    /// Explicit non-empty `controller_secret` configured in `config.json`.
    ExplicitConfigSecret,
    /// Legacy fallback read from `data/run/runtime.yaml` without live PID verification.
    RuntimeYamlFallback,
    /// Default configured host/port with no controller secret.
    DefaultConfigUnauthenticated,
}

/// Resolved local controller endpoint and optional active shifted ports discovered from
/// runtime metadata or `runtime.yaml`.
#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedControllerEndpoint {
    pub host: String,
    pub port: u16,
    pub secret: String,
    pub mixed_port: Option<u16>,
    pub dns_port: Option<u16>,
    pub pid: Option<u32>,
    pub process_start_time_unix: Option<u64>,
    pub binary_path: Option<String>,
    pub managed_by_service: bool,
    pub source: ControllerEndpointSource,
}

impl ResolvedControllerEndpoint {
    /// Returns `true` strictly when this endpoint points to a loopback host with a non-zero port
    /// and a non-empty secret derived from either a verified live-core `runtime-controller.json`
    /// (with live PID) or an explicit `cfg.controller_secret`.
    pub fn is_trusted_loopback_secret_endpoint(&self) -> bool {
        normalize_loopback_controller_host(&self.host).is_some()
            && self.port > 0
            && sanitize_runtime_secret(&self.secret).is_some()
            && match self.source {
                ControllerEndpointSource::LiveRuntimeMeta => self.pid.is_some(),
                ControllerEndpointSource::ExplicitConfigSecret => true,
                ControllerEndpointSource::RuntimeYamlFallback
                | ControllerEndpointSource::DefaultConfigUnauthenticated => false,
            }
    }

    /// Returns `true` if a local listener owned by `owner_pid` (with optional OS creation
    /// timestamp) belongs to the live managed core represented by this endpoint.
    ///
    /// When `self.managed_by_service == true`, the endpoint PID has already been authoritatively
    /// verified via `CatCloudHelperService`, so Medium IL callers will not fail closed when
    /// `OpenProcess(LocalSystem)` yields `owner_start_time_unix == None`.
    pub fn is_listener_owned_by_core(
        &self,
        owner_pid: u32,
        owner_start_time_unix: Option<u64>,
    ) -> bool {
        is_listener_owned_by_resolved_core(self, owner_pid, owner_start_time_unix)
    }
}

impl std::fmt::Debug for ResolvedControllerEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedControllerEndpoint")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("secret", &"<REDACTED>")
            .field("mixed_port", &self.mixed_port)
            .field("dns_port", &self.dns_port)
            .field("pid", &self.pid)
            .field("process_start_time_unix", &self.process_start_time_unix)
            .field("binary_path", &self.binary_path)
            .field("managed_by_service", &self.managed_by_service)
            .field("source", &self.source)
            .finish()
    }
}

/// Free-function helper delegating to [`ResolvedControllerEndpoint::is_trusted_loopback_secret_endpoint`].
pub fn is_trusted_loopback_secret_endpoint(endpoint: &ResolvedControllerEndpoint) -> bool {
    endpoint.is_trusted_loopback_secret_endpoint()
}

/// Check whether a local listening socket owned by `owner_pid` (with optional OS start time)
/// belongs to the live core represented by `endpoint`.
///
/// For helper-service-managed cores (`endpoint.managed_by_service == true`), Medium IL callers
/// cannot open `LocalSystem` processes to read `owner_start_time_unix`; because `endpoint.pid`
/// was already verified through the authenticated `CatCloudHelperService` `Status` RPC, matching
/// the exact PID is accepted (while still enforcing start-time equality whenever both timestamps
/// are readable).
pub fn is_listener_owned_by_resolved_core(
    endpoint: &ResolvedControllerEndpoint,
    owner_pid: u32,
    owner_start_time_unix: Option<u64>,
) -> bool {
    let Some(expected_pid) = endpoint.pid else {
        return false;
    };
    if expected_pid == 0 || owner_pid != expected_pid {
        return false;
    }
    if endpoint.managed_by_service {
        if let (Some(exp_ts), Some(obs_ts)) =
            (endpoint.process_start_time_unix, owner_start_time_unix)
        {
            return obs_ts.abs_diff(exp_ts) <= PID_START_TIME_TOLERANCE_SECS;
        }
        return true;
    }
    match (endpoint.process_start_time_unix, owner_start_time_unix) {
        (Some(exp_ts), Some(obs_ts)) => obs_ts.abs_diff(exp_ts) <= PID_START_TIME_TOLERANCE_SECS,
        (Some(_), None) => false,
        (None, _) => true,
    }
}

/// Live runtime configuration snapshot queried from Mihomo's `GET /configs` REST endpoint.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default)]
pub struct LiveCoreConfigSnapshot {
    pub tun_enable: bool,
    pub mixed_port: u16,
    pub port: u16,
    pub socks_port: u16,
    pub bind_address: String,
    pub allow_lan: bool,
    pub mode: String,
}

/// Shared connection classifier used by both Desktop UI and CLI `net connections` to separate
/// kernel-internal or domestic pre-acceleration tunnel connections from user application traffic.
///
/// Aligns with Mihomo `Inner` connections and CatCloud's pre-acceleration groups:
/// - `⚡ 国内预加速入口` (`PREACCEL_SELECT_GROUP_NAME`)
/// - `🔄 预加速自动双活` (`PREACCEL_FALLBACK_GROUP_NAME`)
/// - `⚖️ 预加速多云均衡` (`PREACCEL_LB_POOL_GROUP_NAME`)
pub fn is_internal_or_preaccel_connection(
    conn_type: &str,
    chains: &[String],
    host: &str,
    rule: &str,
) -> bool {
    let type_trimmed = conn_type.trim();
    if type_trimmed.eq_ignore_ascii_case("inner") {
        return true;
    }

    let rule_trimmed = rule.trim();
    if rule_trimmed == "国内提速拨号" || rule_trimmed == "内核内部连接" {
        return true;
    }

    let has_preaccel_group = chains.iter().any(|c| {
        let trimmed = c.trim();
        if trimmed.is_empty() {
            return false;
        }
        trimmed == crate::core_adapter::PREACCEL_SELECT_GROUP_NAME
            || trimmed == crate::core_adapter::PREACCEL_FALLBACK_GROUP_NAME
            || trimmed == PREACCEL_LB_POOL_GROUP_NAME
            || trimmed.starts_with(crate::preaccel::PREACCEL_AFFINITY_GROUP_PREFIX)
            || trimmed == "catcloud-probe-relay-pool"
            || trimmed == "catcloud-probe-relay-lb"
            || trimmed.contains("国内预加速入口")
            || trimmed.contains("预加速自动双活")
            || trimmed.contains("预加速多云均衡")
            || trimmed.contains("预加速亲和")
    });
    if has_preaccel_group {
        return true;
    }

    // Bare kernel-internal sockets without host or routing rule.
    if host.trim().is_empty() && rule_trimmed.is_empty() {
        return true;
    }

    false
}

fn normalize_loopback_controller_host(host: &str) -> Option<&'static str> {
    if host.chars().any(|c| c.is_control()) {
        return None;
    }
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return None;
    }
    let unwrapped = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.strip_suffix(']')?
    } else if trimmed.contains('[') || trimmed.contains(']') {
        return None;
    } else {
        trimmed
    };
    match unwrapped.to_ascii_lowercase().as_str() {
        "127.0.0.1" => Some("127.0.0.1"),
        "localhost" => Some("localhost"),
        "::1" => Some("::1"),
        _ => None,
    }
}

/// Map a locally-managed Mihomo controller bind host to a strictly local loopback probe target.
/// Keeps [`normalize_loopback_controller_host`] strictly loopback-only for persisted metadata and
/// trust checks while allowing wildcard binds (`0.0.0.0` / `::`) on the adapter's own managed
/// controller to be probed safely over loopback (`127.0.0.1` / `::1`).
fn resolve_local_controller_probe_host(host: &str) -> Option<&'static str> {
    if let Some(loopback) = normalize_loopback_controller_host(host) {
        return Some(loopback);
    }
    if host.chars().any(|c| c.is_control()) {
        return None;
    }
    let trimmed = host.trim();
    let unwrapped = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.strip_suffix(']')?
    } else if trimmed.contains('[') || trimmed.contains(']') {
        return None;
    } else {
        trimmed
    };
    match unwrapped {
        "0.0.0.0" => Some("127.0.0.1"),
        "::" => Some("::1"),
        _ => None,
    }
}

fn sanitize_runtime_secret(raw: &str) -> Option<String> {
    if raw.chars().any(|c| c.is_control()) {
        return None;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.to_string())
}

fn verify_runtime_controller_pid_identity(
    pid: u32,
    current_pid: u32,
    expected_start_time_unix: Option<u64>,
    actual_start_time_unix: Option<u64>,
    process_identity: Option<(&str, Option<&Path>, &[String])>,
) -> bool {
    if pid == 0 || pid == current_pid {
        return false;
    }
    if let Some(expected_ts) = expected_start_time_unix {
        let Some(actual_ts) = actual_start_time_unix else {
            return false;
        };
        if actual_ts.abs_diff(expected_ts) > PID_START_TIME_TOLERANCE_SECS {
            return false;
        }
    }
    let Some((name, exe, cmdline)) = process_identity else {
        return false;
    };
    if name.trim().is_empty() && exe.is_none() && cmdline.is_empty() {
        return false;
    }
    crate::process_guard::is_managed_stale_process(name, exe, cmdline)
}

fn is_runtime_controller_meta_pid_live(pid: u32, expected_start_time_unix: Option<u64>) -> bool {
    let current_pid = std::process::id();
    if pid == 0 || pid == current_pid {
        return false;
    }
    let actual_start_time_unix = if expected_start_time_unix.is_some() {
        let actual_ts = crate::platform::get_process_start_time_unix(pid);
        if actual_ts.is_none() {
            return false;
        }
        actual_ts
    } else {
        None
    };
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, RefreshKind, System, UpdateKind};
    let target = Pid::from_u32(pid);
    let mut system = System::new_with_specifics(RefreshKind::nothing());
    system.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[target]),
        true,
        ProcessRefreshKind::nothing()
            .with_cmd(UpdateKind::Always)
            .with_exe(UpdateKind::Always),
    );
    let Some(proc_info) = system.process(target) else {
        return false;
    };
    let name = proc_info.name().to_string_lossy();
    let cmdline: Vec<String> = proc_info
        .cmd()
        .iter()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    verify_runtime_controller_pid_identity(
        pid,
        current_pid,
        expected_start_time_unix,
        actual_start_time_unix,
        Some((&name, proc_info.exe(), &cmdline)),
    )
}

fn write_restricted_atomic_file(target: &Path, bytes: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let parent = target.parent().unwrap_or_else(|| Path::new("."));
        let file_name = target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(RUNTIME_CONTROLLER_META_FILENAME);
        let tmp = parent.join(format!(
            ".{file_name}.tmp.{}.{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        if let Err(err) = f.write_all(bytes).and_then(|()| f.sync_all()) {
            drop(f);
            let _ = std::fs::remove_file(&tmp);
            return Err(err);
        }
        drop(f);
        if let Err(err) = std::fs::rename(&tmp, target) {
            let _ = std::fs::remove_file(&tmp);
            return Err(err);
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        AppPaths::atomic_write(target, bytes).map_err(std::io::Error::other)
    }
}

#[cfg_attr(not(test), allow(dead_code))]
fn write_runtime_controller_meta(
    working_dir: &Path,
    host: &str,
    port: u16,
    secret: &str,
    pid: Option<u32>,
    mixed_port: Option<u16>,
    dns_port: Option<u16>,
    binary_path: Option<&Path>,
) {
    write_runtime_controller_meta_detailed(
        working_dir,
        host,
        port,
        secret,
        pid,
        mixed_port,
        dns_port,
        binary_path,
        None,
        false,
    );
}

#[allow(clippy::too_many_arguments)]
fn write_runtime_controller_meta_detailed(
    working_dir: &Path,
    host: &str,
    port: u16,
    secret: &str,
    pid: Option<u32>,
    mixed_port: Option<u16>,
    dns_port: Option<u16>,
    binary_path: Option<&Path>,
    explicit_start_time_unix: Option<u64>,
    managed_by_service: bool,
) {
    let Some(norm_host) = normalize_loopback_controller_host(host) else {
        return;
    };
    let Some(clean_secret) = sanitize_runtime_secret(secret) else {
        return;
    };
    if port == 0 {
        return;
    }
    let process_start_time_unix = if managed_by_service {
        explicit_start_time_unix
    } else {
        explicit_start_time_unix
            .or_else(|| pid.and_then(crate::platform::get_process_start_time_unix))
    };
    let binary_path_str = binary_path
        .map(|p| p.to_string_lossy().trim().to_string())
        .filter(|s| !s.is_empty());
    let meta = RuntimeControllerMeta {
        host: norm_host.to_string(),
        port,
        secret: clean_secret,
        pid,
        mixed_port: mixed_port.filter(|&p| p > 0),
        dns_port: dns_port.filter(|&p| p > 0),
        process_start_time_unix,
        binary_path: binary_path_str,
        managed_by_service,
        updated_at: Utc::now().to_rfc3339(),
    };
    let Ok(bytes) = serde_json::to_vec(&meta) else {
        return;
    };
    let target = working_dir.join(RUNTIME_CONTROLLER_META_FILENAME);
    let _ = write_restricted_atomic_file(&target, &bytes);
}

/// Read and verify live `data/run/runtime-controller.json`, ensuring loopback host, valid secret,
/// live managed PID, and matching OS process start time (<= 2s tolerance against PID reuse).
///
/// When `meta.managed_by_service == true`, performs authoritative cross-IL verification via
/// `CatCloudHelperService` (`Status` RPC, 500ms timeout) instead of `OpenProcess`/`sysinfo`,
/// matching both `pid` and normalized `working_dir`.
pub fn read_live_runtime_controller_meta(paths: &AppPaths) -> Option<RuntimeControllerMeta> {
    let meta_path = paths.runtime_dir.join(RUNTIME_CONTROLLER_META_FILENAME);
    let raw = std::fs::read_to_string(&meta_path).ok()?;
    let mut meta = serde_json::from_str::<RuntimeControllerMeta>(&raw).ok()?;
    let norm_host = normalize_loopback_controller_host(&meta.host)?;
    if meta.port == 0 {
        return None;
    }
    let clean_secret = sanitize_runtime_secret(&meta.secret)?;
    let pid = meta.pid?;
    if meta.managed_by_service {
        let svc_status = rpc_status_sync(Duration::from_millis(500)).ok()?;
        if !svc_status.ok || !svc_status.is_running() || svc_status.pid != Some(pid) {
            return None;
        }
        if let Some(svc_ctrl_port) = svc_status.controller_port
            && svc_ctrl_port != meta.port
        {
            return None;
        }
        let svc_working_dir = svc_status.working_dir.as_deref()?;
        if !helper_paths_match(Path::new(svc_working_dir), &paths.runtime_dir) {
            return None;
        }
        if let (Some(expected_ts), Some(actual_ts)) = (
            meta.process_start_time_unix,
            svc_status.process_start_time_unix,
        ) {
            if actual_ts.abs_diff(expected_ts) > PID_START_TIME_TOLERANCE_SECS {
                return None;
            }
        } else if meta.process_start_time_unix.is_none() {
            meta.process_start_time_unix = svc_status.process_start_time_unix;
        }
    } else if !is_runtime_controller_meta_pid_live(pid, meta.process_start_time_unix) {
        return None;
    }
    meta.host = norm_host.to_string();
    meta.secret = clean_secret;
    meta.mixed_port = meta.mixed_port.filter(|&p| p > 0);
    meta.dns_port = meta.dns_port.filter(|&p| p > 0);
    Some(meta)
}

/// Remove ephemeral `data/run/runtime-controller.json` when the core stops or exits.
pub fn remove_runtime_controller_meta(working_dir: &Path) {
    let target = working_dir.join(RUNTIME_CONTROLLER_META_FILENAME);
    let _ = std::fs::remove_file(target);
}

fn remove_runtime_controller_meta_if_pid_matches(working_dir: &Path, expected_pid: u32) {
    if expected_pid == 0 {
        return;
    }
    let target = working_dir.join(RUNTIME_CONTROLLER_META_FILENAME);
    let Ok(raw) = std::fs::read_to_string(&target) else {
        return;
    };
    let Ok(meta) = serde_json::from_str::<RuntimeControllerMeta>(&raw) else {
        return;
    };
    if meta.pid == Some(expected_pid) {
        let _ = std::fs::remove_file(&target);
    }
}

fn parse_yaml_scalar_string(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parsed: serde_yaml_ng::Value = serde_yaml_ng::from_str(trimmed).ok()?;
    match parsed {
        serde_yaml_ng::Value::String(s) => sanitize_runtime_secret(&s),
        serde_yaml_ng::Value::Number(n) => sanitize_runtime_secret(&n.to_string()),
        _ => None,
    }
}

fn parse_yaml_port_u16(raw: &str) -> Option<u16> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parsed: serde_yaml_ng::Value = serde_yaml_ng::from_str(trimmed).ok()?;
    parsed
        .as_u64()
        .and_then(|v| u16::try_from(v).ok())
        .filter(|&p| p > 0)
}

fn parse_controller_host_port(addr: &str) -> Option<(String, u16)> {
    let trimmed = addr.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control()) {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, port_part) = rest.split_once("]:")?;
        let norm_host = normalize_loopback_controller_host(host)?;
        let port = port_part.trim().parse::<u16>().ok().filter(|&p| p > 0)?;
        return Some((norm_host.to_string(), port));
    }
    let (host, port_part) = trimmed.rsplit_once(':')?;
    let norm_host = normalize_loopback_controller_host(host)?;
    let port = port_part.trim().parse::<u16>().ok().filter(|&p| p > 0)?;
    Some((norm_host.to_string(), port))
}

fn read_controller_endpoint_from_runtime_yaml(
    runtime_yaml: &Path,
) -> Option<ResolvedControllerEndpoint> {
    let raw_text = std::fs::read_to_string(runtime_yaml).ok()?;
    let text = raw_text.strip_prefix('\u{feff}').unwrap_or(&raw_text);
    let mut host_port: Option<(String, u16)> = None;
    let mut secret: Option<String> = None;
    let mut mixed_port: Option<u16> = None;

    for line in text.lines().take(512) {
        if line.starts_with(' ') || line.starts_with('\t') || line.starts_with('#') {
            continue;
        }
        let trimmed_key = line.trim_start();
        if trimmed_key.starts_with("proxies:")
            || trimmed_key.starts_with("proxy-groups:")
            || trimmed_key.starts_with("rules:")
        {
            break;
        }
        if let Some(val) = line
            .strip_prefix("external-controller:")
            .or_else(|| line.strip_prefix("\"external-controller\":"))
            .or_else(|| line.strip_prefix("'external-controller':"))
        {
            if let Some(scalar) = parse_yaml_scalar_string(val) {
                host_port = parse_controller_host_port(&scalar);
            }
        } else if let Some(val) = line
            .strip_prefix("secret:")
            .or_else(|| line.strip_prefix("\"secret\":"))
            .or_else(|| line.strip_prefix("'secret':"))
        {
            secret = parse_yaml_scalar_string(val);
        } else if let Some(val) = line
            .strip_prefix("mixed-port:")
            .or_else(|| line.strip_prefix("\"mixed-port\":"))
        {
            mixed_port = parse_yaml_port_u16(val);
        }
    }

    let (host, port) = host_port?;
    let secret = secret?;
    Some(ResolvedControllerEndpoint {
        host,
        port,
        secret,
        mixed_port,
        dns_port: None,
        pid: None,
        process_start_time_unix: None,
        binary_path: None,
        managed_by_service: false,
        source: ControllerEndpointSource::RuntimeYamlFallback,
    })
}

/// Resolve the effective local Mihomo controller endpoint and shifted ports for local
/// CLI/agent diagnostics and hot-reload.
///
/// Priority:
/// 1. Live ephemeral `data/run/runtime-controller.json` written by the active managed core
///    (verified loopback host, control-char-free secret, live PID, and OS process start time
///    tolerance <= 2s against PID reuse; also tracks auto-shifted controller/mixed/DNS ports).
/// 2. Explicit non-empty `cfg.controller_secret` from `config.json` (preserving loopback
///    host/port if static or external).
/// 3. Fallback to top-level `external-controller` / `secret` in `data/run/runtime.yaml`
///    (parsed via `serde_yaml_ng` for strict comment/quoting/escaping fidelity) for backward
///    compatibility with already-running cores.
/// 4. Configured `(cfg.controller_host, cfg.controller_port, "")`.
///
/// Only loopback hosts (`127.0.0.1`, `localhost`, `::1`) are accepted from runtime files,
/// and callers must never echo the returned secret into redacted outputs or logs.
pub fn resolve_effective_controller_endpoint_info(
    paths: &AppPaths,
    cfg: &AppConfig,
) -> ResolvedControllerEndpoint {
    if let Some(meta) = read_live_runtime_controller_meta(paths) {
        return ResolvedControllerEndpoint {
            host: meta.host,
            port: meta.port,
            secret: meta.secret,
            mixed_port: meta.mixed_port,
            dns_port: meta.dns_port,
            pid: meta.pid,
            process_start_time_unix: meta.process_start_time_unix,
            binary_path: meta.binary_path,
            managed_by_service: meta.managed_by_service,
            source: ControllerEndpointSource::LiveRuntimeMeta,
        };
    }

    if let Some(explicit) = cfg
        .controller_secret
        .as_deref()
        .and_then(sanitize_runtime_secret)
    {
        return ResolvedControllerEndpoint {
            host: cfg.controller_host.clone(),
            port: cfg.controller_port,
            secret: explicit,
            mixed_port: None,
            dns_port: None,
            pid: None,
            process_start_time_unix: None,
            binary_path: None,
            managed_by_service: false,
            source: ControllerEndpointSource::ExplicitConfigSecret,
        };
    }

    let runtime_yaml = paths.runtime_dir.join("runtime.yaml");
    if let Some(from_yaml) = read_controller_endpoint_from_runtime_yaml(&runtime_yaml) {
        return from_yaml;
    }

    ResolvedControllerEndpoint {
        host: cfg.controller_host.clone(),
        port: cfg.controller_port,
        secret: String::new(),
        mixed_port: None,
        dns_port: None,
        pid: None,
        process_start_time_unix: None,
        binary_path: None,
        managed_by_service: false,
        source: ControllerEndpointSource::DefaultConfigUnauthenticated,
    }
}

/// Convenience tuple wrapper around [`resolve_effective_controller_endpoint_info`].
pub fn resolve_effective_controller_endpoint(
    paths: &AppPaths,
    cfg: &AppConfig,
) -> (String, u16, String) {
    let ep = resolve_effective_controller_endpoint_info(paths, cfg);
    (ep.host, ep.port, ep.secret)
}

/// Generate a cryptographically secure 32-byte controller secret encoded as 64 lowercase hex chars.
pub fn generate_controller_secret() -> String {
    let mut bytes = [0u8; 32];
    rand::fill(&mut bytes[..]);
    hex::encode(bytes)
}

#[derive(Debug)]
enum ManagedCoreProcess {
    Local(Child),
    AdoptedLocal {
        pid: u32,
        process_start_time_unix: Option<u64>,
        working_dir: PathBuf,
    },
    Service {
        pid: u32,
        process_start_time_unix: Option<u64>,
        working_dir: PathBuf,
        config_path: PathBuf,
    },
}

/// Minimum-privilege routing rule (A-P0-4):
/// Only route to `CatCloudHelperService` on Windows when TUN is explicitly requested,
/// `tun.service_mode` is enabled, the current process is NOT elevated, and the helper service
/// is running and verified ready. Pure System Proxy mode (`!req.config.tun.enabled`) NEVER runs
/// under `LocalSystem`, and setting `tun.service_mode = false` provides a clean fallback to
/// traditional elevated relaunch without uninstalling the service.
pub(crate) fn should_use_helper_service_flags(
    is_windows: bool,
    tun_enabled: bool,
    service_mode: bool,
    is_elevated: bool,
    service_ready: bool,
) -> bool {
    is_windows && tun_enabled && service_mode && !is_elevated && service_ready
}

fn should_use_helper_service(req: &CoreStartRequest) -> bool {
    if !cfg!(target_os = "windows")
        || !req.config.tun.enabled
        || !req.config.tun.service_mode
        || crate::platform::default_platform().capabilities().is_elevated
    {
        return false;
    }
    should_use_helper_service_flags(
        true,
        req.config.tun.enabled,
        req.config.tun.service_mode,
        false,
        is_helper_service_ready_fast(Some(&req.binary_path)),
    )
}

/// Format structured helper service RPC failure details preserving BOTH `code` and `error`
/// so operators and logs can immediately distinguish `ERR:START_FAILED`, `ERR:UNSAFE_CONFIG_PATH`,
/// `ERR:CORE_MISMATCH`, `ERR:INVALID_CONFIG`, etc.
pub(crate) fn format_helper_rpc_error_detail(
    code: Option<&str>,
    error: Option<&str>,
) -> String {
    let clean_code = code.map(str::trim).filter(|s| !s.is_empty());
    let clean_err = error.map(str::trim).filter(|s| !s.is_empty());
    match (clean_code, clean_err) {
        (Some(c), Some(e)) => {
            if e.contains(c) {
                e.to_string()
            } else {
                format!("[{c}] {e}")
            }
        }
        (Some(c), None) => format!("[{c}]"),
        (None, Some(e)) => e.to_string(),
        (None, None) => "服务返回未知错误".to_string(),
    }
}

/// Bounded in-memory ring buffer capturing merged stdout+stderr of a locally spawned Mihomo core
/// without unbounded disk growth.
#[derive(Debug)]
struct BoundedOutputRing {
    buf: std::collections::VecDeque<u8>,
    capacity: usize,
}

impl BoundedOutputRing {
    fn new(capacity: usize) -> Self {
        Self {
            buf: std::collections::VecDeque::with_capacity(capacity.min(4096)),
            capacity,
        }
    }

    fn push_bytes(&mut self, data: &[u8]) {
        if self.capacity == 0 || data.is_empty() {
            return;
        }
        if data.len() >= self.capacity {
            self.buf.clear();
            let tail = &data[data.len() - self.capacity..];
            self.buf.extend(tail.iter().copied());
            return;
        }
        let excess = (self.buf.len() + data.len()).saturating_sub(self.capacity);
        if excess > 0 {
            self.buf.drain(..excess);
        }
        self.buf.extend(data.iter().copied());
    }

    fn snapshot_utf8(&self) -> String {
        let bytes: Vec<u8> = self.buf.iter().copied().collect();
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

fn spawn_local_output_drainer<R>(reader: R, ring: Arc<std::sync::Mutex<BoundedOutputRing>>)
where
    R: tokio::io::AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        use tokio::io::AsyncReadExt;
        let mut reader = reader;
        let mut chunk = [0u8; 2048];
        loop {
            match reader.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let mut guard = ring.lock().unwrap_or_else(|e| e.into_inner());
                    guard.push_bytes(&chunk[..n]);
                }
            }
        }
    });
}

/// Structured forensic evidence captured when a managed Mihomo core exits unexpectedly
/// (outside an explicit user stop, controlled restart, or zero-downtime handoff).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreCrashEvidence {
    pub pid: Option<u32>,
    pub mode: &'static str,
    pub exit_status: Option<String>,
    pub stderr_tail: Option<String>,
}

#[derive(Debug, Clone)]
struct ServiceProbeSnapshot {
    pid: u32,
    working_dir: PathBuf,
    controller_host: String,
    controller_port: u16,
    controller_secret: String,
    cached_version: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServiceLivenessOutcome {
    /// Helper service explicitly confirmed the expected PID is running, OR the Named Pipe RPC
    /// transiently errored while the authenticated loopback `/version` confirmed the core alive.
    Alive,
    /// Helper service explicitly reported that the core stopped or its PID changed; never fall
    /// back to loopback HTTP (record `CoreCrashEvidence` and clear managed state immediately).
    ConfirmedExited,
    /// Liveness could not be confirmed (helper RPC returned `ok=false`, or helper RPC errored and
    /// loopback `/version` also failed); do NOT fabricate crash evidence so bounded supervisor
    /// rechecks can distinguish transient stalls from genuine exits.
    UnconfirmedDead,
}

fn build_runtime_status_from_state(
    guard: &MihomoRuntimeState,
    assume_alive: bool,
) -> CoreRuntimeStatus {
    if !assume_alive {
        return CoreRuntimeStatus {
            running: false,
            kind: CoreKind::Mihomo,
            pid: None,
            version: guard.version.clone(),
            binary_path: guard.binary_path.clone(),
            config_path: guard.config_path.clone(),
            bind_host: guard.bind_host.clone(),
            mixed_port: guard.mixed_port,
            controller_host: guard.controller_host.clone(),
            controller_port: guard.controller_port,
            dns_listen_port: guard.dns_listen_port,
            proxy_mode: guard.proxy_mode.clone(),
            started_at: guard.started_at.map(|dt| dt.to_rfc3339()),
            uptime_sec: 0,
            rule_count: guard.rule_count,
            node_count: guard.node_count,
            shifted_ports: guard.shifted_ports.clone(),
            last_reload_at: guard.last_reload_at.clone(),
            last_reload_level: guard.last_reload_level,
            last_error: guard.last_error.clone(),
            managed_by_service: false,
            tun_active_in_core: false,
        };
    }

    let (running, managed_by_service) = match &guard.managed_process {
        Some(ManagedCoreProcess::Local(_)) | Some(ManagedCoreProcess::AdoptedLocal { .. }) => {
            (true, false)
        }
        Some(ManagedCoreProcess::Service { .. }) => (true, true),
        None => (
            guard.external_endpoint_configured,
            guard.external_endpoint_configured && guard.external_managed_by_service,
        ),
    };

    let uptime_sec = if running {
        guard
            .started_instant
            .map_or(0, |started| started.elapsed().as_secs())
    } else {
        0
    };

    CoreRuntimeStatus {
        running,
        kind: CoreKind::Mihomo,
        pid: if running { guard.pid } else { None },
        version: guard.version.clone(),
        binary_path: guard.binary_path.clone(),
        config_path: guard.config_path.clone(),
        bind_host: guard.bind_host.clone(),
        mixed_port: guard.mixed_port,
        controller_host: guard.controller_host.clone(),
        controller_port: guard.controller_port,
        dns_listen_port: guard.dns_listen_port,
        proxy_mode: guard.proxy_mode.clone(),
        started_at: guard.started_at.map(|dt| dt.to_rfc3339()),
        uptime_sec,
        rule_count: guard.rule_count,
        node_count: guard.node_count,
        shifted_ports: guard.shifted_ports.clone(),
        last_reload_at: guard.last_reload_at.clone(),
        last_reload_level: guard.last_reload_level,
        last_error: guard.last_error.clone(),
        managed_by_service,
        tun_active_in_core: if running {
            guard.tun_active_in_core
        } else {
            false
        },
    }
}

fn capture_unexpected_local_stderr(
    working_dir: Option<&Path>,
    ring: &Option<Arc<std::sync::Mutex<BoundedOutputRing>>>,
) -> Option<String> {
    let stderr_path = working_dir.map(|d| d.join(MIHOMO_STDERR_LOG_FILENAME));
    if let Some(ref path) = stderr_path {
        let from_ring = snapshot_and_persist_local_output_tail(ring, path);
        if !from_ring.is_empty() {
            return Some(from_ring);
        }
        let from_file = read_stderr_tail(path, MAX_STARTUP_STDERR_TAIL_BYTES);
        if !from_file.is_empty() {
            return Some(from_file);
        }
    } else if let Some(ring_arc) = ring.as_ref() {
        let raw = ring_arc
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .snapshot_utf8();
        let compact = compact_stderr_text(&raw, MAX_STARTUP_STDERR_TAIL_BYTES);
        if !compact.is_empty() {
            return Some(compact);
        }
    }
    None
}

fn capture_unexpected_service_stderr(
    working_dir: Option<&Path>,
    raw_tail: Option<&str>,
) -> Option<String> {
    let raw = raw_tail?.trim();
    if raw.is_empty() {
        return None;
    }
    if let Some(dir) = working_dir {
        let _ = std::fs::write(dir.join(MIHOMO_STDERR_LOG_FILENAME), raw.as_bytes());
    }
    let compact = compact_stderr_text(raw, MAX_STARTUP_STDERR_TAIL_BYTES);
    if compact.is_empty() {
        None
    } else {
        Some(compact)
    }
}

fn snapshot_and_persist_local_output_tail(
    ring: &Option<Arc<std::sync::Mutex<BoundedOutputRing>>>,
    stderr_log_path: &Path,
) -> String {
    let Some(ring_arc) = ring.as_ref() else {
        return String::new();
    };
    let raw = ring_arc
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .snapshot_utf8();
    if raw.trim().is_empty() {
        return String::new();
    }
    let _ = std::fs::write(stderr_log_path, raw.as_bytes());
    compact_stderr_text(&raw, MAX_STARTUP_STDERR_TAIL_BYTES)
}

fn read_yaml_tun_enabled_flag(config_path: &Path) -> bool {
    let Ok(raw) = std::fs::read_to_string(config_path) else {
        return false;
    };
    let text = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    let Ok(mut doc) = serde_yaml_ng::from_str::<serde_yaml_ng::Value>(text) else {
        return false;
    };
    let _ = doc.apply_merge();
    doc.get("tun")
        .and_then(|t| t.get("enable"))
        .and_then(|v| v.as_bool())
        == Some(true)
}

fn compact_stderr_text(raw: &str, max_bytes: usize) -> String {
    let trimmed = if raw.len() > max_bytes {
        let mut start = raw.len() - max_bytes;
        while start < raw.len() && !raw.is_char_boundary(start) {
            start += 1;
        }
        &raw[start..]
    } else {
        raw
    };
    trimmed
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join(" | ")
}

async fn fetch_and_persist_service_stderr_tail(stderr_log_path: &Path) -> String {
    let Ok(resp) = rpc_get_stderr_tail().await else {
        return String::new();
    };
    let Some(tail_raw) = resp.stderr_tail.filter(|s| !s.trim().is_empty()) else {
        return String::new();
    };
    // Write captured stderr under the current user's own privilege (never by LocalSystem).
    let _ = std::fs::write(stderr_log_path, tail_raw.as_bytes());
    compact_stderr_text(&tail_raw, MAX_STARTUP_STDERR_TAIL_BYTES)
}

/// Maximum time to poll live `GET /configs` for asynchronous Wintun/TUN activation right after
/// Mihomo controller startup or hot reload (covers cold-boot / post-reboot Wintun adapter races
/// while still short-circuiting immediately on any new `Start TUN listening error` line).
const TUN_ACTIVATION_POLL_TIMEOUT: Duration = Duration::from_millis(6500);

/// Polling interval while waiting for asynchronous TUN adapter activation.
const TUN_ACTIVATION_POLL_INTERVAL: Duration = Duration::from_millis(150);

/// Count occurrences of Mihomo's `Start TUN listening error` marker (case-insensitive) in raw log text.
pub(crate) fn count_tun_listening_errors(raw: &str) -> usize {
    raw.lines()
        .filter(|line| line.to_ascii_lowercase().contains("start tun listening error"))
        .count()
}

/// Extract the latest `Start TUN listening error` line from raw Mihomo stdout/stderr text,
/// trimmed and bounded to 280 bytes for human-readable diagnostics.
pub(crate) fn extract_latest_tun_listening_error(raw: &str) -> Option<String> {
    let line = raw
        .lines()
        .rev()
        .find(|line| line.to_ascii_lowercase().contains("start tun listening error"))?
        .trim();
    if line.is_empty() {
        return None;
    }
    let extracted = if let Some(idx) = line.to_ascii_lowercase().find("start tun listening error") {
        line[idx..].trim_end_matches('"').trim()
    } else {
        line
    };
    let max_bytes = 280;
    if extracted.len() <= max_bytes {
        Some(extracted.to_string())
    } else {
        let mut end = max_bytes;
        while end > 0 && !extracted.is_char_boundary(end) {
            end -= 1;
        }
        Some(format!("{}...", &extracted[..end]))
    }
}

/// Extract a bounded, sanitized fallback diagnostic snippet from Mihomo output when TUN
/// activation polling times out without an explicit `Start TUN listening error` line
/// (e.g. Windows Wintun phantom adapter hanging silently after `[TUN] default interface changed`).
pub(crate) fn extract_tun_timeout_diagnostic(raw: &str) -> Option<String> {
    let pick = raw
        .lines()
        .rev()
        .map(str::trim)
        .find(|line| {
            !line.is_empty() && {
                let lower = line.to_ascii_lowercase();
                lower.contains("[tun]") || lower.contains("wintun")
            }
        })
        .or_else(|| {
            raw.lines().rev().map(str::trim).find(|line| {
                !line.is_empty() && {
                    let lower = line.to_ascii_lowercase();
                    lower.contains("error") || lower.contains("failed")
                }
            })
        })
        .or_else(|| raw.lines().rev().map(str::trim).find(|line| !line.is_empty()))?;

    let sanitized = crate::sanitize::sanitize_log_line(pick);
    let max_bytes = 240;
    let clipped = if sanitized.len() <= max_bytes {
        sanitized
    } else {
        let mut end = max_bytes;
        while end > 0 && !sanitized.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &sanitized[..end])
    };
    Some(format!("TUN activation timed out (last core log: {clipped})"))
}

#[derive(Debug)]
struct MihomoRuntimeState {
    managed_process: Option<ManagedCoreProcess>,
    pid: Option<u32>,
    process_start_time_unix: Option<u64>,
    binary_path: Option<PathBuf>,
    config_path: Option<PathBuf>,
    working_dir: Option<PathBuf>,
    bind_host: String,
    mixed_port: u16,
    controller_host: String,
    controller_port: u16,
    dns_listen_port: u16,
    controller_secret: String,
    proxy_mode: ProxyMode,
    version: Option<String>,
    started_at: Option<DateTime<Utc>>,
    started_instant: Option<Instant>,
    rule_count: usize,
    node_count: usize,
    shifted_ports: Vec<PortShiftNotice>,
    active_selections: BTreeMap<String, String>,
    last_reload_at: Option<String>,
    last_reload_level: Option<ReloadLevel>,
    last_error: Option<String>,
    external_endpoint_configured: bool,
    external_managed_by_service: bool,
    detach_on_drop: bool,
    tun_active_in_core: bool,
    local_output_ring: Option<Arc<std::sync::Mutex<BoundedOutputRing>>>,
    last_unexpected_exit: Option<CoreCrashEvidence>,
}

impl Default for MihomoRuntimeState {
    fn default() -> Self {
        Self {
            managed_process: None,
            pid: None,
            process_start_time_unix: None,
            binary_path: None,
            config_path: None,
            working_dir: None,
            bind_host: "127.0.0.1".to_string(),
            mixed_port: 7890,
            controller_host: "127.0.0.1".to_string(),
            controller_port: 9090,
            dns_listen_port: 1053,
            controller_secret: generate_controller_secret(),
            proxy_mode: ProxyMode::Rule,
            version: None,
            started_at: None,
            started_instant: None,
            rule_count: 0,
            node_count: 0,
            shifted_ports: Vec::new(),
            active_selections: BTreeMap::new(),
            last_reload_at: None,
            last_reload_level: None,
            last_error: None,
            external_endpoint_configured: false,
            external_managed_by_service: false,
            detach_on_drop: false,
            tun_active_in_core: false,
            local_output_ring: None,
            last_unexpected_exit: None,
        }
    }
}

impl Drop for MihomoRuntimeState {
    fn drop(&mut self) {
        if self.detach_on_drop {
            return;
        }
        match self.managed_process.take() {
            Some(ManagedCoreProcess::Local(mut child)) => {
                let _ = child.start_kill();
                if let (Some(owned_pid), Some(working_dir)) = (self.pid, self.working_dir.as_deref()) {
                    remove_runtime_controller_meta_if_pid_matches(working_dir, owned_pid);
                }
            }
            Some(ManagedCoreProcess::AdoptedLocal {
                pid,
                process_start_time_unix,
                working_dir,
            }) => {
                let _ = terminate_verified_local_process(pid, process_start_time_unix);
                remove_runtime_controller_meta_if_pid_matches(&working_dir, pid);
            }
            Some(ManagedCoreProcess::Service {
                pid,
                working_dir,
                config_path: _,
                process_start_time_unix: _,
            }) => {
                remove_runtime_controller_meta_if_pid_matches(&working_dir, pid);
            }
            None => {
                if let (Some(owned_pid), Some(working_dir)) = (self.pid, self.working_dir.as_deref()) {
                    remove_runtime_controller_meta_if_pid_matches(working_dir, owned_pid);
                }
            }
        }
    }
}

/// Production Mihomo core adapter managing dual backends (local `CoreJobGuard` child subprocess or
/// Windows `CatCloudHelperService` TUN helper) and authenticated `.no_proxy()` REST communication.
#[derive(Debug, Clone)]
pub struct MihomoAdapter {
    #[allow(dead_code)]
    job_guard: Arc<JobGuard>,
    core_job_guard: Arc<CoreJobGuard>,
    http: reqwest::Client,
    state: Arc<Mutex<MihomoRuntimeState>>,
    op_lock: Arc<Mutex<()>>,
    managed_service_process_flag: Arc<AtomicBool>,
    external_service_managed_flag: Arc<AtomicBool>,
}

impl MihomoAdapter {
    /// Create a new `MihomoAdapter` backed by a dedicated primary `CoreJobGuard` (for zero-downtime
    /// handoff support) alongside the shared `JobGuard`.
    pub fn new(job_guard: Arc<JobGuard>) -> CatResult<Self> {
        let http = build_controller_http_client()?;
        let core_job_guard = Arc::new(CoreJobGuard::new()?);
        Ok(Self {
            job_guard,
            core_job_guard,
            http,
            state: Arc::new(Mutex::new(MihomoRuntimeState::default())),
            op_lock: Arc::new(Mutex::new(())),
            managed_service_process_flag: Arc::new(AtomicBool::new(false)),
            external_service_managed_flag: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Create an adapter pre-bound to an existing controller endpoint (used for external
    /// controller attachment and deterministic mock-server integration tests).
    pub fn with_controller_endpoint(
        job_guard: Arc<JobGuard>,
        host: impl Into<String>,
        port: u16,
        secret: impl Into<String>,
    ) -> CatResult<Self> {
        let http = build_controller_http_client()?;
        let core_job_guard = Arc::new(CoreJobGuard::new()?);
        let mut state = MihomoRuntimeState::default();
        state.controller_host = host.into();
        state.controller_port = port;
        state.controller_secret = secret.into();
        state.external_endpoint_configured = true;
        Ok(Self {
            job_guard,
            core_job_guard,
            http,
            state: Arc::new(Mutex::new(state)),
            op_lock: Arc::new(Mutex::new(())),
            managed_service_process_flag: Arc::new(AtomicBool::new(false)),
            external_service_managed_flag: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Create an adapter pre-bound to an external helper-service-managed core endpoint
    /// (used by headless CLI `config reload` when the desktop UI is offline while a persistent
    /// helper-service TUN core is running).
    pub fn with_external_service_controller(
        job_guard: Arc<JobGuard>,
        host: impl Into<String>,
        port: u16,
        secret: impl Into<String>,
        pid: Option<u32>,
        process_start_time_unix: Option<u64>,
        working_dir: PathBuf,
        detach_on_drop: bool,
    ) -> CatResult<Self> {
        let http = build_controller_http_client()?;
        let core_job_guard = Arc::new(CoreJobGuard::new()?);
        let mut state = MihomoRuntimeState::default();
        state.controller_host = host.into();
        state.controller_port = port;
        state.controller_secret = secret.into();
        state.pid = pid;
        state.process_start_time_unix = process_start_time_unix;
        state.working_dir = Some(working_dir);
        state.external_endpoint_configured = true;
        state.external_managed_by_service = true;
        state.detach_on_drop = detach_on_drop;
        Ok(Self {
            job_guard,
            core_job_guard,
            http,
            state: Arc::new(Mutex::new(state)),
            op_lock: Arc::new(Mutex::new(())),
            managed_service_process_flag: Arc::new(AtomicBool::new(false)),
            external_service_managed_flag: Arc::new(AtomicBool::new(true)),
        })
    }

    /// Terminate the primary core Job Object if it has not been disarmed for a zero-downtime
    /// handoff (safe to call during final exit cleanup).
    pub fn terminate_core_job_if_armed(&self) -> CatResult<()> {
        self.core_job_guard.terminate_all()
    }

    /// Return the currently active core binary path (if a core is running).
    pub async fn active_binary_path(&self) -> Option<PathBuf> {
        let guard = self.state.lock().await;
        if guard.managed_process.is_some() {
            guard.binary_path.clone()
        } else {
            None
        }
    }

    /// Lock-free query returning `true` when this adapter actively owns a core process started
    /// through `CatCloudHelperService` (used by bounded exit cleanup to avoid redundant PATCHes).
    pub fn has_managed_service_process(&self) -> bool {
        self.managed_service_process_flag.load(Ordering::Acquire)
    }

    /// Lock-free query returning `true` when the active core is managed by `CatCloudHelperService`
    /// (either started directly by this adapter or attached as an external service-managed endpoint).
    pub fn is_managed_by_service(&self) -> bool {
        self.managed_service_process_flag.load(Ordering::Acquire)
            || self.external_service_managed_flag.load(Ordering::Acquire)
    }

    /// Snapshot the current controller secret used for Bearer authentication.
    pub async fn controller_secret(&self) -> String {
        let guard = self.state.lock().await;
        guard.controller_secret.clone()
    }

    /// Snapshot the currently recorded `select` group proxy selections.
    pub async fn active_selections_snapshot(&self) -> BTreeMap<String, String> {
        let guard = self.state.lock().await;
        guard.active_selections.clone()
    }

    /// Lock-free authoritative loopback controller `/version` liveness check used ONLY as a
    /// fallback when `CatCloudHelperService` Named Pipe `Status` RPC transiently errors/times out.
    ///
    /// Enforces Windows cross-IL safety (never calls `OpenProcess` on `LocalSystem` processes) and
    /// requires:
    /// - loopback controller host (`127.0.0.1` / `localhost` / `::1`) and non-zero port;
    /// - non-empty, control-char-free Bearer `secret`;
    /// - HTTP `200 OK` over the `.no_proxy()` controller HTTP client within `timeout`;
    /// - non-empty JSON `version`, matching `cached_version` whenever a non-empty cached version
    ///   is recorded.
    async fn probe_loopback_controller_alive(
        &self,
        host: &str,
        port: u16,
        secret: &str,
        cached_version: Option<&str>,
        timeout: Duration,
    ) -> bool {
        let Some(norm_host) = resolve_local_controller_probe_host(host) else {
            return false;
        };
        if port == 0 {
            return false;
        }
        let Some(clean_secret) = sanitize_runtime_secret(secret) else {
            return false;
        };
        let url = format!("{}/version", format_http_base_url(norm_host, port));
        let Ok(resp) = self
            .http
            .get(&url)
            .bearer_auth(&clean_secret)
            .timeout(timeout)
            .send()
            .await
        else {
            return false;
        };
        if resp.status() != reqwest::StatusCode::OK {
            return false;
        }
        let Ok(payload) = resp.json::<VersionResponse>().await else {
            return false;
        };
        let reported = payload.version.trim();
        if reported.is_empty() {
            return false;
        }
        if let Some(expected) = cached_version.map(str::trim).filter(|s| !s.is_empty()) {
            if reported != expected {
                return false;
            }
        }
        true
    }

    async fn evaluate_service_liveness_result(
        &self,
        svc: &ServiceProbeSnapshot,
        rpc_result: CatResult<crate::core_adapter::helper_service::HelperRpcResponse>,
        loopback_timeout: Duration,
    ) -> ServiceLivenessOutcome {
        match rpc_result {
            Ok(resp) if resp.ok && resp.is_running() && resp.pid == Some(svc.pid) => {
                ServiceLivenessOutcome::Alive
            }
            Ok(resp) if resp.ok => {
                // Service explicitly confirmed the managed core exited or changed PID:
                // NEVER fall back to loopback HTTP; record forensic evidence immediately.
                let stderr_tail = capture_unexpected_service_stderr(
                    Some(&svc.working_dir),
                    resp.stderr_tail.as_deref(),
                );
                let mut should_clean_meta = false;
                {
                    let mut guard = self.state.lock().await;
                    if matches!(
                        guard.managed_process,
                        Some(ManagedCoreProcess::Service { pid: cur, .. }) if cur == svc.pid
                    ) {
                        guard.last_unexpected_exit = Some(CoreCrashEvidence {
                            pid: Some(svc.pid),
                            mode: "后台服务模式",
                            exit_status: None,
                            stderr_tail,
                        });
                        guard.managed_process = None;
                        guard.pid = None;
                        guard.process_start_time_unix = None;
                        guard.started_instant = None;
                        guard.tun_active_in_core = false;
                        self.managed_service_process_flag
                            .store(false, Ordering::Release);
                        should_clean_meta = true;
                    }
                }
                if should_clean_meta {
                    remove_runtime_controller_meta_if_pid_matches(&svc.working_dir, svc.pid);
                }
                ServiceLivenessOutcome::ConfirmedExited
            }
            Ok(_) => {
                // Service returned an explicit non-ok RPC response (not a pipe transport timeout):
                // do NOT fall back to loopback HTTP.
                ServiceLivenessOutcome::UnconfirmedDead
            }
            Err(err) => {
                // Only on transient Named Pipe transport/timeout errors: fall back to the
                // authenticated loopback controller `/version` check (lock-free, `.no_proxy()`).
                let loopback_alive = self
                    .probe_loopback_controller_alive(
                        &svc.controller_host,
                        svc.controller_port,
                        &svc.controller_secret,
                        svc.cached_version.as_deref(),
                        loopback_timeout,
                    )
                    .await;
                if loopback_alive {
                    tracing::debug!(
                        pid = svc.pid,
                        error = %err,
                        "helper service Status RPC transiently errored while authenticated loopback /version confirmed core alive"
                    );
                    ServiceLivenessOutcome::Alive
                } else {
                    ServiceLivenessOutcome::UnconfirmedDead
                }
            }
        }
    }

    async fn check_live_controller_once(&self) -> bool {
        enum ProbeAction {
            Alive,
            Dead { stale_dir: Option<PathBuf> },
            CheckService(ServiceProbeSnapshot),
        }

        let action = {
            let mut guard = self.state.lock().await;
            match guard.managed_process.as_mut() {
                Some(ManagedCoreProcess::Local(child)) => match child.try_wait() {
                    Ok(None) => ProbeAction::Alive,
                    wait_res => {
                        let exit_status = match wait_res {
                            Ok(Some(st)) => Some(st.to_string()),
                            Err(err) => Some(format!("try_wait error: {err}")),
                            Ok(None) => None,
                        };
                        let dead_pid = guard.pid;
                        let stale_dir = guard.working_dir.clone();
                        let stderr_tail = capture_unexpected_local_stderr(
                            stale_dir.as_deref(),
                            &guard.local_output_ring,
                        );
                        guard.last_unexpected_exit = Some(CoreCrashEvidence {
                            pid: dead_pid,
                            mode: "桌面直启模式",
                            exit_status,
                            stderr_tail,
                        });
                        guard.managed_process = None;
                        guard.pid = None;
                        guard.process_start_time_unix = None;
                        guard.started_instant = None;
                        guard.tun_active_in_core = false;
                        guard.local_output_ring = None;
                        ProbeAction::Dead { stale_dir }
                    }
                },
                Some(ManagedCoreProcess::AdoptedLocal {
                    pid,
                    process_start_time_unix,
                    working_dir,
                }) => {
                    if is_runtime_controller_meta_pid_live(*pid, *process_start_time_unix) {
                        ProbeAction::Alive
                    } else {
                        let dead_dir = working_dir.clone();
                        let dead_pid = *pid;
                        let stderr_tail =
                            capture_unexpected_local_stderr(Some(&dead_dir), &guard.local_output_ring);
                        guard.last_unexpected_exit = Some(CoreCrashEvidence {
                            pid: Some(dead_pid),
                            mode: "热切接管直启模式",
                            exit_status: None,
                            stderr_tail,
                        });
                        guard.managed_process = None;
                        guard.pid = None;
                        guard.process_start_time_unix = None;
                        guard.started_instant = None;
                        guard.tun_active_in_core = false;
                        guard.local_output_ring = None;
                        self.core_job_guard.unregister_pid(dead_pid);
                        ProbeAction::Dead {
                            stale_dir: Some(dead_dir),
                        }
                    }
                }
                Some(ManagedCoreProcess::Service {
                    pid, working_dir, ..
                }) => ProbeAction::CheckService(ServiceProbeSnapshot {
                    pid: *pid,
                    working_dir: working_dir.clone(),
                    controller_host: guard.controller_host.clone(),
                    controller_port: guard.controller_port,
                    controller_secret: guard.controller_secret.clone(),
                    cached_version: guard.version.clone(),
                }),
                None => {
                    if guard.external_endpoint_configured {
                        ProbeAction::Alive
                    } else {
                        ProbeAction::Dead { stale_dir: None }
                    }
                }
            }
        };

        match action {
            ProbeAction::Alive => true,
            ProbeAction::Dead { stale_dir } => {
                if let Some(dir) = stale_dir.as_deref() {
                    remove_runtime_controller_meta(dir);
                }
                false
            }
            ProbeAction::CheckService(svc) => {
                let rpc_res = rpc_status(SERVICE_LIVENESS_RPC_TIMEOUT).await;
                self.evaluate_service_liveness_result(
                    &svc,
                    rpc_res,
                    SERVICE_LOOPBACK_LIVENESS_TIMEOUT,
                )
                .await
                    == ServiceLivenessOutcome::Alive
            }
        }
    }

    /// Return whether a managed local/service core is alive or an external controller is bound.
    pub async fn has_live_controller(&self) -> bool {
        self.check_live_controller_once().await
    }

    /// Atomically probe managed core liveness once and consume any captured unexpected-exit
    /// forensic evidence in a single pass (eliminating duplicate back-to-back RPC/HTTP checks in
    /// the crash supervisor).
    pub async fn probe_managed_liveness(&self) -> (bool, Option<CoreCrashEvidence>) {
        {
            let mut guard = self.state.lock().await;
            if let Some(ev) = guard.last_unexpected_exit.take() {
                return (false, Some(ev));
            }
        }
        if self.check_live_controller_once().await {
            return (true, None);
        }
        let mut guard = self.state.lock().await;
        (false, guard.last_unexpected_exit.take())
    }

    /// Snapshot the cached `CoreRuntimeStatus` directly from memory without issuing any secondary
    /// Named Pipe RPC or HTTP request (used by the crash supervisor immediately after
    /// `probe_managed_liveness()` so global lifecycle locks are never blocked by duplicate probes).
    pub async fn cached_runtime_status(&self, assume_alive: bool) -> CoreRuntimeStatus {
        let guard = self.state.lock().await;
        build_runtime_status_from_state(&guard, assume_alive)
    }

    /// Inspect managed core liveness and consume any captured unexpected-exit forensic evidence
    /// (exit status and persisted/service stderr tail). Safe to poll periodically from the
    /// desktop crash-recovery supervisor without interfering with live traffic.
    pub async fn take_unexpected_core_exit(&self) -> Option<CoreCrashEvidence> {
        self.probe_managed_liveness().await.1
    }

    /// Build a matching `MihomoStreamClient` targeting the active controller endpoint and secret.
    pub async fn stream_client(&self) -> CatResult<MihomoStreamClient> {
        let guard = self.state.lock().await;
        MihomoStreamClient::new(
            &guard.controller_host,
            guard.controller_port,
            guard.controller_secret.clone(),
        )
    }

    /// Launch (or restart) the managed Mihomo core via either `CatCloudHelperService` (Windows
    /// non-elevated TUN mode when service is verified ready) or local `JobGuard` subprocess,
    /// wait for controller readiness, record accurate `tun_active_in_core` & `runtime-controller.json`,
    /// and replay persisted `select` group choices.
    pub async fn start_with_request(&self, req: CoreStartRequest) -> CatResult<CoreRuntimeStatus> {
        let _op_guard = self.op_lock.lock().await;

        if !req.binary_path.is_file() {
            return Err(CatError::NotFound(format!(
                "Mihomo binary not found at `{}`",
                req.binary_path.display()
            )));
        }
        if !req.config_path.is_file() {
            return Err(CatError::NotFound(format!(
                "Mihomo config file not found at `{}`",
                req.config_path.display()
            )));
        }
        std::fs::create_dir_all(&req.working_dir)?;

        // Ensure any previous managed process and stale runtime metadata are cleanly cleared
        // before spawning a new core instance.
        self.stop_process_unlocked().await?;
        remove_runtime_controller_meta(&req.working_dir);

        let gomemlimit = req.config.resolve_gomemlimit(req.node_count, req.rule_count);
        let gomemlimit_mib =
            u64::from(req.config.core_runtime.memory_tier.resolve_mib(req.node_count, req.rule_count));
        let gogc_u32 = req.config.core_runtime.gogc;
        let gogc = gogc_u32.to_string();
        tracing::info!(
            gomemlimit,
            gogc = gogc_u32,
            node_count = req.node_count,
            rule_count = req.rule_count,
            "launching Mihomo core with Go runtime memory/GC tuning"
        );

        let norm_bin = crate::paths::normalize_os_path(&req.binary_path);
        crate::core_adapter::binary_resolver::ensure_unix_executable(&norm_bin);
        let norm_work = crate::paths::normalize_os_path(&req.working_dir);
        let norm_cfg = crate::paths::normalize_os_path(&req.config_path);
        let stderr_log_path = req.working_dir.join(MIHOMO_STDERR_LOG_FILENAME);

        let use_service = should_use_helper_service(&req);
        let (managed_proc, pid, proc_start_ts, local_output_ring) = if use_service {
            // Clear any stale stderr file before starting a service-managed core.
            let _ = std::fs::write(&stderr_log_path, b"");
            let expected_sha =
                crate::core_adapter::binary_resolver::compute_file_sha256(&norm_bin).ok();
            let start_params = StartCoreRpcParams {
                working_dir: norm_work.clone(),
                config_path: norm_cfg.clone(),
                controller_port: req.allocated_ports.controller_port,
                client_controller_secret: req.controller_secret.clone(),
                expected_mihomo_sha256: expected_sha,
                gomemlimit_mib,
                gogc: gogc_u32,
                watch_owner_pid: !req.detach_on_drop,
            };
            let rpc_resp = match rpc_start_core(&start_params).await {
                Ok(resp) if resp.ok => resp,
                Ok(resp) => {
                    let err_detail = format_helper_rpc_error_detail(
                        resp.code.as_deref(),
                        resp.error.as_deref(),
                    );
                    let tail = if let Some(inline_tail) =
                        resp.stderr_tail.filter(|s| !s.trim().is_empty())
                    {
                        let _ = std::fs::write(&stderr_log_path, inline_tail.as_bytes());
                        compact_stderr_text(&inline_tail, MAX_STARTUP_STDERR_TAIL_BYTES)
                    } else {
                        fetch_and_persist_service_stderr_tail(&stderr_log_path).await
                    };
                    let msg = if tail.is_empty() {
                        format!("通过后台提权服务启动代理核心失败：{err_detail}")
                    } else {
                        format!("通过后台提权服务启动代理核心失败：{err_detail}（内核输出：{tail}）")
                    };
                    let mut guard = self.state.lock().await;
                    guard.last_error = Some(msg.clone());
                    return Err(CatError::Core(msg));
                }
                Err(err) => {
                    let tail = fetch_and_persist_service_stderr_tail(&stderr_log_path).await;
                    let msg = if tail.is_empty() {
                        format!("调用后台提权服务启动核心失败：{err}")
                    } else {
                        format!("调用后台提权服务启动核心失败：{err}（内核输出：{tail}）")
                    };
                    let mut guard = self.state.lock().await;
                    guard.last_error = Some(msg.clone());
                    return Err(CatError::Core(msg));
                }
            };

            let Some(svc_pid) = rpc_resp.pid.filter(|&p| p > 0) else {
                let msg = "后台提权服务启动核心成功但未返回有效 PID".to_string();
                let mut guard = self.state.lock().await;
                guard.last_error = Some(msg.clone());
                return Err(CatError::Core(msg));
            };
            let svc_start_ts = rpc_resp.process_start_time_unix;
            (
                ManagedCoreProcess::Service {
                    pid: svc_pid,
                    process_start_time_unix: svc_start_ts,
                    working_dir: req.working_dir.clone(),
                    config_path: req.config_path.clone(),
                },
                Some(svc_pid),
                svc_start_ts,
                None,
            )
        } else {
            let _ = std::fs::write(&stderr_log_path, b"");
            let mut cmd = Command::new(&norm_bin);
            cmd.arg("-d")
                .arg(&norm_work)
                .arg("-f")
                .arg(&norm_cfg)
                .env("GOMEMLIMIT", gomemlimit)
                .env("GOGC", &gogc)
                .env("GODEBUG", "madvdontneed=1")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            CoreJobGuard::configure_tokio_command(&mut cmd);

            let mut child = cmd.spawn().map_err(|e| {
                CatError::Process(format!(
                    "failed to spawn Mihomo `{}`: {e}",
                    req.binary_path.display()
                ))
            })?;

            // Drain both stdout (where Mihomo writes all logs & Fatalln) and stderr into a
            // bounded 16 KiB in-memory ring buffer so pipes never block and disk never grows.
            let output_ring = Arc::new(std::sync::Mutex::new(BoundedOutputRing::new(
                LOCAL_OUTPUT_RING_CAPACITY,
            )));
            if let Some(stdout_pipe) = child.stdout.take() {
                spawn_local_output_drainer(stdout_pipe, Arc::clone(&output_ring));
            }
            if let Some(stderr_pipe) = child.stderr.take() {
                spawn_local_output_drainer(stderr_pipe, Arc::clone(&output_ring));
            }

            if let Err(err) = self.core_job_guard.assign_tokio_child(&mut child) {
                let _ = child.start_kill();
                let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
                return Err(err);
            }

            let local_pid = child.id();
            let local_start_ts = local_pid.and_then(crate::platform::get_process_start_time_unix);
            (
                ManagedCoreProcess::Local(child),
                local_pid,
                local_start_ts,
                Some(output_ring),
            )
        };

        let now_utc = Utc::now();
        let now_instant = Instant::now();

        // Defensively drain any lingering previous managed process before installing the new handle.
        let stale_proc = {
            let mut guard = self.state.lock().await;
            (guard.managed_process.take(), guard.pid.take())
        };
        if let (Some(old_proc), old_pid) = stale_proc {
            match old_proc {
                ManagedCoreProcess::Local(mut old_child) => {
                    let _ = old_child.start_kill();
                    let _ = tokio::time::timeout(Duration::from_secs(3), old_child.wait()).await;
                    if let Some(p) = old_pid {
                        self.core_job_guard.unregister_pid(p);
                    }
                }
                ManagedCoreProcess::AdoptedLocal {
                    pid: old_adopted_pid,
                    process_start_time_unix: old_ts,
                    ..
                } => {
                    let _ = terminate_verified_local_process(old_adopted_pid, old_ts);
                    self.core_job_guard.unregister_pid(old_adopted_pid);
                }
                ManagedCoreProcess::Service {
                    pid: old_svc_pid,
                    working_dir: old_svc_dir,
                    ..
                } => {
                    let _ = rpc_stop_core(&StopCoreRpcParams {
                        expected_pid: Some(old_svc_pid),
                        expected_working_dir: Some(old_svc_dir),
                        disable_tun_first: true,
                    })
                    .await;
                }
            }
        }

        {
            let mut guard = self.state.lock().await;
            guard.managed_process = Some(managed_proc);
            guard.pid = pid;
            guard.process_start_time_unix = proc_start_ts;
            guard.binary_path = Some(req.binary_path.clone());
            guard.config_path = Some(req.config_path.clone());
            guard.working_dir = Some(req.working_dir.clone());
            guard.bind_host = req.allocated_ports.bind_host.clone();
            guard.mixed_port = req.allocated_ports.mixed_port;
            guard.controller_host = req.controller_host.clone();
            guard.controller_port = req.allocated_ports.controller_port;
            guard.dns_listen_port = req.allocated_ports.dns_port;
            guard.controller_secret = req.controller_secret.clone();
            guard.proxy_mode = req.config.proxy_mode.clone();
            guard.version = None;
            guard.started_at = Some(now_utc);
            guard.started_instant = Some(now_instant);
            guard.rule_count = req.rule_count;
            guard.node_count = req.node_count;
            guard.shifted_ports = req.allocated_ports.shifted.clone();
            guard.active_selections = req.active_selections.clone();
            guard.last_reload_at = Some(now_utc.to_rfc3339());
            guard.last_reload_level = Some(ReloadLevel::L3CoreRestart);
            guard.last_error = None;
            guard.external_endpoint_configured = false;
            guard.external_managed_by_service = false;
            guard.detach_on_drop = req.detach_on_drop;
            guard.tun_active_in_core = false;
            guard.local_output_ring = local_output_ring.clone();
            guard.last_unexpected_exit = None;
        }
        self.managed_service_process_flag
            .store(use_service, Ordering::Release);
        self.external_service_managed_flag
            .store(false, Ordering::Release);

        // Wait until the controller REST API responds to `/version` or process exits prematurely.
        let ready_timeout = if use_service {
            SERVICE_STARTUP_READY_TIMEOUT
        } else {
            STARTUP_READY_TIMEOUT
        };
        let deadline = Instant::now() + ready_timeout;
        let mut ready_version: Option<String> = None;
        let mut last_probe_err: Option<String> = None;
        let mut last_svc_liveness_check: Option<Instant> = None;

        while Instant::now() < deadline {
            if !use_service {
                let mut guard = self.state.lock().await;
                if let Some(ManagedCoreProcess::Local(child_ref)) = guard.managed_process.as_mut() {
                    if let Ok(Some(exit_status)) = child_ref.try_wait() {
                        let exited_pid = guard.pid.take();
                        guard.managed_process = None;
                        guard.process_start_time_unix = None;
                        if let Some(p) = exited_pid {
                            self.core_job_guard.unregister_pid(p);
                        }
                        remove_runtime_controller_meta(&req.working_dir);
                        drop(guard);
                        // Give the async stdout/stderr drainer tasks a brief slice to flush final lines.
                        tokio::time::sleep(Duration::from_millis(30)).await;
                        let output_tail = snapshot_and_persist_local_output_tail(
                            &local_output_ring,
                            &stderr_log_path,
                        );
                        let msg = if output_tail.is_empty() {
                            format!(
                                "Mihomo exited prematurely during startup with status {exit_status}"
                            )
                        } else {
                            format!(
                                "Mihomo exited prematurely during startup with status {exit_status}: {output_tail}"
                            )
                        };
                        let mut guard = self.state.lock().await;
                        guard.last_error = Some(msg.clone());
                        return Err(CatError::Core(msg));
                    }
                }
            }

            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let probe_timeout = Duration::from_millis(750).min(remaining);
            match self.fetch_version_with_timeout(probe_timeout).await {
                Ok(ver) => {
                    ready_version = Some(ver);
                    break;
                }
                Err(e) => {
                    let err_str = e.to_string();
                    // Fail fast on HTTP 401/403 (secret mismatch or port hijacked by another core)
                    // instead of wasting the entire 8s-14s startup window.
                    if err_str.contains("HTTP 401") || err_str.contains("HTTP 403") {
                        let _ = self.stop_process_unlocked().await;
                        let msg = if use_service {
                            format!("后台提权服务核心控制面鉴权失败或端口被占用：{err_str}")
                        } else {
                            format!("Mihomo controller authentication failed or port conflict: {err_str}")
                        };
                        let mut guard = self.state.lock().await;
                        guard.last_error = Some(msg.clone());
                        return Err(CatError::Core(msg));
                    }
                    let proxy_reported_exit = err_str.contains("HTTP 503");
                    last_probe_err = Some(err_str);

                    if use_service {
                        let should_check_liveness = proxy_reported_exit
                            || last_svc_liveness_check.map_or(true, |ts| {
                                ts.elapsed() >= SERVICE_LIVENESS_CHECK_INTERVAL
                            });
                        if should_check_liveness {
                            last_svc_liveness_check = Some(Instant::now());
                            if let Ok(svc_st) = rpc_status(Duration::from_millis(400)).await {
                                if svc_st.ok && (!svc_st.is_running() || svc_st.pid != pid) {
                                    {
                                        let mut guard = self.state.lock().await;
                                        guard.managed_process = None;
                                        guard.pid = None;
                                        guard.process_start_time_unix = None;
                                        guard.started_instant = None;
                                        guard.tun_active_in_core = false;
                                    }
                                    self.managed_service_process_flag
                                        .store(false, Ordering::Release);
                                    remove_runtime_controller_meta(&req.working_dir);
                                    // Brief pause if exit was instantaneous so the service output
                                    // drainer finishes capturing the final fatal line & exit code.
                                    let inline_tail = svc_st
                                        .stderr_tail
                                        .filter(|s| !s.trim().is_empty());
                                    let tail = if let Some(raw_tail) = inline_tail {
                                        let _ = std::fs::write(&stderr_log_path, raw_tail.as_bytes());
                                        compact_stderr_text(&raw_tail, MAX_STARTUP_STDERR_TAIL_BYTES)
                                    } else {
                                        tokio::time::sleep(Duration::from_millis(40)).await;
                                        fetch_and_persist_service_stderr_tail(&stderr_log_path).await
                                    };
                                    let msg = if tail.is_empty() {
                                        "后台提权服务托管的代理核心在启动阶段提前退出".to_string()
                                    } else {
                                        format!(
                                            "后台提权服务托管的代理核心在启动阶段提前退出：{tail}"
                                        )
                                    };
                                    let mut guard = self.state.lock().await;
                                    guard.last_error = Some(msg.clone());
                                    return Err(CatError::Core(msg));
                                }
                            }
                        }
                    }

                    tokio::time::sleep(STARTUP_POLL_INTERVAL).await;
                }
            }
        }

        let Some(version) = ready_version else {
            let service_tail = if use_service {
                fetch_and_persist_service_stderr_tail(&stderr_log_path).await
            } else {
                String::new()
            };
            let _ = self.stop_process_unlocked().await;
            let detail = last_probe_err.unwrap_or_else(|| "controller timeout".to_string());
            let final_output = if use_service {
                service_tail
            } else {
                tokio::time::sleep(Duration::from_millis(30)).await;
                snapshot_and_persist_local_output_tail(&local_output_ring, &stderr_log_path)
            };
            let msg = if final_output.is_empty() {
                if use_service {
                    format!(
                        "后台提权服务核心控制面在 {:.1}s 内未就绪：{detail}",
                        ready_timeout.as_secs_f32()
                    )
                } else {
                    format!(
                        "Mihomo controller did not become ready within {:.1}s: {detail}",
                        ready_timeout.as_secs_f32()
                    )
                }
            } else if use_service {
                format!(
                    "后台提权服务核心控制面在 {:.1}s 内未就绪：{detail}（内核输出：{final_output}）",
                    ready_timeout.as_secs_f32()
                )
            } else {
                format!(
                    "Mihomo controller did not become ready within {:.1}s: {detail} (output: {final_output})",
                    ready_timeout.as_secs_f32()
                )
            };
            let mut guard = self.state.lock().await;
            guard.last_error = Some(msg.clone());
            return Err(CatError::Core(msg));
        };

        // Poll live `GET /configs` to verify whether TUN actually activated inside the running core
        // (eliminating both cold-boot 0.89s+ async race false-rollbacks and false-green YAML fallbacks).
        let base_url =
            format_http_base_url(&req.controller_host, req.allocated_ports.controller_port);
        let expected_tun_enabled =
            req.config.tun.enabled || read_yaml_tun_enabled_flag(&req.config_path);
        let (tun_active_in_core, tun_activation_error) = self
            .poll_live_tun_activation(
                &base_url,
                &req.controller_secret,
                expected_tun_enabled,
                use_service,
                local_output_ring.as_ref(),
                0,
                Some(&stderr_log_path),
            )
            .await;

        {
            let mut guard = self.state.lock().await;
            guard.version = Some(version);
            guard.tun_active_in_core = tun_active_in_core;
            if let Some(tun_err) = tun_activation_error {
                guard.last_error = Some(tun_err);
            }
        }

        // Persist ephemeral loopback controller metadata under the current user's privilege.
        write_runtime_controller_meta_detailed(
            &req.working_dir,
            &req.controller_host,
            req.allocated_ports.controller_port,
            &req.controller_secret,
            pid,
            Some(req.allocated_ports.mixed_port),
            Some(req.allocated_ports.dns_port),
            Some(&req.binary_path),
            proc_start_ts,
            use_service,
        );

        // Replay persisted `select` group selections immediately after startup.
        for (group, proxy) in &req.active_selections {
            let _ = self
                .send_select_group_proxy(&base_url, &req.controller_secret, group, proxy)
                .await;
        }

        Ok(self.runtime_status().await)
    }

    /// Bounded live verification of TUN activation via `GET /configs`.
    ///
    /// - When `expected_tun_enabled == false`, performs a single bounded query (800ms) and never
    ///   falls back to reading the on-disk YAML.
    /// - When `expected_tun_enabled == true`, polls up to `TUN_ACTIVATION_POLL_TIMEOUT` (6500ms,
    ///   150ms interval), immediately returning `(true, None)` once `tun.enable == true` or
    ///   short-circuiting with `(false, Some(err))` as soon as a *new* `Start TUN listening error`
    ///   line appears after `baseline_tun_error_count`.
    #[allow(clippy::too_many_arguments)]
    async fn poll_live_tun_activation(
        &self,
        base_url: &str,
        secret: &str,
        expected_tun_enabled: bool,
        is_service_managed: bool,
        local_output_ring: Option<&Arc<std::sync::Mutex<BoundedOutputRing>>>,
        baseline_tun_error_count: usize,
        stderr_log_path: Option<&Path>,
    ) -> (bool, Option<String>) {
        let probe_once = |timeout: Duration| async move {
            let url = format!("{base_url}/configs");
            let mut req_builder = self.http.get(&url).timeout(timeout);
            if !secret.trim().is_empty() {
                req_builder = req_builder.bearer_auth(secret.trim());
            }
            let resp = req_builder.send().await.ok()?;
            if !resp.status().is_success() {
                return None;
            }
            let body: serde_json::Value = resp.json().await.ok()?;
            body.get("tun")
                .and_then(|t| t.get("enable"))
                .and_then(|v| v.as_bool())
        };

        if !expected_tun_enabled {
            let live = probe_once(Duration::from_millis(800)).await.unwrap_or(false);
            return (live, None);
        }

        let read_raw_output = || async {
            if is_service_managed {
                rpc_get_stderr_tail()
                    .await
                    .ok()
                    .and_then(|r| r.stderr_tail)
                    .unwrap_or_default()
            } else if let Some(ring) = local_output_ring {
                ring.lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .snapshot_utf8()
            } else {
                String::new()
            }
        };

        let deadline = Instant::now() + TUN_ACTIVATION_POLL_TIMEOUT;
        loop {
            if probe_once(Duration::from_millis(500)).await == Some(true) {
                return (true, None);
            }

            let raw_output = read_raw_output().await;
            if count_tun_listening_errors(&raw_output) > baseline_tun_error_count {
                if let Some(path) = stderr_log_path {
                    if !raw_output.trim().is_empty() {
                        let _ = std::fs::write(path, raw_output.as_bytes());
                    }
                }
                let err_summary = extract_latest_tun_listening_error(&raw_output)
                    .unwrap_or_else(|| "Start TUN listening error".to_string());
                return (false, Some(err_summary));
            }

            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let wait = TUN_ACTIVATION_POLL_INTERVAL.min(deadline.saturating_duration_since(now));
            tokio::time::sleep(wait).await;
        }

        if probe_once(Duration::from_millis(500)).await == Some(true) {
            return (true, None);
        }
        let final_raw = read_raw_output().await;
        if count_tun_listening_errors(&final_raw) > baseline_tun_error_count {
            if let Some(path) = stderr_log_path {
                if !final_raw.trim().is_empty() {
                    let _ = std::fs::write(path, final_raw.as_bytes());
                }
            }
            let err_summary = extract_latest_tun_listening_error(&final_raw)
                .unwrap_or_else(|| "Start TUN listening error".to_string());
            return (false, Some(err_summary));
        }

        if let Some(path) = stderr_log_path {
            if !final_raw.trim().is_empty() {
                let _ = std::fs::write(path, final_raw.as_bytes());
            }
        }
        (false, extract_tun_timeout_diagnostic(&final_raw))
    }

    /// Gracefully stop the managed Mihomo process (local child or helper-service core) if running.
    pub async fn stop_process(&self) -> CatResult<()> {
        let _op_guard = self.op_lock.lock().await;
        self.stop_process_unlocked().await
    }

    async fn stop_process_unlocked(&self) -> CatResult<()> {
        let (maybe_proc, old_pid, working_dir) = {
            let mut guard = self.state.lock().await;
            let pid = guard.pid.take();
            let working_dir = guard.working_dir.clone();
            guard.process_start_time_unix = None;
            guard.started_at = None;
            guard.started_instant = None;
            guard.tun_active_in_core = false;
            guard.detach_on_drop = false;
            guard.local_output_ring = None;
            guard.last_unexpected_exit = None;
            (guard.managed_process.take(), pid, working_dir)
        };
        self.managed_service_process_flag
            .store(false, Ordering::Release);

        match maybe_proc {
            Some(ManagedCoreProcess::Local(mut child)) => {
                let _ = child.start_kill();
                let _ = tokio::time::timeout(Duration::from_secs(3), child.wait()).await;
                if let Some(p) = old_pid {
                    self.core_job_guard.unregister_pid(p);
                }
            }
            Some(ManagedCoreProcess::AdoptedLocal {
                pid,
                process_start_time_unix,
                ..
            }) => {
                let _ = terminate_verified_local_process(pid, process_start_time_unix);
                self.core_job_guard.unregister_pid(pid);
            }
            Some(ManagedCoreProcess::Service {
                pid,
                working_dir: svc_dir,
                config_path: _,
                process_start_time_unix: _,
            }) => {
                // Single bounded `<= 600ms` StopCore RPC (service tears down TUN & Job atomically,
                // avoiding redundant external PATCH calls that could exhaust `WM_ENDSESSION`).
                let stop_res = rpc_stop_core(&StopCoreRpcParams {
                    expected_pid: Some(pid),
                    expected_working_dir: Some(svc_dir),
                    disable_tun_first: true,
                })
                .await;
                if let Err(err) = stop_res {
                    tracing::warn!(pid, error = %err, "helper service StopCore RPC failed during stop");
                }
            }
            None => {
                if let Some(p) = old_pid {
                    self.core_job_guard.unregister_pid(p);
                }
            }
        }

        if let Some(dir) = working_dir.as_deref() {
            if let Some(p) = old_pid {
                remove_runtime_controller_meta_if_pid_matches(dir, p);
            } else {
                remove_runtime_controller_meta(dir);
            }
        }
        Ok(())
    }

    /// Prepare a live core (either helper-service-managed or direct local subprocess) for a
    /// zero-downtime shell replacement, persisting a single-use `core-handoff.json` under `run_dir`
    /// and disarming process teardown on exit.
    ///
    /// On any error, the live core remains untouched and armed so the caller can safely fall back
    /// to standard restart-based swapping.
    pub async fn prepare_zero_downtime_handoff(
        &self,
        run_dir: &Path,
        grace_secs: u64,
    ) -> CatResult<CoreHandoffTicket> {
        let _op_guard = self.op_lock.lock().await;
        let grace = grace_secs.clamp(5, 60);

        enum HandoffTarget {
            Service {
                pid: u32,
                process_start_time_unix: Option<u64>,
                working_dir: PathBuf,
                config_path: PathBuf,
            },
            Local {
                pid: u32,
                process_start_time_unix: Option<u64>,
                working_dir: PathBuf,
                config_path: PathBuf,
                controller_secret: String,
            },
        }

        let (
            target,
            binary_path,
            bind_host,
            mixed_port,
            controller_host,
            controller_port,
            dns_listen_port,
            proxy_mode,
            rule_count,
            node_count,
            active_selections,
            tun_active_in_core,
        ) = {
            let mut guard = self.state.lock().await;
            let working_dir = guard.working_dir.clone().ok_or_else(|| {
                CatError::Core("cannot prepare handoff: core working_dir is missing".into())
            })?;
            let config_path = guard.config_path.clone().ok_or_else(|| {
                CatError::Core("cannot prepare handoff: core config_path is missing".into())
            })?;
            let guard_pid = guard.pid;
            let guard_start_ts = guard.process_start_time_unix;
            let guard_secret = guard.controller_secret.clone();
            let target = match guard.managed_process.as_mut() {
                Some(ManagedCoreProcess::Service {
                    pid,
                    process_start_time_unix,
                    working_dir: svc_dir,
                    config_path: svc_cfg,
                }) => HandoffTarget::Service {
                    pid: *pid,
                    process_start_time_unix: *process_start_time_unix,
                    working_dir: svc_dir.clone(),
                    config_path: svc_cfg.clone(),
                },
                Some(ManagedCoreProcess::Local(child)) => {
                    if !matches!(child.try_wait(), Ok(None)) {
                        return Err(CatError::Core(
                            "cannot prepare handoff: local Mihomo process is not alive".into(),
                        ));
                    }
                    let pid = guard_pid.or_else(|| child.id()).ok_or_else(|| {
                        CatError::Core("cannot prepare handoff: local Mihomo PID missing".into())
                    })?;
                    HandoffTarget::Local {
                        pid,
                        process_start_time_unix: guard_start_ts,
                        working_dir,
                        config_path,
                        controller_secret: guard_secret,
                    }
                }
                Some(ManagedCoreProcess::AdoptedLocal {
                    pid,
                    process_start_time_unix,
                    working_dir: adopted_dir,
                }) => {
                    if !is_runtime_controller_meta_pid_live(*pid, *process_start_time_unix) {
                        return Err(CatError::Core(
                            "cannot prepare handoff: adopted Mihomo process is not alive".into(),
                        ));
                    }
                    HandoffTarget::Local {
                        pid: *pid,
                        process_start_time_unix: *process_start_time_unix,
                        working_dir: adopted_dir.clone(),
                        config_path,
                        controller_secret: guard_secret,
                    }
                }
                None => {
                    return Err(CatError::Core(
                        "cannot prepare handoff: no managed core is running".into(),
                    ));
                }
            };
            (
                target,
                guard.binary_path.clone(),
                guard.bind_host.clone(),
                guard.mixed_port,
                guard.controller_host.clone(),
                guard.controller_port,
                guard.dns_listen_port,
                guard.proxy_mode.clone(),
                guard.rule_count,
                guard.node_count,
                guard.active_selections.clone(),
                guard.tun_active_in_core,
            )
        };

        let created_at_ms = current_unix_ms_u64();
        let ticket_path = run_dir.join(CORE_HANDOFF_TICKET_FILENAME);

        match target {
            HandoffTarget::Service {
                pid,
                process_start_time_unix,
                working_dir,
                config_path,
            } => {
                let resp = rpc_prepare_handoff(&PrepareHandoffRpcParams {
                    expected_pid: Some(pid),
                    expected_working_dir: Some(working_dir.clone()),
                    grace_secs: grace,
                })
                .await?;
                if !resp.ok {
                    let detail = format_helper_rpc_error_detail(
                        resp.code.as_deref(),
                        resp.error.as_deref(),
                    );
                    return Err(CatError::Core(format!(
                        "helper service PrepareHandoff failed: {detail}"
                    )));
                }
                let token = resp
                    .handoff_token
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| {
                        CatError::Core(
                            "helper service PrepareHandoff succeeded without handoff_token".into(),
                        )
                    })?;
                let effective_grace = resp.handoff_expires_in_secs.unwrap_or(grace);
                let ticket = CoreHandoffTicket {
                    schema_version: CORE_HANDOFF_SCHEMA_VERSION,
                    mode: CoreHandoffMode::Service,
                    pid,
                    process_start_time_unix,
                    working_dir,
                    config_path,
                    binary_path,
                    bind_host,
                    mixed_port,
                    controller_host,
                    controller_port: resp.controller_port.unwrap_or(controller_port),
                    dns_listen_port,
                    controller_secret: None,
                    service_handoff_token: Some(token),
                    proxy_mode,
                    rule_count,
                    node_count,
                    active_selections,
                    tun_active_in_core,
                    created_at_ms,
                    expires_at_ms: created_at_ms
                        .saturating_add(effective_grace.saturating_mul(1000)),
                };
                let bytes = serde_json::to_vec_pretty(&ticket)?;
                write_restricted_atomic_file(&ticket_path, &bytes).map_err(CatError::Io)?;

                let mut guard = self.state.lock().await;
                guard.detach_on_drop = true;
                guard.last_unexpected_exit = None;
                Ok(ticket)
            }
            HandoffTarget::Local {
                pid,
                process_start_time_unix,
                working_dir,
                config_path,
                controller_secret,
            } => {
                let ticket = CoreHandoffTicket {
                    schema_version: CORE_HANDOFF_SCHEMA_VERSION,
                    mode: CoreHandoffMode::Local,
                    pid,
                    process_start_time_unix,
                    working_dir,
                    config_path,
                    binary_path,
                    bind_host,
                    mixed_port,
                    controller_host,
                    controller_port,
                    dns_listen_port,
                    controller_secret: Some(controller_secret),
                    service_handoff_token: None,
                    proxy_mode,
                    rule_count,
                    node_count,
                    active_selections,
                    tun_active_in_core,
                    created_at_ms,
                    expires_at_ms: created_at_ms.saturating_add(grace.saturating_mul(1000)),
                };
                let bytes = serde_json::to_vec_pretty(&ticket)?;
                write_restricted_atomic_file(&ticket_path, &bytes).map_err(CatError::Io)?;

                if let Err(err) = self.core_job_guard.disarm_kill_on_close() {
                    let _ = std::fs::remove_file(&ticket_path);
                    return Err(err);
                }

                let mut guard = self.state.lock().await;
                guard.detach_on_drop = true;
                guard.last_unexpected_exit = None;
                Ok(ticket)
            }
        }
    }

    /// Roll back an armed zero-downtime handoff when spawning the swapper fails before this shell
    /// exits, restoring normal zero-orphan watchdogs without interrupting live traffic.
    pub async fn abort_zero_downtime_handoff(&self, run_dir: &Path) {
        let _op_guard = self.op_lock.lock().await;
        let maybe_ticket = take_core_handoff_ticket(run_dir);
        let mut guard = self.state.lock().await;
        guard.detach_on_drop = false;

        match maybe_ticket {
            Some(ticket) if ticket.mode == CoreHandoffMode::Service => {
                if let Some(token) = ticket.service_handoff_token {
                    let secret = guard.controller_secret.clone();
                    let working_dir = ticket.working_dir.clone();
                    drop(guard);
                    let _ = rpc_claim_handoff(&ClaimHandoffRpcParams {
                        handoff_token: token,
                        next_controller_secret: secret,
                        expected_working_dir: Some(working_dir),
                        watch_owner_pid: true,
                    })
                    .await;
                }
            }
            _ => {
                let _ = self.core_job_guard.rearm_kill_on_close();
            }
        }
    }

    /// Seamlessly adopt a live Mihomo core handed off by the outgoing desktop shell (supporting
    /// both `CoreHandoffMode::Service` and `CoreHandoffMode::Local`), verifying controller
    /// liveness, re-arming zero-orphan protection, and returning `(CoreRuntimeStatus, secret)`.
    pub async fn adopt_from_handoff(
        &self,
        ticket: CoreHandoffTicket,
        next_secret_for_service: Option<String>,
    ) -> CatResult<(CoreRuntimeStatus, String)> {
        let _op_guard = self.op_lock.lock().await;

        let now_ms = current_unix_ms_u64();
        if now_ms > ticket.expires_at_ms.saturating_add(5_000) {
            return Err(CatError::Core(
                "zero-downtime handoff ticket has expired".into(),
            ));
        }

        let ctrl_host = normalize_loopback_controller_host(&ticket.controller_host)
            .ok_or_else(|| {
                CatError::Security("handoff ticket controller_host is not loopback".into())
            })?
            .to_string();

        let (managed_proc, effective_secret, effective_ctrl_port, proc_start_ts, is_service) =
            match ticket.mode {
                CoreHandoffMode::Service => {
                    let token = ticket.service_handoff_token.clone().ok_or_else(|| {
                        CatError::Validation(
                            "service handoff ticket is missing service_handoff_token".into(),
                        )
                    })?;
                    let next_secret = next_secret_for_service
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty() && !s.chars().any(char::is_control))
                        .unwrap_or_else(generate_controller_secret);
                    let resp = rpc_claim_handoff(&ClaimHandoffRpcParams {
                        handoff_token: token,
                        next_controller_secret: next_secret.clone(),
                        expected_working_dir: Some(ticket.working_dir.clone()),
                        watch_owner_pid: true,
                    })
                    .await?;
                    if !resp.ok || !resp.is_running() || resp.pid != Some(ticket.pid) {
                        let detail = format_helper_rpc_error_detail(
                            resp.code.as_deref(),
                            resp.error.as_deref(),
                        );
                        return Err(CatError::Core(format!(
                            "failed to claim service core handoff: {detail}"
                        )));
                    }
                    let port = resp.controller_port.unwrap_or(ticket.controller_port);
                    let start_ts = resp
                        .process_start_time_unix
                        .or(ticket.process_start_time_unix);
                    (
                        ManagedCoreProcess::Service {
                            pid: ticket.pid,
                            process_start_time_unix: start_ts,
                            working_dir: ticket.working_dir.clone(),
                            config_path: ticket.config_path.clone(),
                        },
                        next_secret,
                        port,
                        start_ts,
                        true,
                    )
                }
                CoreHandoffMode::Local => {
                    if !is_runtime_controller_meta_pid_live(
                        ticket.pid,
                        ticket.process_start_time_unix,
                    ) {
                        return Err(CatError::Core(format!(
                            "local handed-off Mihomo pid={} is no longer alive or identity mismatch",
                            ticket.pid
                        )));
                    }
                    let secret = ticket
                        .controller_secret
                        .clone()
                        .and_then(|s| sanitize_runtime_secret(&s))
                        .ok_or_else(|| {
                            CatError::Validation(
                                "local handoff ticket is missing controller_secret".into(),
                            )
                        })?;

                    // Probe `/version` before mutating local state so we never adopt an unresponsive
                    // or mismatched process.
                    let base_url = format_http_base_url(&ctrl_host, ticket.controller_port);
                    let ver_resp = self
                        .http
                        .get(format!("{base_url}/version"))
                        .bearer_auth(&secret)
                        .timeout(Duration::from_millis(1200))
                        .send()
                        .await?;
                    if !ver_resp.status().is_success() {
                        return Err(CatError::Core(format!(
                            "handed-off local controller /version returned HTTP {}",
                            ver_resp.status().as_u16()
                        )));
                    }

                    if let Err(err) = self.core_job_guard.adopt_pid(ticket.pid) {
                        tracing::warn!(
                            pid = ticket.pid,
                            error = %err,
                            "CoreJobGuard::adopt_pid fell back to explicit AdoptedLocal tracking"
                        );
                    }
                    (
                        ManagedCoreProcess::AdoptedLocal {
                            pid: ticket.pid,
                            process_start_time_unix: ticket.process_start_time_unix,
                            working_dir: ticket.working_dir.clone(),
                        },
                        secret,
                        ticket.controller_port,
                        ticket.process_start_time_unix,
                        false,
                    )
                }
            };

        let now_utc = Utc::now();
        let now_instant = Instant::now();
        {
            let mut guard = self.state.lock().await;
            guard.managed_process = Some(managed_proc);
            guard.pid = Some(ticket.pid);
            guard.process_start_time_unix = proc_start_ts;
            guard.binary_path = ticket.binary_path.clone();
            guard.config_path = Some(ticket.config_path.clone());
            guard.working_dir = Some(ticket.working_dir.clone());
            guard.bind_host = ticket.bind_host.clone();
            guard.mixed_port = ticket.mixed_port;
            guard.controller_host = ctrl_host.clone();
            guard.controller_port = effective_ctrl_port;
            guard.dns_listen_port = ticket.dns_listen_port;
            guard.controller_secret = effective_secret.clone();
            guard.proxy_mode = ticket.proxy_mode.clone();
            guard.started_at = Some(now_utc);
            guard.started_instant = Some(now_instant);
            guard.rule_count = ticket.rule_count;
            guard.node_count = ticket.node_count;
            guard.shifted_ports.clear();
            guard.active_selections = ticket.active_selections.clone();
            guard.last_reload_at = Some(now_utc.to_rfc3339());
            guard.last_reload_level = Some(ReloadLevel::L1Rest);
            guard.last_error = None;
            guard.external_endpoint_configured = false;
            guard.external_managed_by_service = false;
            guard.detach_on_drop = false;
            guard.tun_active_in_core = ticket.tun_active_in_core;
            guard.last_unexpected_exit = None;
        }
        self.managed_service_process_flag
            .store(is_service, Ordering::Release);
        self.external_service_managed_flag
            .store(false, Ordering::Release);

        // Verify live version & TUN state over the adopted controller endpoint.
        let version = tokio::time::timeout(Duration::from_millis(1200), self.fetch_version())
            .await
            .map_err(|_| CatError::Core("adopted core /version timed out".into()))??;
        let live_cfg = tokio::time::timeout(Duration::from_millis(1000), self.fetch_configs())
            .await
            .ok()
            .and_then(Result::ok);
        let tun_active_in_core = live_cfg
            .as_ref()
            .map(|c| c.tun_enable)
            .unwrap_or(ticket.tun_active_in_core);

        {
            let mut guard = self.state.lock().await;
            guard.version = Some(version);
            guard.tun_active_in_core = tun_active_in_core;
            if let Some(ref c) = live_cfg {
                if c.mixed_port > 0 {
                    guard.mixed_port = c.mixed_port;
                }
            }
        }

        write_runtime_controller_meta_detailed(
            &ticket.working_dir,
            &ctrl_host,
            effective_ctrl_port,
            &effective_secret,
            Some(ticket.pid),
            Some(ticket.mixed_port),
            Some(ticket.dns_listen_port),
            ticket.binary_path.as_deref(),
            proc_start_ts,
            is_service,
        );

        Ok((self.runtime_status().await, effective_secret))
    }

    /// Build a thread-safe runtime status snapshot.
    pub async fn runtime_status(&self) -> CoreRuntimeStatus {
        let maybe_service_check = {
            let mut guard = self.state.lock().await;
            match guard.managed_process.as_mut() {
                Some(ManagedCoreProcess::Local(child)) => match child.try_wait() {
                    Ok(None) => None,
                    wait_res => {
                        let exit_status = match wait_res {
                            Ok(Some(st)) => Some(st.to_string()),
                            Err(err) => Some(format!("try_wait error: {err}")),
                            Ok(None) => None,
                        };
                        let dead_pid = guard.pid;
                        let stale_dir = guard.working_dir.clone();
                        let stderr_tail = capture_unexpected_local_stderr(
                            stale_dir.as_deref(),
                            &guard.local_output_ring,
                        );
                        guard.last_unexpected_exit = Some(CoreCrashEvidence {
                            pid: dead_pid,
                            mode: "桌面直启模式",
                            exit_status,
                            stderr_tail,
                        });
                        guard.managed_process = None;
                        guard.pid = None;
                        guard.process_start_time_unix = None;
                        guard.started_instant = None;
                        guard.tun_active_in_core = false;
                        guard.local_output_ring = None;
                        if let Some(dir) = stale_dir {
                            drop(guard);
                            remove_runtime_controller_meta(&dir);
                        }
                        None
                    }
                },
                Some(ManagedCoreProcess::AdoptedLocal {
                    pid,
                    process_start_time_unix,
                    working_dir,
                }) => {
                    if !is_runtime_controller_meta_pid_live(*pid, *process_start_time_unix) {
                        let dead_pid = *pid;
                        let dead_dir = working_dir.clone();
                        let stderr_tail = capture_unexpected_local_stderr(
                            Some(&dead_dir),
                            &guard.local_output_ring,
                        );
                        guard.last_unexpected_exit = Some(CoreCrashEvidence {
                            pid: Some(dead_pid),
                            mode: "热切接管直启模式",
                            exit_status: None,
                            stderr_tail,
                        });
                        guard.managed_process = None;
                        guard.pid = None;
                        guard.process_start_time_unix = None;
                        guard.started_instant = None;
                        guard.tun_active_in_core = false;
                        guard.local_output_ring = None;
                        self.core_job_guard.unregister_pid(dead_pid);
                        drop(guard);
                        remove_runtime_controller_meta_if_pid_matches(&dead_dir, dead_pid);
                    }
                    None
                }
                Some(ManagedCoreProcess::Service {
                    pid, working_dir, ..
                }) => Some(ServiceProbeSnapshot {
                    pid: *pid,
                    working_dir: working_dir.clone(),
                    controller_host: guard.controller_host.clone(),
                    controller_port: guard.controller_port,
                    controller_secret: guard.controller_secret.clone(),
                    cached_version: guard.version.clone(),
                }),
                None => None,
            }
        };

        if let Some(svc) = maybe_service_check {
            let rpc_res = rpc_status(SERVICE_LIVENESS_RPC_TIMEOUT).await;
            let outcome = self
                .evaluate_service_liveness_result(&svc, rpc_res, SERVICE_LOOPBACK_LIVENESS_TIMEOUT)
                .await;
            if outcome == ServiceLivenessOutcome::UnconfirmedDead {
                let guard = self.state.lock().await;
                return build_runtime_status_from_state(&guard, false);
            }
        }

        let guard = self.state.lock().await;
        build_runtime_status_from_state(&guard, true)
    }

    /// Hot-reload Mihomo from `config_path` (via `ReloadCore` RPC when service-managed, or
    /// `PUT /configs?force=true` when local), then immediately replay every `select` group choice
    /// in `active_selections` via `PUT /proxies/{group}` so `store-selected: false` never resets
    /// user or arbiter selections.
    pub async fn put_configs_force_reload(
        &self,
        config_path: &Path,
        active_selections: &BTreeMap<String, String>,
    ) -> CatResult<usize> {
        self.reload_config_with_secret(config_path, active_selections, None)
            .await
    }

    /// Hot-reload Mihomo from `config_path` while optionally rotating the active controller secret
    /// once the reload succeeds, so subsequent group selection replay and REST calls never
    /// desynchronize with HTTP 401.
    ///
    /// When the core is managed by `CatCloudHelperService`, routes through the authenticated
    /// `ReloadCore` Named Pipe RPC (re-running YAML AST sanitization and atomically rotating the
    /// filtered HTTP proxy secret) instead of `PUT /configs?force=true` (which the proxy blocks
    /// with HTTP 403).
    pub async fn reload_config_with_secret(
        &self,
        config_path: &Path,
        active_selections: &BTreeMap<String, String>,
        next_controller_secret: Option<&str>,
    ) -> CatResult<usize> {
        let _op_guard = self.op_lock.lock().await;

        let (
            base_url,
            current_secret,
            fallback_selections,
            is_service_managed,
            working_dir_opt,
            expected_pid,
            local_output_ring,
        ) = {
            let guard = self.state.lock().await;
            let svc_managed = matches!(
                guard.managed_process,
                Some(ManagedCoreProcess::Service { .. })
            ) || guard.external_managed_by_service;
            let work_dir = match &guard.managed_process {
                Some(ManagedCoreProcess::Service { working_dir, .. }) => Some(working_dir.clone()),
                _ => guard.working_dir.clone(),
            };
            let svc_pid = match &guard.managed_process {
                Some(ManagedCoreProcess::Service { pid, .. }) => Some(*pid),
                _ => guard.pid,
            };
            (
                format_http_base_url(&guard.controller_host, guard.controller_port),
                guard.controller_secret.clone(),
                guard.active_selections.clone(),
                svc_managed,
                work_dir,
                svc_pid,
                guard.local_output_ring.clone(),
            )
        };

        let canonical_path =
            std::fs::canonicalize(config_path).unwrap_or_else(|_| config_path.to_path_buf());
        let clean_next_secret = next_controller_secret
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let expected_tun_enabled = config_path.is_file() && read_yaml_tun_enabled_flag(config_path);

        // Snapshot baseline `Start TUN listening error` count BEFORE issuing reload so the
        // post-reload TUN poll only short-circuits on *newly emitted* errors (the helper service
        // preserves `stderr_ring` across `ReloadCore`).
        let baseline_tun_error_count = if expected_tun_enabled {
            if is_service_managed {
                rpc_get_stderr_tail()
                    .await
                    .ok()
                    .and_then(|r| r.stderr_tail)
                    .map(|raw| count_tun_listening_errors(&raw))
                    .unwrap_or(0)
            } else if let Some(ref ring) = local_output_ring {
                let raw = ring
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .snapshot_utf8();
                count_tun_listening_errors(&raw)
            } else {
                0
            }
        } else {
            0
        };
        let reload_stderr_log_path = working_dir_opt
            .as_deref()
            .or_else(|| canonical_path.parent())
            .map(|dir| dir.join(MIHOMO_STDERR_LOG_FILENAME));

        if is_service_managed {
            let work_dir = working_dir_opt
                .or_else(|| canonical_path.parent().map(Path::to_path_buf))
                .ok_or_else(|| {
                    CatError::Core("cannot resolve working directory for service ReloadCore".into())
                })?;
            let reload_stderr_path = work_dir.join("mihomo-stderr.log");
            let resp = match rpc_reload_core(&ReloadCoreRpcParams {
                working_dir: work_dir,
                config_path: canonical_path.clone(),
                next_controller_secret: clean_next_secret.map(str::to_string),
                expected_pid,
            })
            .await
            {
                Ok(r) => r,
                Err(e) => {
                    let tail = fetch_and_persist_service_stderr_tail(&reload_stderr_path).await;
                    let suffix = if tail.is_empty() {
                        String::new()
                    } else {
                        format!("；核心输出：{tail}")
                    };
                    return Err(CatError::Core(format!(
                        "通过后台提权服务热重载核心配置失败：{e}{suffix}"
                    )));
                }
            };
            if !resp.ok {
                let err_detail = format_helper_rpc_error_detail(
                    resp.code.as_deref(),
                    resp.error.as_deref(),
                );
                let tail_suffix = resp
                    .stderr_tail
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|raw| {
                        let _ = std::fs::write(&reload_stderr_path, raw.as_bytes());
                        let compact = compact_stderr_text(raw, MAX_STARTUP_STDERR_TAIL_BYTES);
                        if compact.is_empty() {
                            String::new()
                        } else {
                            format!("；核心输出：{compact}")
                        }
                    })
                    .unwrap_or_default();
                return Err(CatError::Core(format!(
                    "后台提权服务拒绝核心配置热重载：{err_detail}{tail_suffix}"
                )));
            }
        } else {
            let path_str = strip_windows_verbatim(&canonical_path);
            let url = format!("{base_url}/configs?force=true");
            let resp = self
                .http
                .put(&url)
                .bearer_auth(&current_secret)
                .json(&serde_json::json!({ "path": path_str }))
                .send()
                .await?;

            let status = resp.status();
            if !status.is_success() {
                let body = resp.text().await.unwrap_or_default();
                return Err(CatError::Core(format!(
                    "PUT /configs?force=true failed with HTTP {}: {}",
                    status.as_u16(),
                    body.trim()
                )));
            }
        }

        // Core has already applied the new config; immediately adopt the rotated secret
        // (when provided) before replaying group selections or serving further controller calls.
        let effective_secret = clean_next_secret
            .unwrap_or(current_secret.as_str())
            .to_string();
        if effective_secret != current_secret {
            let meta_refresh = {
                let mut guard = self.state.lock().await;
                guard.controller_secret = effective_secret.clone();
                let should_update_meta =
                    guard.managed_process.is_some() || guard.external_managed_by_service;
                if should_update_meta {
                    guard.working_dir.clone().map(|dir| {
                        let start_ts = match &guard.managed_process {
                            Some(ManagedCoreProcess::Service {
                                process_start_time_unix,
                                ..
                            }) => *process_start_time_unix,
                            _ => guard.process_start_time_unix,
                        };
                        let is_external_only =
                            guard.managed_process.is_none() && guard.external_managed_by_service;
                        (
                            dir,
                            guard.controller_host.clone(),
                            guard.controller_port,
                            guard.pid,
                            guard.mixed_port,
                            guard.dns_listen_port,
                            guard.binary_path.clone(),
                            start_ts,
                            is_service_managed,
                            is_external_only,
                        )
                    })
                } else {
                    None
                }
            };
            if let Some((
                dir,
                host,
                port,
                pid,
                mut mixed_port_opt,
                mut dns_port_opt,
                mut bin_path,
                start_ts,
                managed_by_service,
                is_external_only,
            )) = meta_refresh
            {
                let mut preserved_mixed: Option<u16> = Some(mixed_port_opt);
                let mut preserved_dns: Option<u16> = Some(dns_port_opt);
                if is_external_only {
                    // External service-attached CLI adapters do not track locally allocated ports;
                    // preserve existing metadata fields instead of clobbering them with defaults.
                    if let Ok(raw) =
                        std::fs::read_to_string(dir.join(RUNTIME_CONTROLLER_META_FILENAME))
                    {
                        if let Ok(prev_meta) = serde_json::from_str::<RuntimeControllerMeta>(&raw) {
                            preserved_mixed = prev_meta.mixed_port;
                            preserved_dns = prev_meta.dns_port;
                            if bin_path.is_none() {
                                bin_path = prev_meta.binary_path.map(PathBuf::from);
                            }
                            if let Some(mp) = preserved_mixed {
                                mixed_port_opt = mp;
                            }
                            if let Some(dp) = preserved_dns {
                                dns_port_opt = dp;
                            }
                        }
                    }
                    let _ = (mixed_port_opt, dns_port_opt);
                }
                write_runtime_controller_meta_detailed(
                    &dir,
                    &host,
                    port,
                    &effective_secret,
                    pid,
                    preserved_mixed,
                    preserved_dns,
                    bin_path.as_deref(),
                    start_ts,
                    managed_by_service,
                );
            }
        }

        let selections_to_replay = if active_selections.is_empty() {
            &fallback_selections
        } else {
            active_selections
        };

        let mut replayed = 0usize;
        let mut replay_errors: Vec<String> = Vec::new();
        for (group, proxy) in selections_to_replay {
            match self
                .send_select_group_proxy(&base_url, &effective_secret, group, proxy)
                .await
            {
                Ok(()) => replayed += 1,
                Err(e) => replay_errors.push(format!("{group}->{proxy}: {e}")),
            }
        }

        let (live_tun_active, tun_activation_error) = if expected_tun_enabled {
            self.poll_live_tun_activation(
                &base_url,
                &effective_secret,
                expected_tun_enabled,
                is_service_managed,
                local_output_ring.as_ref(),
                baseline_tun_error_count,
                reload_stderr_log_path.as_deref(),
            )
            .await
        } else {
            (false, None)
        };

        {
            let mut guard = self.state.lock().await;
            guard.config_path = Some(config_path.to_path_buf());
            if let Some(ManagedCoreProcess::Service {
                config_path: svc_cfg,
                ..
            }) = guard.managed_process.as_mut()
            {
                *svc_cfg = config_path.to_path_buf();
            }
            guard.controller_secret = effective_secret;
            guard.tun_active_in_core = live_tun_active;
            guard.last_reload_at = Some(Utc::now().to_rfc3339());
            guard.last_reload_level = Some(ReloadLevel::L2HotReload);
            if !active_selections.is_empty() {
                guard.active_selections = active_selections.clone();
            }
            if let Some(tun_err) = tun_activation_error {
                guard.last_error = Some(tun_err);
            } else if replay_errors.is_empty() {
                guard.last_error = None;
            } else {
                guard.last_error = Some(format!(
                    "partial group selection replay warnings: {}",
                    replay_errors.join("; ")
                ));
            }
        }

        Ok(replayed)
    }

    /// Update the active routing mode (`rule` / `global` / `direct`) via `PATCH /configs` (L1 REST).
    pub async fn patch_proxy_mode(&self, mode: ProxyMode) -> CatResult<()> {
        let _op_guard = self.op_lock.lock().await;

        let (base_url, secret) = self.controller_endpoint().await;
        let url = format!("{base_url}/configs");
        let resp = self
            .http
            .patch(&url)
            .bearer_auth(&secret)
            .json(&serde_json::json!({ "mode": mode.as_str() }))
            .send()
            .await?;

        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(CatError::Core(format!(
                "PATCH /configs(mode={}) failed with HTTP {}: {}",
                mode.as_str(),
                status.as_u16(),
                body.trim()
            )));
        }

        let mut guard = self.state.lock().await;
        guard.proxy_mode = mode;
        guard.last_reload_at = Some(Utc::now().to_rfc3339());
        guard.last_reload_level = Some(ReloadLevel::L1Rest);
        guard.last_error = None;
        Ok(())
    }

    /// Switch a `select` proxy group to `proxy_name` via `PUT /proxies/{group}` and record the choice.
    pub async fn select_group_proxy(&self, group_name: &str, proxy_name: &str) -> CatResult<()> {
        let _op_guard = self.op_lock.lock().await;

        let (base_url, secret) = self.controller_endpoint().await;
        self.send_select_group_proxy(&base_url, &secret, group_name, proxy_name)
            .await?;

        let mut guard = self.state.lock().await;
        guard
            .active_selections
            .insert(group_name.to_string(), proxy_name.to_string());
        guard.last_reload_at = Some(Utc::now().to_rfc3339());
        guard.last_reload_level = Some(ReloadLevel::L1Rest);
        Ok(())
    }

    /// Query the live Mihomo controller for the currently selected outbound (`now`) of a proxy
    /// group (`GET /proxies/{group}`). Returns `Ok(None)` if the group does not report a `now`
    /// field or is absent.
    pub async fn get_group_selected_proxy(&self, group_name: &str) -> CatResult<Option<String>> {
        let trimmed_group = group_name.trim();
        if trimmed_group.is_empty() || matches!(trimmed_group, "." | "..") {
            return Ok(None);
        }
        let (base_url, secret) = self.controller_endpoint().await;
        let encoded_group = percent_encode_path_segment(trimmed_group);
        let url = format!("{base_url}/proxies/{encoded_group}");
        let mut req = self.http.get(&url).timeout(Duration::from_secs(3));
        if !secret.is_empty() {
            req = req.bearer_auth(&secret);
        }
        let resp = req.send().await?;
        if matches!(
            resp.status(),
            reqwest::StatusCode::NOT_FOUND | reqwest::StatusCode::NO_CONTENT
        ) {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(CatError::Core(format!(
                "GET /proxies/{trimmed_group} failed with HTTP {}",
                resp.status().as_u16()
            )));
        }
        let body: serde_json::Value = resp.json().await?;
        Ok(body
            .get("now")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string))
    }

    /// List all currently active connections from `GET /connections`.
    pub async fn list_connections(&self) -> CatResult<ConnectionsSnapshot> {
        let (base_url, secret) = self.controller_endpoint().await;
        let url = format!("{base_url}/connections");
        let resp = self.http.get(&url).bearer_auth(&secret).send().await?;

        let status = resp.status();
        if !status.is_success() {
            if matches!(status.as_u16(), 401 | 403) {
                return Err(CatError::Core(format!(
                    "GET /connections failed with HTTP {}: Unauthorized",
                    status.as_u16()
                )));
            }
            let body = resp.text().await.unwrap_or_default();
            let capped: String = body.trim().chars().take(512).collect();
            return Err(CatError::Core(format!(
                "GET /connections failed with HTTP {}: {}",
                status.as_u16(),
                capped
            )));
        }

        let raw: RawConnectionsResponse = resp.json().await?;
        Ok(raw.into_snapshot())
    }

    /// Close a single active connection by ID via `DELETE /connections/{id}` with a bounded timeout.
    pub async fn close_connection_with_timeout(
        &self,
        id: &str,
        timeout: Duration,
    ) -> CatResult<()> {
        let (base_url, secret) = self.controller_endpoint().await;
        let encoded_id = percent_encode_path_segment(id);
        let url = format!("{base_url}/connections/{encoded_id}");
        let resp = self
            .http
            .delete(&url)
            .bearer_auth(&secret)
            .timeout(timeout)
            .send()
            .await?;

        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        if status.as_u16() == 404 {
            return Err(CatError::NotFound(format!("connection `{id}` already closed")));
        }
        let body = resp.text().await.unwrap_or_default();
        Err(CatError::Core(format!(
            "DELETE /connections/{id} failed with HTTP {}: {}",
            status.as_u16(),
            body.trim()
        )))
    }

    /// Close a single active connection by ID via `DELETE /connections/{id}`.
    pub async fn close_connection(&self, id: &str) -> CatResult<()> {
        self.close_connection_with_timeout(id, Duration::from_secs(3))
            .await
    }

    /// Close all active connections via `DELETE /connections`.
    pub async fn close_all_connections(&self) -> CatResult<()> {
        let (base_url, secret) = self.controller_endpoint().await;
        let url = format!("{base_url}/connections");
        let resp = self.http.delete(&url).bearer_auth(&secret).send().await?;

        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        let body = resp.text().await.unwrap_or_default();
        Err(CatError::Core(format!(
            "DELETE /connections failed with HTTP {}: {}",
            status.as_u16(),
            body.trim()
        )))
    }

    /// Gracefully disable TUN mode via `PATCH /configs` (`{"tun":{"enable":false}}`) when the
    /// controller is live, then pause 250ms so Mihomo can cleanly tear down Wintun and system routes.
    pub async fn disable_tun_gracefully(&self) -> CatResult<()> {
        if !self.has_live_controller().await {
            return Ok(());
        }

        let (base_url, secret) = self.controller_endpoint().await;
        let url = format!("{base_url}/configs");
        let resp = self
            .http
            .patch(&url)
            .bearer_auth(&secret)
            .timeout(Duration::from_millis(1200))
            .json(&serde_json::json!({ "tun": { "enable": false } }))
            .send()
            .await?;

        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(CatError::Core(format!(
                "PATCH /configs(tun.enable=false) failed with HTTP {}: {}",
                status.as_u16(),
                body.trim()
            )));
        }

        tokio::time::sleep(Duration::from_millis(250)).await;
        Ok(())
    }

    /// Close only active connections matching the specified group and/or node chain
    /// without disrupting unrelated groups.
    ///
    /// Executes bounded parallel `DELETE /connections/{id}` requests (up to 8 in-flight, 2.5s
    /// timeout each) and tolerates individual stalled/errored connections so one failing close
    /// never aborts teardown of the remaining lingering sessions.
    pub async fn close_connections_for_group_or_node(
        &self,
        group_name: Option<&str>,
        node_name: Option<&str>,
    ) -> CatResult<usize> {
        let snapshot = self.list_connections().await?;
        let target_ids: Vec<String> = snapshot
            .connections
            .into_iter()
            .filter(|conn| conn.matches_group_or_node(group_name, node_name))
            .map(|conn| conn.id)
            .collect();
        if target_ids.is_empty() {
            return Ok(0);
        }
        self.close_connection_ids_best_effort(&target_ids).await
    }

    /// Close all active connections inside `group_name` whose chain does NOT route through
    /// `keep_node_name` (excluding internal `Inner` pre-acceleration tunnels).
    ///
    /// Performs a brief 80ms follow-up sweep after the initial close pass so in-flight HTTP/2 or
    /// gRPC streams that were mid-handshake during `PUT /proxies/:group` cannot linger on the old
    /// faulty exit node.
    pub async fn close_stale_group_connections_except(
        &self,
        group_name: &str,
        keep_node_name: &str,
    ) -> CatResult<usize> {
        let trimmed_group = group_name.trim();
        let trimmed_keep = keep_node_name.trim();
        if trimmed_group.is_empty() {
            return Ok(0);
        }
        let snapshot = self.list_connections().await?;
        let target_ids =
            select_stale_group_connection_ids(&snapshot.connections, trimmed_group, trimmed_keep);
        let mut total_closed = if target_ids.is_empty() {
            0
        } else {
            self.close_connection_ids_best_effort(&target_ids).await?
        };

        // Short follow-up sweep catches connections that finished opening on the previous exit
        // right as the selector changed, without noticeably delaying UI switches.
        tokio::time::sleep(Duration::from_millis(80)).await;
        if let Ok(follow_snap) = self.list_connections().await {
            let follow_ids = select_stale_group_connection_ids(
                &follow_snap.connections,
                trimmed_group,
                trimmed_keep,
            );
            if !follow_ids.is_empty() {
                if let Ok(extra) = self.close_connection_ids_best_effort(&follow_ids).await {
                    total_closed = total_closed.saturating_add(extra);
                }
            }
        }
        Ok(total_closed)
    }

    /// Close lingering `Inner` pre-acceleration tunnels targeting a specific old exit endpoint
    /// (`server:port`), strictly excluding `DIRECT`/`REJECT` tunnels so DoH and other healthy
    /// relays/nodes are untouched.
    pub async fn close_orphan_inner_connections_for_endpoint(
        &self,
        server: &str,
        port: u16,
    ) -> CatResult<usize> {
        let trimmed_server = server.trim();
        if trimmed_server.is_empty() || port == 0 {
            return Ok(0);
        }
        let snapshot = self.list_connections().await?;
        let target_ids = select_orphan_inner_connection_ids_for_endpoint(
            &snapshot.connections,
            trimmed_server,
            port,
        );
        if target_ids.is_empty() {
            return Ok(0);
        }
        self.close_connection_ids_best_effort(&target_ids).await
    }

    async fn close_connection_ids_best_effort(&self, ids: &[String]) -> CatResult<usize> {
        let (base_url, secret) = self.controller_endpoint().await;
        let http = self.http.clone();
        let mut closed = 0usize;
        let mut failed = 0usize;
        let mut last_err: Option<CatError> = None;

        for chunk in ids.chunks(8) {
            let mut set = tokio::task::JoinSet::new();
            for id in chunk {
                let id_owned = id.clone();
                let url = format!(
                    "{base_url}/connections/{}",
                    percent_encode_path_segment(&id_owned)
                );
                let client = http.clone();
                let auth = secret.clone();
                set.spawn(async move {
                    let res = client
                        .delete(&url)
                        .bearer_auth(&auth)
                        .timeout(Duration::from_millis(2500))
                        .send()
                        .await;
                    let outcome = match res {
                        Ok(resp) => {
                            let status = resp.status();
                            if status.is_success() {
                                Ok(())
                            } else if status.as_u16() == 404 {
                                Err(CatError::NotFound(format!(
                                    "connection `{id_owned}` already closed"
                                )))
                            } else {
                                let body = resp.text().await.unwrap_or_default();
                                Err(CatError::Core(format!(
                                    "DELETE /connections/{id_owned} failed with HTTP {}: {}",
                                    status.as_u16(),
                                    body.trim()
                                )))
                            }
                        }
                        Err(err) => Err(CatError::from(err)),
                    };
                    (id_owned, outcome)
                });
            }

            while let Some(joined) = set.join_next().await {
                match joined {
                    Ok((_, Ok(()))) => closed += 1,
                    Ok((_, Err(CatError::NotFound(_)))) => {}
                    Ok((id, Err(err))) => {
                        failed += 1;
                        tracing::warn!(
                            "failed to close stale Mihomo connection `{id}` during switch teardown: {err}"
                        );
                        last_err = Some(err);
                    }
                    Err(join_err) => {
                        failed += 1;
                        last_err = Some(CatError::Core(format!(
                            "connection teardown task join error: {join_err}"
                        )));
                    }
                }
            }
        }

        if closed == 0 && failed > 0 {
            if let Some(err) = last_err {
                return Err(err);
            }
        }
        Ok(closed)
    }
}

fn select_stale_group_connection_ids(
    conns: &[ActiveConnection],
    trimmed_group: &str,
    trimmed_keep: &str,
) -> Vec<String> {
    conns
        .iter()
        .filter(|conn| {
            !conn.conn_type.eq_ignore_ascii_case("Inner")
                && conn.chains.iter().any(|c| c == trimmed_group)
                && (trimmed_keep.is_empty() || !conn.chains.iter().any(|c| c == trimmed_keep))
        })
        .map(|conn| conn.id.clone())
        .collect()
}

fn normalize_endpoint_host(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn select_orphan_inner_connection_ids_for_endpoint(
    conns: &[ActiveConnection],
    trimmed_server: &str,
    port: u16,
) -> Vec<String> {
    let target_host = normalize_endpoint_host(trimmed_server);
    if target_host.is_empty() {
        return Vec::new();
    }
    let port_str = port.to_string();
    conns
        .iter()
        .filter(|conn| {
            conn.conn_type.eq_ignore_ascii_case("Inner")
                && !conn
                    .chains
                    .iter()
                    .any(|c| c.eq_ignore_ascii_case("DIRECT") || c.eq_ignore_ascii_case("REJECT"))
                && conn.destination_port.trim() == port_str
                && (normalize_endpoint_host(&conn.host) == target_host
                    || normalize_endpoint_host(&conn.destination_ip) == target_host)
        })
        .map(|conn| conn.id.clone())
        .collect()
}

impl MihomoAdapter {

    /// Trigger an immediate active delay check for `group_name` via `GET /group/{name}/delay`.
    pub async fn trigger_group_delay_check(
        &self,
        group_name: &str,
        probe_url: &str,
        timeout_ms: u64,
    ) -> CatResult<HashMap<String, u64>> {
        let (base_url, secret) = self.controller_endpoint().await;
        let encoded_group = percent_encode_path_segment(group_name);
        let endpoint = format!("{base_url}/group/{encoded_group}/delay");
        let mut parsed = Url::parse(&endpoint)
            .map_err(|e| CatError::Core(format!("invalid delay check URL `{endpoint}`: {e}")))?;
        parsed
            .query_pairs_mut()
            .append_pair("url", probe_url)
            .append_pair("timeout", &timeout_ms.to_string());

        let resp = self
            .http
            .get(parsed.as_str())
            .bearer_auth(&secret)
            .send()
            .await?;

        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(CatError::Core(format!(
                "GET /group/{group_name}/delay failed with HTTP {}: {}",
                status.as_u16(),
                body.trim()
            )));
        }

        let delays: HashMap<String, u64> = resp.json().await.unwrap_or_default();
        Ok(delays)
    }

    /// Query the running core version string via `GET /version`.
    pub async fn fetch_version(&self) -> CatResult<String> {
        self.fetch_version_with_timeout(Duration::from_secs(15)).await
    }

    /// Query the running core version string via `GET /version` with a bounded per-probe timeout
    /// (prevents Windows loopback SYN retries or stalled upstream accepts from starving startup polling).
    pub async fn fetch_version_with_timeout(&self, timeout: Duration) -> CatResult<String> {
        let (base_url, secret) = self.controller_endpoint().await;
        let url = format!("{base_url}/version");
        let resp = self
            .http
            .get(&url)
            .bearer_auth(&secret)
            .timeout(timeout)
            .send()
            .await?;

        let status = resp.status();
        if !status.is_success() {
            if matches!(status.as_u16(), 401 | 403) {
                return Err(CatError::Core(format!(
                    "GET /version failed with HTTP {}: Unauthorized",
                    status.as_u16()
                )));
            }
            let body = resp.text().await.unwrap_or_default();
            let capped: String = body.trim().chars().take(512).collect();
            return Err(CatError::Core(format!(
                "GET /version failed with HTTP {}: {}",
                status.as_u16(),
                capped
            )));
        }

        let payload: VersionResponse = resp.json().await?;
        Ok(payload.version)
    }

    /// Query the running core live runtime configuration via `GET /configs` (including live
    /// `tun.enable`, listening ports, `bind-address`, `allow-lan`, and `mode`).
    pub async fn fetch_configs(&self) -> CatResult<LiveCoreConfigSnapshot> {
        let (base_url, secret) = self.controller_endpoint().await;
        let url = format!("{base_url}/configs");
        let resp = self.http.get(&url).bearer_auth(&secret).send().await?;

        let status = resp.status();
        if !status.is_success() {
            if matches!(status.as_u16(), 401 | 403) {
                return Err(CatError::Core(format!(
                    "GET /configs failed with HTTP {}: Unauthorized",
                    status.as_u16()
                )));
            }
            let body = resp.text().await.unwrap_or_default();
            let capped: String = body.trim().chars().take(512).collect();
            return Err(CatError::Core(format!(
                "GET /configs failed with HTTP {}: {}",
                status.as_u16(),
                capped
            )));
        }

        let raw: RawConfigsResponse = resp.json().await?;
        Ok(LiveCoreConfigSnapshot {
            tun_enable: raw.tun.map(|t| t.enable).unwrap_or(false),
            mixed_port: raw.mixed_port,
            port: raw.port,
            socks_port: raw.socks_port,
            bind_address: raw.bind_address,
            allow_lan: raw.allow_lan,
            mode: raw.mode,
        })
    }

    async fn controller_endpoint(&self) -> (String, String) {
        let guard = self.state.lock().await;
        (
            format_http_base_url(&guard.controller_host, guard.controller_port),
            guard.controller_secret.clone(),
        )
    }

    async fn send_select_group_proxy(
        &self,
        base_url: &str,
        secret: &str,
        group_name: &str,
        proxy_name: &str,
    ) -> CatResult<()> {
        let encoded_group = percent_encode_path_segment(group_name);
        let url = format!("{base_url}/proxies/{encoded_group}");
        let resp = self
            .http
            .put(&url)
            .bearer_auth(secret)
            .json(&serde_json::json!({ "name": proxy_name }))
            .send()
            .await?;

        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(CatError::Core(format!(
                "PUT /proxies/{group_name}({proxy_name}) failed with HTTP {}: {}",
                status.as_u16(),
                body.trim()
            )));
        }
        Ok(())
    }
}

impl CoreAdapter for MihomoAdapter {
    fn kind(&self) -> CoreKind {
        CoreKind::Mihomo
    }

    fn start(&self, req: CoreStartRequest) -> BoxFuture<'_, CatResult<CoreRuntimeStatus>> {
        Box::pin(async move { self.start_with_request(req).await })
    }

    fn stop(&self) -> BoxFuture<'_, CatResult<()>> {
        Box::pin(async move { self.stop_process().await })
    }

    fn status(&self) -> BoxFuture<'_, CoreRuntimeStatus> {
        Box::pin(async move { self.runtime_status().await })
    }

    fn reload_config<'a>(
        &'a self,
        config_path: &'a Path,
        active_selections: &'a BTreeMap<String, String>,
    ) -> BoxFuture<'a, CatResult<usize>> {
        Box::pin(async move {
            self.put_configs_force_reload(config_path, active_selections)
                .await
        })
    }

    fn set_proxy_mode(&self, mode: ProxyMode) -> BoxFuture<'_, CatResult<()>> {
        Box::pin(async move { self.patch_proxy_mode(mode).await })
    }

    fn select_group_proxy<'a>(
        &'a self,
        group_name: &'a str,
        proxy_name: &'a str,
    ) -> BoxFuture<'a, CatResult<()>> {
        Box::pin(async move { self.select_group_proxy(group_name, proxy_name).await })
    }

    fn list_connections(&self) -> BoxFuture<'_, CatResult<ConnectionsSnapshot>> {
        Box::pin(async move { self.list_connections().await })
    }

    fn close_connection<'a>(&'a self, id: &'a str) -> BoxFuture<'a, CatResult<()>> {
        Box::pin(async move { self.close_connection(id).await })
    }

    fn close_connections_for_group_or_node<'a>(
        &'a self,
        group_name: Option<&'a str>,
        node_name: Option<&'a str>,
    ) -> BoxFuture<'a, CatResult<usize>> {
        Box::pin(async move {
            self.close_connections_for_group_or_node(group_name, node_name)
                .await
        })
    }

    fn trigger_group_delay_check<'a>(
        &'a self,
        group_name: &'a str,
        url: &'a str,
        timeout_ms: u64,
    ) -> BoxFuture<'a, CatResult<HashMap<String, u64>>> {
        Box::pin(async move {
            self.trigger_group_delay_check(group_name, url, timeout_ms)
                .await
        })
    }

    fn fetch_version(&self) -> BoxFuture<'_, CatResult<String>> {
        Box::pin(async move { self.fetch_version().await })
    }

    fn verify_config_file<'a>(
        &'a self,
        binary_path: &'a Path,
        working_dir: &'a Path,
        config_path: &'a Path,
    ) -> BoxFuture<'a, CatResult<()>> {
        Box::pin(async move {
            verify_config_with_binary(binary_path, working_dir, config_path, Duration::from_secs(8))
                .await
        })
    }
}

/// Run `mihomo -t -d <working_dir> -f <config_path>` with a bounded timeout to pre-flight verify
/// a candidate YAML configuration before touching the active running core.
pub async fn verify_config_with_binary(
    binary_path: &Path,
    working_dir: &Path,
    config_path: &Path,
    timeout_dur: Duration,
) -> CatResult<()> {
    if !binary_path.is_file() {
        return Err(CatError::NotFound(format!(
            "cannot verify config: Mihomo binary missing at `{}`",
            binary_path.display()
        )));
    }
    if !config_path.is_file() {
        return Err(CatError::NotFound(format!(
            "cannot verify config: candidate YAML missing at `{}`",
            config_path.display()
        )));
    }

    let norm_bin = crate::paths::normalize_os_path(binary_path);
    crate::core_adapter::binary_resolver::ensure_unix_executable(&norm_bin);
    let norm_work = crate::paths::normalize_os_path(working_dir);
    let norm_cfg = crate::paths::normalize_os_path(config_path);

    let mut cmd = Command::new(&norm_bin);
    cmd.arg("-t")
        .arg("-d")
        .arg(&norm_work)
        .arg("-f")
        .arg(&norm_cfg)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    JobGuard::configure_tokio_command(&mut cmd);

    let mut child = cmd.spawn().map_err(|e| {
        CatError::Process(format!(
            "failed to spawn `{}` for `-t` verification: {e}",
            binary_path.display()
        ))
    })?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let outcome = {
        let run_fut = async {
            let stdout_fut = async move {
                match stdout_pipe {
                    Some(r) => read_bounded_output(r, MAX_VERIFY_OUTPUT_BYTES).await,
                    None => Ok((Vec::new(), false)),
                }
            };
            let stderr_fut = async move {
                match stderr_pipe {
                    Some(r) => read_bounded_output(r, MAX_VERIFY_OUTPUT_BYTES).await,
                    None => Ok((Vec::new(), false)),
                }
            };
            let (status_res, stdout_res, stderr_res) =
                tokio::join!(child.wait(), stdout_fut, stderr_fut);
            let status = status_res
                .map_err(|e| CatError::Process(format!("`mihomo -t` wait failed: {e}")))?;
            let (stdout_bytes, stdout_trunc) = stdout_res.unwrap_or_default();
            let (stderr_bytes, stderr_trunc) = stderr_res.unwrap_or_default();
            Ok::<_, CatError>((status, stdout_bytes, stdout_trunc, stderr_bytes, stderr_trunc))
        };
        tokio::time::timeout(timeout_dur, run_fut).await
    };

    let (status, stdout_bytes, stdout_trunc, stderr_bytes, stderr_trunc) = match outcome {
        Ok(res) => res?,
        Err(_) => {
            let _ = child.kill().await;
            let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
            return Err(CatError::Core(format!(
                "`mihomo -t` verification timed out after {:.1}s",
                timeout_dur.as_secs_f32()
            )));
        }
    };

    if status.success() {
        return Ok(());
    }

    let mut stderr = String::from_utf8_lossy(&stderr_bytes).trim().to_string();
    if stderr_trunc && !stderr.is_empty() {
        stderr.push_str(" [truncated]");
    }
    let mut stdout = String::from_utf8_lossy(&stdout_bytes).trim().to_string();
    if stdout_trunc && !stdout.is_empty() {
        stdout.push_str(" [truncated]");
    }
    let detail = if !stderr.is_empty() {
        stderr
    } else if !stdout.is_empty() {
        stdout
    } else {
        format!("exit status {status}")
    };
    Err(CatError::Validation(format!(
        "Mihomo `-t` pre-flight check failed: {detail}"
    )))
}

async fn read_bounded_output<R: tokio::io::AsyncRead + Unpin>(
    mut reader: R,
    max_bytes: usize,
) -> std::io::Result<(Vec<u8>, bool)> {
    use tokio::io::AsyncReadExt;

    let mut buf = Vec::with_capacity(max_bytes.min(8192));
    let mut chunk = [0u8; 4096];
    let mut truncated = false;

    loop {
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        if buf.len() < max_bytes {
            let take = (max_bytes - buf.len()).min(n);
            buf.extend_from_slice(&chunk[..take]);
            if take < n {
                truncated = true;
            }
        } else {
            truncated = true;
        }
    }

    Ok((buf, truncated))
}

fn build_controller_http_client() -> CatResult<reqwest::Client> {
    crate::init_crypto_provider();
    reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(CatError::Http)
}

/// Open and truncate `mihomo-stderr.log` for the child process, returning `(stdio, captured)`.
/// When opening or truncating fails (e.g. file locked or permission denied), degrades to
/// `Stdio::null()` with `captured == false` so startup failure diagnostics skip reading stale logs.
#[cfg(test)]
fn open_mihomo_stderr_stdio(log_path: &Path) -> (Stdio, bool) {
    match std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(log_path)
    {
        Ok(file) => (Stdio::from(file), true),
        Err(_) => (Stdio::null(), false),
    }
}

#[cfg(test)]
fn read_captured_stderr_tail(log_path: &Path, stderr_captured: bool, max_bytes: usize) -> String {
    if !stderr_captured {
        return String::new();
    }
    read_stderr_tail(log_path, max_bytes)
}

fn read_stderr_tail(log_path: &Path, max_bytes: usize) -> String {
    use std::io::{Read, Seek, SeekFrom};

    let Ok(mut file) = std::fs::File::open(log_path) else {
        return String::new();
    };
    let Ok(meta) = file.metadata() else {
        return String::new();
    };
    let len = meta.len();
    if len == 0 || max_bytes == 0 {
        return String::new();
    }
    let start = len.saturating_sub(max_bytes as u64);
    if start > 0 && file.seek(SeekFrom::Start(start)).is_err() {
        return String::new();
    }
    let mut buf = Vec::with_capacity((len - start).min(max_bytes as u64) as usize);
    if file.read_to_end(&mut buf).is_err() {
        return String::new();
    }
    let buf = if buf.contains(&0) {
        let mut cleaned = Vec::with_capacity(buf.len());
        let mut in_nul_run = false;
        for b in buf {
            if b == 0 {
                if !in_nul_run {
                    cleaned.push(b'\n');
                    in_nul_run = true;
                }
            } else {
                in_nul_run = false;
                cleaned.push(b);
            }
        }
        cleaned
    } else {
        buf
    };
    let raw = String::from_utf8_lossy(&buf);
    let compact = raw
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join(" | ");
    if start > 0 && !compact.is_empty() {
        format!("...{compact}")
    } else {
        compact
    }
}

fn strip_windows_verbatim(path: &Path) -> String {
    let raw = path.to_string_lossy();
    #[cfg(target_os = "windows")]
    {
        if let Some(stripped) = raw.strip_prefix(r"\\?\") {
            return stripped.to_string();
        }
    }
    raw.into_owned()
}

#[derive(Debug, Deserialize)]
struct VersionResponse {
    #[serde(default)]
    version: String,
}

#[derive(Debug, Deserialize, Default)]
#[serde(default)]
struct RawTunConfig {
    enable: bool,
}

#[derive(Debug, Deserialize, Default)]
#[serde(default)]
struct RawConfigsResponse {
    #[serde(rename = "mixed-port")]
    mixed_port: u16,
    port: u16,
    #[serde(rename = "socks-port")]
    socks_port: u16,
    #[serde(rename = "bind-address")]
    bind_address: String,
    #[serde(rename = "allow-lan")]
    allow_lan: bool,
    mode: String,
    tun: Option<RawTunConfig>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn generates_distinct_64_hex_controller_secrets() {
        let s1 = generate_controller_secret();
        let s2 = generate_controller_secret();
        assert_eq!(s1.len(), 64);
        assert_eq!(s2.len(), 64);
        assert_ne!(s1, s2);
        assert!(s1.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[tokio::test]
    async fn reload_replays_active_selections_and_kicks_only_matching_group_connections() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let secret = generate_controller_secret();
        let expected_auth = format!("Bearer {secret}");
        let recorded_requests: Arc<StdMutex<Vec<String>>> = Arc::new(StdMutex::new(Vec::new()));
        let recorded_clone = Arc::clone(&recorded_requests);

        let server = tokio::spawn(async move {
            for _ in 0..6 {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let mut raw_bytes = Vec::with_capacity(1024);
                let mut chunk = [0u8; 1024];
                loop {
                    let n = socket.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    raw_bytes.extend_from_slice(&chunk[..n]);
                    if raw_bytes.windows(4).any(|w| w == b"\r\n\r\n") || raw_bytes.len() >= 8192 {
                        break;
                    }
                }
                if raw_bytes.is_empty() {
                    continue;
                }
                let raw = String::from_utf8_lossy(&raw_bytes).to_string();
                let first_line = raw.lines().next().unwrap_or_default().to_string();
                assert!(
                    raw.contains(&expected_auth),
                    "request missing bearer token: {raw}"
                );
                recorded_clone.lock().unwrap().push(first_line.clone());

                let (status_line, body) = if first_line.starts_with("PUT /configs?force=true") {
                    ("HTTP/1.1 204 No Content", "")
                } else if first_line.starts_with("PUT /proxies/") {
                    ("HTTP/1.1 204 No Content", "")
                } else if first_line.starts_with("GET /connections") {
                    (
                        "HTTP/1.1 200 OK",
                        r#"{"downloadTotal":100,"uploadTotal":50,"memory":1024,"connections":[{"id":"c-ai-old","upload":1,"download":2,"start":"","chains":["Node-A","AI-Group"],"rule":"DOMAIN-SUFFIX","rulePayload":"openai.com","metadata":{"network":"tcp","type":"HTTP","sourceIP":"127.0.0.1","sourcePort":"50000","destinationIP":"203.0.113.1","destinationPort":"443","host":"openai.com","process":"app","processPath":""}},{"id":"c-other","upload":1,"download":2,"start":"","chains":["Node-A","Browse-Group"],"rule":"MATCH","rulePayload":"","metadata":{"network":"tcp","type":"HTTP","sourceIP":"127.0.0.1","sourcePort":"50001","destinationIP":"203.0.113.2","destinationPort":"443","host":"example.com","process":"browser","processPath":""}}]}"#,
                    )
                } else if first_line.starts_with("DELETE /connections/") {
                    ("HTTP/1.1 204 No Content", "")
                } else if first_line.starts_with("GET /version") {
                    ("HTTP/1.1 200 OK", r#"{"version":"v1.19.0"}"#)
                } else {
                    ("HTTP/1.1 404 Not Found", "")
                };

                let response = format!(
                    "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
            }
        });

        let guard = Arc::new(JobGuard::new().unwrap());
        let adapter =
            MihomoAdapter::with_controller_endpoint(guard, "127.0.0.1", port, secret).unwrap();

        let mut selections = BTreeMap::new();
        selections.insert("AI-Group".to_string(), "Node-B".to_string());
        let fake_path = std::env::temp_dir().join("catcloud-mock-runtime.yaml");
        let replayed = adapter
            .put_configs_force_reload(&fake_path, &selections)
            .await
            .expect("force reload must succeed");
        assert_eq!(replayed, 1);

        let closed = adapter
            .close_connections_for_group_or_node(Some("AI-Group"), Some("Node-A"))
            .await
            .expect("targeted close must succeed");
        assert_eq!(closed, 1);

        let ver = adapter.fetch_version().await.unwrap();
        assert_eq!(ver, "v1.19.0");

        let reqs = recorded_requests.lock().unwrap().clone();
        assert!(reqs.iter().any(|r| r.starts_with("PUT /configs?force=true")));
        assert!(reqs.iter().any(|r| r.starts_with("PUT /proxies/AI-Group")));
        assert!(reqs
            .iter()
            .any(|r| r.starts_with("DELETE /connections/c-ai-old")));
        assert!(!reqs
            .iter()
            .any(|r| r.starts_with("DELETE /connections/c-other")));

        server.abort();
    }

    #[tokio::test]
    async fn reload_config_with_secret_rotates_token_and_bounds_verify_output() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let old_secret = generate_controller_secret();
        let new_secret = generate_controller_secret();
        let old_auth = format!("Bearer {old_secret}");
        let new_auth = format!("Bearer {new_secret}");

        let server = tokio::spawn(async move {
            let mut expected = old_auth;
            for _ in 0..3 {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let mut raw_bytes = Vec::with_capacity(1024);
                let mut chunk = [0u8; 1024];
                loop {
                    let n = socket.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    raw_bytes.extend_from_slice(&chunk[..n]);
                    if raw_bytes.windows(4).any(|w| w == b"\r\n\r\n") || raw_bytes.len() >= 8192 {
                        break;
                    }
                }
                if raw_bytes.is_empty() {
                    continue;
                }
                let raw = String::from_utf8_lossy(&raw_bytes).to_string();
                let first_line = raw.lines().next().unwrap_or_default().to_string();
                let (status_line, body) = if !raw.contains(&expected) {
                    ("HTTP/1.1 401 Unauthorized", "")
                } else if first_line.starts_with("PUT /configs?force=true") {
                    expected = new_auth.clone();
                    ("HTTP/1.1 204 No Content", "")
                } else if first_line.starts_with("PUT /proxies/") {
                    ("HTTP/1.1 204 No Content", "")
                } else if first_line.starts_with("GET /version") {
                    ("HTTP/1.1 200 OK", r#"{"version":"v1.19.1"}"#)
                } else {
                    ("HTTP/1.1 404 Not Found", "")
                };
                let response = format!(
                    "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
            }
        });

        let guard = Arc::new(JobGuard::new().unwrap());
        let adapter =
            MihomoAdapter::with_controller_endpoint(guard, "127.0.0.1", port, old_secret).unwrap();

        let mut selections = BTreeMap::new();
        selections.insert("AI-Group".to_string(), "Node-C".to_string());
        let fake_path = std::env::temp_dir().join("catcloud-mock-rotate.yaml");
        let replayed = adapter
            .reload_config_with_secret(&fake_path, &selections, Some(&new_secret))
            .await
            .expect("secret-rotating L2 reload must succeed");
        assert_eq!(replayed, 1);
        assert_eq!(adapter.controller_secret().await, new_secret);
        assert_eq!(adapter.fetch_version().await.unwrap(), "v1.19.1");

        // Bounded output reader caps captured bytes cleanly and sets the truncated flag.
        let oversized = vec![b'E'; MAX_VERIFY_OUTPUT_BYTES + 8192];
        let (captured, truncated) =
            read_bounded_output(std::io::Cursor::new(oversized), MAX_VERIFY_OUTPUT_BYTES)
                .await
                .unwrap();
        assert!(truncated);
        assert_eq!(captured.len(), MAX_VERIFY_OUTPUT_BYTES);

        server.abort();
    }

    #[tokio::test]
    async fn close_all_connections_and_disable_tun_gracefully_hit_expected_endpoints() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let secret = generate_controller_secret();
        let expected_auth = format!("Bearer {secret}");
        let recorded: Arc<StdMutex<Vec<(String, String)>>> = Arc::new(StdMutex::new(Vec::new()));
        let recorded_bg = Arc::clone(&recorded);

        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let mut raw_bytes = Vec::with_capacity(1024);
                let mut chunk = [0u8; 1024];
                loop {
                    let n = socket.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    raw_bytes.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = raw_bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                        let header = String::from_utf8_lossy(&raw_bytes[..pos]);
                        let content_len = header
                            .lines()
                            .find_map(|line| {
                                let (k, v) = line.split_once(':')?;
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    v.trim().parse::<usize>().ok()
                                } else {
                                    None
                                }
                            })
                            .unwrap_or(0);
                        if raw_bytes.len() >= pos + 4 + content_len {
                            break;
                        }
                    }
                    if raw_bytes.len() >= 8192 {
                        break;
                    }
                }
                let raw = String::from_utf8_lossy(&raw_bytes).to_string();
                let first_line = raw.lines().next().unwrap_or_default().to_string();
                let body_part = raw
                    .split_once("\r\n\r\n")
                    .map(|(_, b)| b.to_string())
                    .unwrap_or_default();
                assert!(raw.contains(&expected_auth), "missing bearer auth: {raw}");
                recorded_bg.lock().unwrap().push((first_line, body_part));

                let response = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = socket.write_all(response.as_bytes()).await;
            }
        });

        // Non-live adapter must short-circuit disable_tun_gracefully without error.
        let idle_guard = Arc::new(JobGuard::new().unwrap());
        let idle_adapter = MihomoAdapter::new(idle_guard).unwrap();
        idle_adapter
            .disable_tun_gracefully()
            .await
            .expect("idle disable_tun_gracefully should be a no-op");

        let guard = Arc::new(JobGuard::new().unwrap());
        let adapter =
            MihomoAdapter::with_controller_endpoint(guard, "127.0.0.1", port, secret).unwrap();

        adapter
            .close_all_connections()
            .await
            .expect("DELETE /connections must succeed");
        adapter
            .disable_tun_gracefully()
            .await
            .expect("PATCH /configs(tun.enable=false) must succeed");

        let reqs = recorded.lock().unwrap().clone();
        assert_eq!(reqs.len(), 2);
        assert!(reqs[0].0.starts_with("DELETE /connections HTTP/1.1"));
        assert!(reqs[1].0.starts_with("PATCH /configs HTTP/1.1"));
        let parsed: serde_json::Value = serde_json::from_str(&reqs[1].1).unwrap();
        assert_eq!(parsed["tun"]["enable"], serde_json::Value::Bool(false));

        server.abort();
    }

    #[test]
    fn stderr_log_helper_truncates_on_reopen_and_reads_bounded_tail() {
        let path = std::env::temp_dir().join(format!(
            "catcloud-mihomo-stderr-test-{}.log",
            uuid::Uuid::new_v4()
        ));

        // 1. Opening truncates any pre-existing content so stale errors do not bleed across restarts.
        std::fs::write(&path, "stale old error\n").unwrap();
        let (stdio, captured) = open_mihomo_stderr_stdio(&path);
        assert!(captured);
        drop(stdio);
        assert_eq!(read_stderr_tail(&path, MAX_STARTUP_STDERR_TAIL_BYTES), "");

        // 2. Small multiline stderr is compacted cleanly without truncation prefix.
        std::fs::write(&path, "line one\n\n  fatal: bad yaml  \n").unwrap();
        assert_eq!(
            read_stderr_tail(&path, MAX_STARTUP_STDERR_TAIL_BYTES),
            "line one | fatal: bad yaml"
        );

        // 3. Oversized stderr returns only the bounded trailing bytes with `...` prefix.
        let big = format!("{}TAIL_MARKER_END\n", "x".repeat(MAX_STARTUP_STDERR_TAIL_BYTES + 256));
        std::fs::write(&path, big).unwrap();
        let tail = read_stderr_tail(&path, MAX_STARTUP_STDERR_TAIL_BYTES);
        assert!(tail.starts_with("..."));
        assert!(tail.ends_with("TAIL_MARKER_END"));
        assert!(tail.len() <= MAX_STARTUP_STDERR_TAIL_BYTES + 16);

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn unexpected_exit_stderr_capture_persists_ring_and_service_tail_to_disk() {
        let dir = std::env::temp_dir().join(format!(
            "catcloud-unexpected-exit-stderr-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let stderr_path = dir.join(MIHOMO_STDERR_LOG_FILENAME);

        // 1. Local direct mode: ring output is persisted to `mihomo-stderr.log` instead of staying 0B.
        let ring = Arc::new(std::sync::Mutex::new(BoundedOutputRing::new(4096)));
        ring.lock()
            .unwrap()
            .push_bytes(b"fatal error: wintun ring crashed\ngoroutine 1\n");
        let captured_local = capture_unexpected_local_stderr(Some(&dir), &Some(ring));
        assert_eq!(
            captured_local.as_deref(),
            Some("fatal error: wintun ring crashed | goroutine 1")
        );
        let on_disk_local = std::fs::read_to_string(&stderr_path).unwrap();
        assert!(on_disk_local.contains("wintun ring crashed"));

        // 2. Service mode: RPC `stderr_tail` is persisted to `mihomo-stderr.log` and returned compactly.
        let captured_svc = capture_unexpected_service_stderr(
            Some(&dir),
            Some("panic: out of memory\n[catcloud-service] managed mihomo exited (exit_code=2, hex=0x00000002)\n"),
        );
        assert!(captured_svc.as_deref().unwrap().contains("exit_code=2"));
        let on_disk_svc = std::fs::read_to_string(&stderr_path).unwrap();
        assert!(on_disk_svc.contains("out of memory"));

        // 3. Empty/whitespace service tail returns None.
        assert_eq!(capture_unexpected_service_stderr(Some(&dir), Some("   \n")), None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stderr_log_open_failure_skips_stale_tail_reading() {
        let dir = std::env::temp_dir().join(format!(
            "catcloud-mihomo-stderr-fail-test-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        // Opening an existing directory as a truncated file always fails and degrades to
        // `Stdio::null()` with `captured == false`.
        let (_stdio, captured) = open_mihomo_stderr_stdio(&dir);
        assert!(!captured);

        // When `stderr_captured == false`, stale log content from an earlier run must be skipped.
        let stale_path = dir.join(MIHOMO_STDERR_LOG_FILENAME);
        std::fs::write(&stale_path, "stale previous crash reason\n").unwrap();
        assert_eq!(
            read_captured_stderr_tail(&stale_path, false, MAX_STARTUP_STDERR_TAIL_BYTES),
            ""
        );
        assert_eq!(
            read_captured_stderr_tail(&stale_path, true, MAX_STARTUP_STDERR_TAIL_BYTES),
            "stale previous crash reason"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn catcloud_mihomo_sleep_helper() {
        if std::env::var_os("CATCLOUD_TEST_SLEEP_HELPER").is_some() {
            std::thread::sleep(Duration::from_secs(30));
        }
    }

    struct KillChildOnDrop(std::process::Child);

    impl Drop for KillChildOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn spawn_managed_test_helper_child() -> KillChildOnDrop {
        let exe = std::env::current_exe().expect("resolve test executable");
        let child = std::process::Command::new(exe)
            .env("CATCLOUD_TEST_SLEEP_HELPER", "1")
            .arg("catcloud_mihomo_sleep_helper")
            .arg("--test-threads=1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn managed test helper process");
        KillChildOnDrop(child)
    }

    #[test]
    fn resolve_effective_controller_endpoint_prefers_live_meta_then_explicit_then_runtime_yaml() {
        let root = std::env::temp_dir().join(format!(
            "catcloud-ctrl-meta-test-{}",
            uuid::Uuid::new_v4()
        ));
        let paths = AppPaths::from_data_dir(root.clone(), true).unwrap();
        let mut cfg = AppConfig::default();
        cfg.controller_host = "127.0.0.1".to_string();
        cfg.controller_port = 29090;
        cfg.controller_secret = None;

        // 1. No runtime files -> configured host/port with empty secret.
        assert_eq!(
            resolve_effective_controller_endpoint(&paths, &cfg),
            ("127.0.0.1".to_string(), 29090, String::new())
        );

        // 2. Fallback to runtime.yaml with BOM, inline `#` comments, quoted escapes, and IPv6.
        let yaml = "\u{feff}mixed-port: 27891 # shifted mixed\nexternal-controller: \"[::1]:29091\" # local api\nsecret: \"yaml_sec\\\"ret_123\" # comment\nproxies:\n  - name: demo\n";
        std::fs::write(paths.runtime_dir.join("runtime.yaml"), yaml).unwrap();
        let from_yaml = resolve_effective_controller_endpoint_info(&paths, &cfg);
        assert_eq!(from_yaml.host, "::1");
        assert_eq!(from_yaml.port, 29091);
        assert_eq!(from_yaml.secret, "yaml_sec\"ret_123");
        assert_eq!(from_yaml.mixed_port, Some(27891));

        // 3. Explicit config.json secret takes precedence over runtime.yaml when no live meta exists.
        cfg.controller_secret = Some("explicit_secret_789".to_string());
        assert_eq!(
            resolve_effective_controller_endpoint(&paths, &cfg),
            ("127.0.0.1".to_string(), 29090, "explicit_secret_789".to_string())
        );

        // 4. Live runtime-controller.json (external alive managed PID) takes highest priority,
        //    preserving shifted ports, binary_path, process_start_time_unix, and live secret
        //    even when config.json was just edited.
        let helper = spawn_managed_test_helper_child();
        let helper_pid = helper.0.id();
        let fake_bin = root.join("mihomo.exe");
        write_runtime_controller_meta(
            &paths.runtime_dir,
            "127.0.0.1",
            29092,
            "meta_secret_456",
            Some(helper_pid),
            Some(27892),
            Some(21054),
            Some(&fake_bin),
        );
        let live = resolve_effective_controller_endpoint_info(&paths, &cfg);
        assert_eq!(live.host, "127.0.0.1");
        assert_eq!(live.port, 29092);
        assert_eq!(live.secret, "meta_secret_456");
        assert_eq!(live.mixed_port, Some(27892));
        assert_eq!(live.dns_port, Some(21054));
        assert_eq!(live.pid, Some(helper_pid));
        assert_eq!(live.source, ControllerEndpointSource::LiveRuntimeMeta);
        assert!(live.is_trusted_loopback_secret_endpoint());
        assert!(is_trusted_loopback_secret_endpoint(&live));
        assert_eq!(
            live.binary_path.as_deref(),
            Some(fake_bin.to_string_lossy().as_ref())
        );
        assert_eq!(
            live.process_start_time_unix,
            crate::platform::get_process_start_time_unix(helper_pid)
        );
        // Redacted Debug output must never leak plaintext secret.
        assert!(!format!("{live:?}").contains("meta_secret_456"));

        // 4b. Mismatched process_start_time_unix (PID reuse) must be rejected as stale.
        let reused_meta = RuntimeControllerMeta {
            host: "127.0.0.1".to_string(),
            port: 29098,
            secret: "reused_pid_secret".to_string(),
            pid: Some(helper_pid),
            mixed_port: Some(27898),
            dns_port: None,
            process_start_time_unix: Some(1_000_000_000),
            binary_path: Some(fake_bin.to_string_lossy().into_owned()),
            managed_by_service: false,
            updated_at: Utc::now().to_rfc3339(),
        };
        std::fs::write(
            paths.runtime_dir.join(RUNTIME_CONTROLLER_META_FILENAME),
            serde_json::to_vec(&reused_meta).unwrap(),
        )
        .unwrap();
        let after_reuse = resolve_effective_controller_endpoint_info(&paths, &cfg);
        assert_eq!(after_reuse.source, ControllerEndpointSource::ExplicitConfigSecret);
        assert_eq!(after_reuse.secret, "explicit_secret_789");
        assert!(after_reuse.is_trusted_loopback_secret_endpoint());

        drop(helper);

        // 5. Dead/non-existent PID in runtime-controller.json is ignored as stale.
        write_runtime_controller_meta(
            &paths.runtime_dir,
            "127.0.0.1",
            29099,
            "stale_dead_secret",
            Some(u32::MAX - 3),
            Some(27899),
            None,
            None,
        );
        assert_eq!(
            resolve_effective_controller_endpoint(&paths, &cfg),
            ("127.0.0.1".to_string(), 29090, "explicit_secret_789".to_string())
        );

        // 6. Removing runtime-controller.json falls back cleanly to runtime.yaml when explicit is None.
        //    RuntimeYamlFallback endpoints are NOT considered trusted live-PID endpoints.
        cfg.controller_secret = None;
        remove_runtime_controller_meta(&paths.runtime_dir);
        assert!(!paths.runtime_dir.join(RUNTIME_CONTROLLER_META_FILENAME).exists());
        let yaml_ep = resolve_effective_controller_endpoint_info(&paths, &cfg);
        assert_eq!(yaml_ep.host, "::1");
        assert_eq!(yaml_ep.port, 29091);
        assert_eq!(yaml_ep.secret, "yaml_sec\"ret_123");
        assert_eq!(yaml_ep.source, ControllerEndpointSource::RuntimeYamlFallback);
        assert!(!yaml_ep.is_trusted_loopback_secret_endpoint());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn runtime_controller_meta_pid_verification_is_strictly_fail_closed() {
        let root = std::env::temp_dir().join(format!(
            "catcloud-ctrl-failclosed-test-{}",
            uuid::Uuid::new_v4()
        ));
        let paths = AppPaths::from_data_dir(root.clone(), true).unwrap();

        // 1. `meta.pid == None` must be rejected (never trusted as LiveRuntimeMeta).
        write_runtime_controller_meta(
            &paths.runtime_dir,
            "127.0.0.1",
            29100,
            "no_pid_secret",
            None,
            Some(27900),
            None,
            None,
        );
        assert!(read_live_runtime_controller_meta(&paths).is_none());

        // 2. Current process PID must never be mistaken for the managed Mihomo core.
        write_runtime_controller_meta(
            &paths.runtime_dir,
            "127.0.0.1",
            29101,
            "self_pid_secret",
            Some(std::process::id()),
            Some(27901),
            None,
            None,
        );
        assert!(!is_runtime_controller_meta_pid_live(std::process::id(), None));
        assert!(read_live_runtime_controller_meta(&paths).is_none());

        // 3. Pure identity helper fail-closed boundaries:
        let mihomo_cmd = vec!["mihomo".to_string(), "-f".to_string(), "runtime.yaml".to_string()];
        // 3a. expected_start_time_unix = Some(_), actual_start_time_unix = None -> false.
        assert!(!verify_runtime_controller_pid_identity(
            4242,
            1000,
            Some(1_764_200_000),
            None,
            Some(("mihomo.exe", None, &mihomo_cmd)),
        ));
        // 3b. Missing sysinfo process record -> false.
        assert!(!verify_runtime_controller_pid_identity(
            4242,
            1000,
            Some(1_764_200_000),
            Some(1_764_200_000),
            None,
        ));
        // 3c. Restricted/empty process metadata (name="", exe=None, cmdline=[]) -> false.
        assert!(!verify_runtime_controller_pid_identity(
            4242,
            1000,
            Some(1_764_200_000),
            Some(1_764_200_000),
            Some(("", None, &[])),
        ));
        // 3d. Self PID or PID 0 -> false.
        assert!(!verify_runtime_controller_pid_identity(
            1000,
            1000,
            Some(1_764_200_000),
            Some(1_764_200_000),
            Some(("mihomo.exe", None, &mihomo_cmd)),
        ));
        assert!(!verify_runtime_controller_pid_identity(
            0,
            1000,
            None,
            None,
            Some(("mihomo.exe", None, &mihomo_cmd)),
        ));
        // 3e. Matching external managed process with within-tolerance start time -> true.
        assert!(verify_runtime_controller_pid_identity(
            4242,
            1000,
            Some(1_764_200_000),
            Some(1_764_200_002),
            Some(("mihomo.exe", None, &mihomo_cmd)),
        ));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn mihomo_runtime_state_drop_cleans_only_matching_pid_meta_without_panic() {
        let dir = std::env::temp_dir().join(format!(
            "catcloud-mihomo-drop-meta-test-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let meta_path = dir.join(RUNTIME_CONTROLLER_META_FILENAME);

        // 1. Matching PID is removed on Drop.
        write_runtime_controller_meta(
            &dir,
            "127.0.0.1",
            29110,
            "drop_secret_1",
            Some(54321),
            None,
            None,
            None,
        );
        assert!(meta_path.is_file());
        {
            let mut state = MihomoRuntimeState::default();
            state.pid = Some(54321);
            state.working_dir = Some(dir.clone());
            drop(state);
        }
        assert!(!meta_path.exists());

        // 2. Non-matching PID belongs to another process and must NOT be deleted on Drop.
        write_runtime_controller_meta(
            &dir,
            "127.0.0.1",
            29111,
            "drop_secret_2",
            Some(65432),
            None,
            None,
            None,
        );
        assert!(meta_path.is_file());
        {
            let mut state = MihomoRuntimeState::default();
            state.pid = Some(54321);
            state.working_dir = Some(dir.clone());
            drop(state);
        }
        assert!(meta_path.is_file());

        // 3. Cleared PID (e.g. after normal `stop()`) must NOT touch the file on Drop.
        {
            let mut state = MihomoRuntimeState::default();
            state.pid = None;
            state.working_dir = Some(dir.clone());
            drop(state);
        }
        assert!(meta_path.is_file());

        // 4. Missing file on Drop must not panic.
        let _ = std::fs::remove_file(&meta_path);
        {
            let mut state = MihomoRuntimeState::default();
            state.pid = Some(54321);
            state.working_dir = Some(dir.clone());
            drop(state);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_effective_controller_endpoint_rejects_non_loopback_and_control_chars() {
        let root = std::env::temp_dir().join(format!(
            "catcloud-ctrl-loopback-test-{}",
            uuid::Uuid::new_v4()
        ));
        let paths = AppPaths::from_data_dir(root.clone(), true).unwrap();
        let mut cfg = AppConfig::default();
        cfg.controller_host = "127.0.0.1".to_string();
        cfg.controller_port = 29090;
        cfg.controller_secret = None;

        // Non-loopback and control-char inputs must never be written or trusted.
        write_runtime_controller_meta(
            &paths.runtime_dir,
            "0.0.0.0",
            29090,
            "bad_secret",
            None,
            None,
            None,
            None,
        );
        assert!(!paths.runtime_dir.join(RUNTIME_CONTROLLER_META_FILENAME).exists());
        std::fs::write(
            paths.runtime_dir.join(RUNTIME_CONTROLLER_META_FILENAME),
            r#"{"host":"\n127.0.0.1","port":29090,"secret":"bad\r\nsecret","pid":null,"updated_at":"2026-01-01T00:00:00Z"}"#,
        )
        .unwrap();
        std::fs::write(
            paths.runtime_dir.join("runtime.yaml"),
            "external-controller: 0.0.0.0:29090\nsecret: evil_yaml\n",
        )
        .unwrap();
        let fallback_ep = resolve_effective_controller_endpoint_info(&paths, &cfg);
        assert_eq!(
            (fallback_ep.host.clone(), fallback_ep.port, fallback_ep.secret.clone()),
            ("127.0.0.1".to_string(), 29090, String::new())
        );
        assert!(!fallback_ep.is_trusted_loopback_secret_endpoint());

        // Non-loopback explicit secret must never be considered a trusted loopback endpoint.
        cfg.controller_host = "0.0.0.0".to_string();
        cfg.controller_secret = Some("explicit_non_loopback".to_string());
        let non_loopback_ep = resolve_effective_controller_endpoint_info(&paths, &cfg);
        assert!(!non_loopback_ep.is_trusted_loopback_secret_endpoint());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn fetch_configs_parses_live_tun_and_ports_with_bearer_auth() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let secret = generate_controller_secret();
        let expected_auth = format!("Bearer {secret}");

        let server = tokio::spawn(async move {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let mut raw_bytes = Vec::with_capacity(1024);
            let mut chunk = [0u8; 1024];
            loop {
                let n = socket.read(&mut chunk).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                raw_bytes.extend_from_slice(&chunk[..n]);
                if raw_bytes.windows(4).any(|w| w == b"\r\n\r\n") || raw_bytes.len() >= 8192 {
                    break;
                }
            }
            let raw = String::from_utf8_lossy(&raw_bytes).to_string();
            let first_line = raw.lines().next().unwrap_or_default();
            let (status_line, body) = if !raw.contains(&expected_auth) {
                ("HTTP/1.1 401 Unauthorized", "")
            } else if first_line.starts_with("GET /configs ") {
                (
                    "HTTP/1.1 200 OK",
                    r#"{"port":7892,"socks-port":7891,"mixed-port":7890,"allow-lan":false,"bind-address":"127.0.0.1","mode":"rule","tun":{"enable":true,"stack":"mixed"}}"#,
                )
            } else {
                ("HTTP/1.1 404 Not Found", "")
            };
            let response = format!(
                "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = socket.write_all(response.as_bytes()).await;
        });

        let guard = Arc::new(JobGuard::new().unwrap());
        let adapter =
            MihomoAdapter::with_controller_endpoint(guard, "127.0.0.1", port, secret).unwrap();
        let snapshot = adapter
            .fetch_configs()
            .await
            .expect("GET /configs must succeed");
        assert!(snapshot.tun_enable);
        assert_eq!(snapshot.mixed_port, 7890);
        assert_eq!(snapshot.port, 7892);
        assert_eq!(snapshot.socks_port, 7891);
        assert_eq!(snapshot.bind_address, "127.0.0.1");
        assert!(!snapshot.allow_lan);
        assert_eq!(snapshot.mode, "rule");

        server.abort();
    }

    #[test]
    fn is_internal_or_preaccel_connection_matches_inner_and_preaccel_groups_only() {
        assert!(is_internal_or_preaccel_connection(
            "Inner",
            &["DIRECT".to_string()],
            "223.5.5.5",
            ""
        ));
        assert!(is_internal_or_preaccel_connection(
            "inner",
            &["CN-Relay".to_string(), "⚡ 国内预加速入口".to_string()],
            "203.0.113.10",
            ""
        ));
        assert!(is_internal_or_preaccel_connection(
            "TCP",
            &[
                "CN-Relay-A".to_string(),
                "⚖️ 预加速多云均衡".to_string(),
                "🔄 预加速自动双活".to_string(),
                "⚡ 国内预加速入口".to_string(),
            ],
            "203.0.113.10",
            ""
        ));
        assert!(!is_internal_or_preaccel_connection(
            "HTTP",
            &["JP-01".to_string(), "AI-Group".to_string()],
            "api.openai.com",
            "DOMAIN-SUFFIX"
        ));
        assert!(!is_internal_or_preaccel_connection(
            "TUN",
            &["DIRECT".to_string()],
            "github.com",
            "MATCH"
        ));
    }

    #[test]
    fn runtime_controller_meta_backward_compat_deserializes_managed_by_service_default_false() {
        // Legacy JSON written by older CatCloud versions without `managed_by_service` must parse
        // cleanly with `managed_by_service == false`.
        let legacy_json = r#"{
            "host": "127.0.0.1",
            "port": 9090,
            "secret": "legacy_secret_123",
            "pid": 4321,
            "mixed_port": 7890,
            "dns_port": 1053,
            "process_start_time_unix": 1764200000,
            "binary_path": "C:\\CatCloud\\mihomo.exe",
            "updated_at": "2026-11-29T00:00:00Z"
        }"#;
        let parsed: RuntimeControllerMeta =
            serde_json::from_str(legacy_json).expect("legacy RuntimeControllerMeta must parse");
        assert!(!parsed.managed_by_service);
        assert_eq!(parsed.pid, Some(4321));

        // Explicit `managed_by_service: true` round-trips cleanly.
        let mut service_meta = parsed.clone();
        service_meta.managed_by_service = true;
        let roundtrip: RuntimeControllerMeta =
            serde_json::from_str(&serde_json::to_string(&service_meta).unwrap()).unwrap();
        assert!(roundtrip.managed_by_service);
        assert!(!format!("{roundtrip:?}").contains("legacy_secret_123"));
    }

    #[test]
    fn managed_core_process_service_and_detach_on_drop_preserve_or_clean_meta() {
        let dir = std::env::temp_dir().join(format!(
            "catcloud-mihomo-service-drop-test-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let meta_path = dir.join(RUNTIME_CONTROLLER_META_FILENAME);

        // 1. Service-managed process with detach_on_drop=false removes matching PID meta on Drop.
        write_runtime_controller_meta_detailed(
            &dir,
            "127.0.0.1",
            29120,
            "svc_secret_1",
            Some(77889),
            Some(27890),
            Some(21053),
            None,
            Some(1_764_200_500),
            true,
        );
        assert!(meta_path.is_file());
        {
            let mut state = MihomoRuntimeState::default();
            state.pid = Some(77889);
            state.working_dir = Some(dir.clone());
            state.detach_on_drop = false;
            state.managed_process = Some(ManagedCoreProcess::Service {
                pid: 77889,
                process_start_time_unix: Some(1_764_200_500),
                working_dir: dir.clone(),
                config_path: dir.join("runtime.yaml"),
            });
            drop(state);
        }
        assert!(!meta_path.exists());

        // 2. Service-managed process with detach_on_drop=true (headless CLI) MUST preserve meta.
        write_runtime_controller_meta_detailed(
            &dir,
            "127.0.0.1",
            29121,
            "svc_secret_2",
            Some(88990),
            Some(27891),
            Some(21054),
            None,
            Some(1_764_200_600),
            true,
        );
        assert!(meta_path.is_file());
        {
            let mut state = MihomoRuntimeState::default();
            state.pid = Some(88990);
            state.working_dir = Some(dir.clone());
            state.detach_on_drop = true;
            state.managed_process = Some(ManagedCoreProcess::Service {
                pid: 88990,
                process_start_time_unix: Some(1_764_200_600),
                working_dir: dir.clone(),
                config_path: dir.join("runtime.yaml"),
            });
            drop(state);
        }
        assert!(
            meta_path.is_file(),
            "detach_on_drop=true must preserve runtime-controller.json on Drop"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn listener_ownership_helper_supports_cross_il_service_cores_while_failing_closed_for_local() {
        let svc_ep = ResolvedControllerEndpoint {
            host: "127.0.0.1".into(),
            port: 9090,
            secret: "svc_sec".into(),
            mixed_port: Some(7890),
            dns_port: Some(1053),
            pid: Some(4567),
            process_start_time_unix: Some(1_764_200_000),
            binary_path: None,
            managed_by_service: true,
            source: ControllerEndpointSource::LiveRuntimeMeta,
        };
        // Medium IL cannot read start time of LocalSystem PID -> None is allowed for verified service PID.
        assert!(is_listener_owned_by_resolved_core(&svc_ep, 4567, None));
        assert!(svc_ep.is_listener_owned_by_core(4567, Some(1_764_200_001)));
        // Mismatched PID or out-of-tolerance start time still rejected.
        assert!(!is_listener_owned_by_resolved_core(&svc_ep, 9999, None));
        assert!(!is_listener_owned_by_resolved_core(
            &svc_ep,
            4567,
            Some(1_764_200_999)
        ));

        // Local process without service verification remains strictly fail-closed when start time missing.
        let mut local_ep = svc_ep.clone();
        local_ep.managed_by_service = false;
        assert!(!is_listener_owned_by_resolved_core(&local_ep, 4567, None));
        assert!(is_listener_owned_by_resolved_core(
            &local_ep,
            4567,
            Some(1_764_200_002)
        ));
    }

    #[test]
    fn should_use_helper_service_never_routes_pure_system_proxy_mode() {
        let mut cfg = AppConfig::default();
        cfg.tun.enabled = false;
        cfg.tun.service_mode = true;
        let req = CoreStartRequest {
            binary_path: PathBuf::from("mihomo.exe"),
            working_dir: PathBuf::from("."),
            config_path: PathBuf::from("runtime.yaml"),
            config: cfg,
            allocated_ports: crate::core_adapter::CoreAllocatedPorts {
                bind_host: "127.0.0.1".into(),
                mixed_port: 7890,
                controller_port: 9090,
                dns_port: 1053,
                shifted: Vec::new(),
            },
            controller_host: "127.0.0.1".into(),
            controller_secret: "sec".into(),
            node_count: 1,
            rule_count: 1,
            active_selections: BTreeMap::new(),
            detach_on_drop: false,
        };
        // A-P0-4 minimum-privilege redline: pure System Proxy must never route through LocalSystem.
        assert!(!should_use_helper_service(&req));
    }

    #[test]
    fn core_handoff_ticket_roundtrip_redacts_secrets_and_is_single_use() {
        let dir = std::env::temp_dir().join(format!("catcloud-handoff-ticket-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let now_ms = current_unix_ms_u64();
        let ticket = CoreHandoffTicket {
            schema_version: CORE_HANDOFF_SCHEMA_VERSION,
            mode: CoreHandoffMode::Local,
            pid: 42424,
            process_start_time_unix: Some(1_764_300_000),
            working_dir: dir.clone(),
            config_path: dir.join("runtime.yaml"),
            binary_path: Some(dir.join("mihomo.exe")),
            bind_host: "127.0.0.1".into(),
            mixed_port: 17890,
            controller_host: "127.0.0.1".into(),
            controller_port: 19090,
            dns_listen_port: 11053,
            controller_secret: Some("super-secret-local-token".into()),
            service_handoff_token: Some("a".repeat(64)),
            proxy_mode: ProxyMode::Rule,
            rule_count: 10,
            node_count: 2,
            active_selections: BTreeMap::new(),
            tun_active_in_core: false,
            created_at_ms: now_ms,
            expires_at_ms: now_ms + 30_000,
        };
        let debug_str = format!("{ticket:?}");
        assert!(!debug_str.contains("super-secret-local-token"));
        assert!(!debug_str.contains(&"a".repeat(64)));
        assert!(debug_str.contains("<REDACTED>"));

        let path = dir.join(CORE_HANDOFF_TICKET_FILENAME);
        write_restricted_atomic_file(&path, &serde_json::to_vec_pretty(&ticket).unwrap()).unwrap();
        assert_eq!(peek_core_handoff_ticket(&dir).as_ref(), Some(&ticket));
        assert_eq!(take_core_handoff_ticket(&dir), Some(ticket));
        // Second take must return None (single-use consumption).
        assert_eq!(take_core_handoff_ticket(&dir), None);
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn real_mihomo_local_mode_double_zero_downtime_handoff_preserves_live_tcp_stream_and_zero_orphans() {
        let Ok(real_mihomo_src) = std::env::var("CATCLOUD_REAL_MIHOMO_PATH") else {
            // Skipped in environments without a pre-staged real mihomo binary.
            return;
        };
        let src_bin = PathBuf::from(real_mihomo_src);
        assert!(src_bin.is_file(), "CATCLOUD_REAL_MIHOMO_PATH must point to a real mihomo file");

        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let root = std::env::temp_dir().join(format!("catcloud-zdt-local-{}", uuid::Uuid::new_v4()));
        let app_root = root.join("app");
        let res_dir = app_root.join("resources");
        let data_dir = app_root.join("data");
        let run_dir = data_dir.join("run");
        let staging_dir = data_dir.join(".update_staging");
        let backup_dir = data_dir.join(".update_backup");
        std::fs::create_dir_all(&res_dir).unwrap();
        std::fs::create_dir_all(&run_dir).unwrap();

        let shell_exe = app_root.join("CatCloud.exe");
        let mihomo_exe = res_dir.join("mihomo.exe");
        std::fs::write(&shell_exe, b"OLD_SHELL_V019").unwrap();
        std::fs::copy(&src_bin, &mihomo_exe).unwrap();

        // Pick 3 free local ports for mihomo (mixed, controller, dns) + 1 echo server port.
        let pick_port = || {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let mixed_port = pick_port();
        let ctrl_port = pick_port();
        let dns_port = pick_port();

        // Start a persistent local TCP echo server to prove 0-drop long-lived streaming across swaps.
        let echo_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo_listener.local_addr().unwrap().port();
        let echo_task = tokio::spawn(async move {
            if let Ok((mut sock, _)) = echo_listener.accept().await {
                let mut buf = [0u8; 256];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        });

        let secret = generate_controller_secret();
        let yaml = format!(
            "mixed-port: {mixed_port}\n\
             allow-lan: false\n\
             bind-address: 127.0.0.1\n\
             mode: direct\n\
             log-level: warning\n\
             external-controller: 127.0.0.1:{ctrl_port}\n\
             secret: \"{secret}\"\n\
             tun:\n\
               enable: false\n"
        );
        let cfg_path = run_dir.join("runtime.yaml");
        std::fs::write(&cfg_path, yaml.as_bytes()).unwrap();

        let mut app_cfg = AppConfig::default();
        app_cfg.tun.enabled = false;
        app_cfg.proxy_mode = ProxyMode::Direct;

        let start_req = CoreStartRequest {
            binary_path: mihomo_exe.clone(),
            working_dir: run_dir.clone(),
            config_path: cfg_path.clone(),
            config: app_cfg,
            allocated_ports: crate::core_adapter::CoreAllocatedPorts {
                bind_host: "127.0.0.1".into(),
                mixed_port,
                controller_port: ctrl_port,
                dns_port,
                shifted: Vec::new(),
            },
            controller_host: "127.0.0.1".into(),
            controller_secret: secret.clone(),
            node_count: 0,
            rule_count: 0,
            active_selections: BTreeMap::new(),
            detach_on_drop: false,
        };

        // 1. Launch real Mihomo under Adapter #1.
        let jg1 = Arc::new(JobGuard::new().unwrap());
        let adapter1 = MihomoAdapter::new(jg1).unwrap();
        let st1 = adapter1.start_with_request(start_req).await.expect("start real mihomo");
        assert!(st1.running);
        let original_pid = st1.pid.expect("real mihomo pid");

        // 2. Establish a long-lived HTTP CONNECT tunnel THROUGH real Mihomo to our Echo server.
        let mut tunnel = tokio::net::TcpStream::connect(("127.0.0.1", mixed_port))
            .await
            .expect("connect to mihomo mixed-port");
        let connect_req = format!(
            "CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n"
        );
        tunnel.write_all(connect_req.as_bytes()).await.unwrap();
        let mut resp_buf = [0u8; 256];
        let n = tunnel.read(&mut resp_buf).await.unwrap();
        let resp_head = String::from_utf8_lossy(&resp_buf[..n]);
        assert!(
            resp_head.contains("200"),
            "HTTP CONNECT through real Mihomo must return 200, got: {resp_head}"
        );

        async fn verify_echo(stream: &mut tokio::net::TcpStream, msg: &[u8]) {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            stream
                .write_all(msg)
                .await
                .expect("write through live mihomo tunnel");
            let mut got = vec![0u8; msg.len()];
            tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut got))
                .await
                .expect("echo timeout")
                .expect("echo read");
            assert_eq!(got, msg);
        }
        verify_echo(&mut tunnel, b"FRAME-01-BEFORE-SWAP").await;

        // 3. Prepare zero-downtime handoff on Adapter #1 and DROP Adapter #1 completely (simulating old shell exit!).
        let ticket1 = adapter1
            .prepare_zero_downtime_handoff(&run_dir, 30)
            .await
            .expect("prepare local handoff #1");
        assert_eq!(ticket1.mode, CoreHandoffMode::Local);
        assert_eq!(ticket1.pid, original_pid);
        drop(adapter1);
        tokio::time::sleep(Duration::from_millis(250)).await;

        // 4. While old shell is GONE and mihomo.exe is actively streaming & locked by Windows,
        //    run the real portable updater with unchanged mihomo.exe + new CatCloud.exe!
        verify_echo(&mut tunnel, b"FRAME-02-DURING-GAP-OLD-SHELL-DEAD").await;
        let build_v2 = root.join("build_v2");
        std::fs::create_dir_all(build_v2.join("resources")).unwrap();
        std::fs::write(build_v2.join("CatCloud.exe"), b"NEW_SHELL_V020_SWAPPED").unwrap();
        std::fs::copy(&mihomo_exe, build_v2.join("resources").join("mihomo.exe")).unwrap();
        std::fs::write(build_v2.join("version.json"), br#"{"version":"0.2.0"}"#).unwrap();

        let staged = crate::updater::stage_local_portable_source(
            &build_v2,
            "0.2.0",
            None,
            &staging_dir,
            true,
        )
        .expect("stage local dev build");
        assert!(
            !crate::updater::staged_update_changes_file(&staged, &app_root, &mihomo_exe),
            "unchanged real mihomo.exe must be detected as identical"
        );
        let apply_out = crate::updater::apply_staged_portable_update_for_version(
            &app_root,
            &shell_exe,
            &staging_dir,
            &backup_dir,
            "0.2.0",
        )
        .expect("swap shell while real mihomo.exe is running and locked!");
        assert!(apply_out.applied);
        assert_eq!(apply_out.files_skipped_unchanged, 1);
        assert_eq!(std::fs::read(&shell_exe).unwrap(), b"NEW_SHELL_V020_SWAPPED");

        // 5. Launch Adapter #2 (new shell) and seamlessly adopt the live Mihomo process.
        let jg2 = Arc::new(JobGuard::new().unwrap());
        let adapter2 = MihomoAdapter::new(jg2).unwrap();
        let taken1 = take_core_handoff_ticket(&run_dir).expect("take ticket #1");
        let (st2, sec2) = adapter2
            .adopt_from_handoff(taken1, None)
            .await
            .expect("adopt real mihomo #1");
        assert!(st2.running);
        assert_eq!(st2.pid, Some(original_pid));
        assert_eq!(sec2, secret);
        assert!(adapter2.fetch_version().await.is_ok());
        verify_echo(&mut tunnel, b"FRAME-03-AFTER-SWAP-1-ADOPTED").await;

        // 6. Prove CONSECUTIVE SECOND zero-downtime handoff (AdoptedLocal -> AdoptedLocal)!
        let ticket2 = adapter2
            .prepare_zero_downtime_handoff(&run_dir, 30)
            .await
            .expect("prepare local handoff #2 from AdoptedLocal");
        assert_eq!(ticket2.pid, original_pid);
        drop(adapter2);
        tokio::time::sleep(Duration::from_millis(250)).await;
        verify_echo(&mut tunnel, b"FRAME-04-DURING-GAP-2").await;

        let jg3 = Arc::new(JobGuard::new().unwrap());
        let adapter3 = MihomoAdapter::new(jg3).unwrap();
        let taken2 = take_core_handoff_ticket(&run_dir).expect("take ticket #2");
        let (st3, _) = adapter3
            .adopt_from_handoff(taken2, None)
            .await
            .expect("adopt real mihomo #2");
        assert!(st3.running);
        assert_eq!(st3.pid, Some(original_pid));
        verify_echo(&mut tunnel, b"FRAME-05-AFTER-SWAP-2-ZERO-DROP").await;

        // 7. Drop armed Adapter #3 WITHOUT preparing handoff -> real mihomo MUST be terminated (0 orphans!).
        drop(adapter3);
        let mut dead = false;
        for _ in 0..30 {
            if !is_runtime_controller_meta_pid_live(original_pid, st1.started_at.as_ref().and_then(|_| None)) {
                dead = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(
            dead,
            "adopted real mihomo pid={original_pid} must be terminated when armed Adapter #3 drops"
        );

        drop(tunnel);
        echo_task.abort();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn helper_service_flags_respect_service_mode_and_error_detail_preserves_code() {
        assert!(should_use_helper_service_flags(true, true, true, false, true));
        assert!(
            !should_use_helper_service_flags(true, true, false, false, true),
            "tun.service_mode=false must disable helper service routing for clean admin-relaunch fallback"
        );
        assert!(!should_use_helper_service_flags(true, false, true, false, true));
        assert!(!should_use_helper_service_flags(true, true, true, true, true));
        assert!(!should_use_helper_service_flags(true, true, true, false, false));
        assert!(!should_use_helper_service_flags(false, true, true, false, true));

        assert_eq!(
            format_helper_rpc_error_detail(Some("ERR:START_FAILED"), Some("core exited")),
            "[ERR:START_FAILED] core exited"
        );
        assert_eq!(
            format_helper_rpc_error_detail(
                Some("ERR:START_FAILED"),
                Some("[ERR:START_FAILED] already tagged")
            ),
            "[ERR:START_FAILED] already tagged"
        );
        assert_eq!(
            format_helper_rpc_error_detail(Some("ERR:TIMEOUT"), None),
            "[ERR:TIMEOUT]"
        );
        assert_eq!(
            format_helper_rpc_error_detail(None, Some("raw msg")),
            "raw msg"
        );

        let mut ring = BoundedOutputRing::new(10);
        ring.push_bytes(b"123456");
        ring.push_bytes(b"7890abcd");
        assert_eq!(ring.snapshot_utf8(), "567890abcd");
        ring.push_bytes(b"XYZ0123456789!");
        assert_eq!(ring.snapshot_utf8(), "123456789!");
    }

    #[tokio::test]
    async fn poll_live_tun_activation_waits_for_delayed_ready_and_short_circuits_only_on_new_errors() {
        use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let job_guard = Arc::new(JobGuard::new().unwrap());
        let adapter = MihomoAdapter::new(job_guard).unwrap();

        // Scenario 1: Delayed TUN ready (simulating cold-boot 0.89s async Wintun startup).
        let listener1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port1 = listener1.local_addr().unwrap().port();
        let hits1 = Arc::new(AtomicUsize::new(0));
        let hits1_srv = Arc::clone(&hits1);
        let srv1 = tokio::spawn(async move {
            for _ in 0..8 {
                let Ok((mut sock, _)) = listener1.accept().await else {
                    break;
                };
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let n = hits1_srv.fetch_add(1, AtomicOrdering::SeqCst) + 1;
                let enabled = n >= 3;
                let body = format!(r#"{{"tun":{{"enable":{enabled}}}}}"#);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        let ring1 = Arc::new(std::sync::Mutex::new(BoundedOutputRing::new(4096)));
        // Pre-seed a historical error line and pass matching baseline count = 1 so it must NOT false-trip.
        ring1
            .lock()
            .unwrap()
            .push_bytes(b"time=\"2026-12-03\" level=error msg=\"Start TUN listening error: stale old error\"\n");
        let base1 = format!("http://127.0.0.1:{port1}");
        let (active1, err1) = adapter
            .poll_live_tun_activation(&base1, "sec", true, false, Some(&ring1), 1, None)
            .await;
        srv1.abort();
        assert!(active1, "TUN must be detected active after delayed async bring-up");
        assert!(err1.is_none());
        assert!(hits1.load(AtomicOrdering::SeqCst) >= 3);

        // Scenario 2: New `Start TUN listening error` triggers immediate fast-fail short-circuit.
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port2 = listener2.local_addr().unwrap().port();
        let srv2 = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener2.accept().await else {
                    break;
                };
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let body = r#"{"tun":{"enable":false}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        let ring2 = Arc::new(std::sync::Mutex::new(BoundedOutputRing::new(4096)));
        ring2.lock().unwrap().push_bytes(
            b"msg=\"Start TUN listening error: stale\"\nmsg=\"Start TUN listening error: configure tun interface: set ipv4 address: The object already exists.\"\n",
        );
        let t0 = Instant::now();
        let base2 = format!("http://127.0.0.1:{port2}");
        let (active2, err2) = adapter
            .poll_live_tun_activation(&base2, "sec", true, false, Some(&ring2), 1, None)
            .await;
        srv2.abort();
        assert!(!active2);
        assert!(
            t0.elapsed() < Duration::from_millis(1000),
            "new TUN error must short-circuit quickly instead of waiting full 6.5s"
        );
        let msg = err2.expect("must capture exact new TUN listening error");
        assert!(
            msg.contains("The object already exists"),
            "unexpected extracted error: {msg}"
        );
    }

    #[test]
    fn stale_group_and_orphan_inner_connection_selectors_target_only_old_exit() {
        let conns = vec![
            ActiveConnection {
                id: "app-old-1".into(),
                conn_type: "Tun".into(),
                chains: vec!["TW04 [A]".into(), "台湾多选组".into()],
                host: "daily-cloudcode-pa.googleapis.com".into(),
                destination_port: "443".into(),
                ..Default::default()
            },
            ActiveConnection {
                id: "app-new-1".into(),
                conn_type: "Tun".into(),
                chains: vec!["台湾02|负载均衡".into(), "台湾多选组".into()],
                host: "daily-cloudcode-pa.googleapis.com".into(),
                destination_port: "443".into(),
                ..Default::default()
            },
            ActiveConnection {
                id: "inner-old-exit".into(),
                conn_type: "Inner".into(),
                chains: vec!["阿里云杭州443".into(), "🔄 预加速自动双活".into()],
                host: "vc.fireduocc.com".into(),
                destination_port: "24744".into(),
                ..Default::default()
            },
            ActiveConnection {
                id: "inner-new-exit".into(),
                conn_type: "Inner".into(),
                chains: vec!["阿里云杭州443".into(), "🔄 预加速自动双活".into()],
                host: "YHTH.SHARKM.XYZ".into(),
                destination_port: "443".into(),
                ..Default::default()
            },
            ActiveConnection {
                id: "inner-doh-direct".into(),
                conn_type: "Inner".into(),
                chains: vec!["DIRECT".into()],
                destination_ip: "223.5.5.5".into(),
                destination_port: "443".into(),
                ..Default::default()
            },
        ];

        assert_eq!(
            select_stale_group_connection_ids(&conns, "台湾多选组", "台湾02|负载均衡"),
            vec!["app-old-1"]
        );
        assert_eq!(
            select_orphan_inner_connection_ids_for_endpoint(&conns, "vc.fireduocc.com", 24744),
            vec!["inner-old-exit"]
        );
        // Must NEVER touch DIRECT DoH Inner tunnels even if server/port matched.
        assert!(
            select_orphan_inner_connection_ids_for_endpoint(&conns, "223.5.5.5", 443).is_empty()
        );
        // Host normalization: trailing dot & IPv6 brackets must match consistently.
        assert_eq!(
            select_orphan_inner_connection_ids_for_endpoint(&conns, "VC.FIREDUOCC.COM.", 24744),
            vec!["inner-old-exit"]
        );
        let ipv6_conns = vec![ActiveConnection {
            id: "inner-v6".into(),
            conn_type: "Inner".into(),
            chains: vec!["阿里云杭州443".into()],
            destination_ip: "2001:db8::1".into(),
            destination_port: "443".into(),
            ..Default::default()
        }];
        assert_eq!(
            select_orphan_inner_connection_ids_for_endpoint(&ipv6_conns, "[2001:DB8::1]", 443),
            vec!["inner-v6"]
        );
    }

    #[test]
    fn extract_tun_timeout_diagnostic_surfaces_last_tun_log_line() {
        assert_eq!(extract_tun_timeout_diagnostic(""), None);
        assert_eq!(extract_tun_timeout_diagnostic("   \n\t\n"), None);

        let raw = concat!(
            "time=\"2026-12-07T08:15:21Z\" level=info msg=\"RESTful API listening at: 127.0.0.1:29090\"\n",
            "time=\"2026-12-07T08:15:21Z\" level=info msg=\"[TUN] default interface changed by monitor, => WLAN\"\n",
            "time=\"2026-12-07T08:15:22Z\" level=info msg=\"Start initial compatible provider default\"\n"
        );
        let diag = extract_tun_timeout_diagnostic(raw).expect("must extract last [TUN] line");
        assert!(diag.contains("TUN activation timed out"));
        assert!(diag.contains("[TUN] default interface changed by monitor"));
    }

    #[tokio::test]
    async fn loopback_controller_liveness_validates_secret_status_and_version_strictly() {
        use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let secret = generate_controller_secret();
        let expected_auth = format!("Bearer {secret}");
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);
        let auth_srv = expected_auth.clone();

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let mut raw_bytes = Vec::with_capacity(1024);
                let mut chunk = [0u8; 1024];
                loop {
                    let n = socket.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    raw_bytes.extend_from_slice(&chunk[..n]);
                    if raw_bytes.windows(4).any(|w| w == b"\r\n\r\n") || raw_bytes.len() >= 8192 {
                        break;
                    }
                }
                if raw_bytes.is_empty() {
                    continue;
                }
                let req = String::from_utf8_lossy(&raw_bytes);
                let step = hits_srv.fetch_add(1, AtomicOrdering::SeqCst);
                let (status_line, body) = if !req.contains(&auth_srv) {
                    ("HTTP/1.1 401 Unauthorized", "")
                } else {
                    match step {
                        // Step 0: valid HTTP 200 with matching version
                        0 => ("HTTP/1.1 200 OK", r#"{"version":"v1.19.10"}"#),
                        // Step 1: valid HTTP 200 with no cached_version constraint
                        1 => ("HTTP/1.1 200 OK", r#"{"version":"v1.19.10"}"#),
                        // Step 2: mismatched version -> must reject
                        2 => ("HTTP/1.1 200 OK", r#"{"version":"v1.18.0"}"#),
                        // Step 3: empty version string -> must reject
                        3 => ("HTTP/1.1 200 OK", r#"{"version":"   "}"#),
                        // Step 4: non-200 HTTP 204 -> must reject
                        4 => ("HTTP/1.1 204 No Content", ""),
                        // Step 5: non-JSON body -> must reject
                        _ => ("HTTP/1.1 200 OK", "not-json"),
                    }
                };
                let resp = format!(
                    "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(resp.as_bytes()).await;
            }
        });

        let guard = Arc::new(JobGuard::new().unwrap());
        let adapter = MihomoAdapter::new(guard).unwrap();

        // Empty or whitespace-only secret MUST be rejected before touching loopback.
        assert!(
            !adapter
                .probe_loopback_controller_alive("127.0.0.1", port, "", Some("v1.19.10"), Duration::from_millis(600))
                .await
        );
        assert!(
            !adapter
                .probe_loopback_controller_alive("127.0.0.1", port, "   \t ", Some("v1.19.10"), Duration::from_millis(600))
                .await
        );
        assert_eq!(hits.load(AtomicOrdering::SeqCst), 0, "empty secret must fail closed without HTTP call");

        // Non-loopback host or port 0 MUST fail closed without HTTP call.
        assert!(
            !adapter
                .probe_loopback_controller_alive("192.0.2.10", port, &secret, Some("v1.19.10"), Duration::from_millis(600))
                .await
        );
        assert!(
            !adapter
                .probe_loopback_controller_alive("127.0.0.1", 0, &secret, Some("v1.19.10"), Duration::from_millis(600))
                .await
        );
        assert_eq!(hits.load(AtomicOrdering::SeqCst), 0);

        // Step 0: valid HTTP 200 + matching cached_version -> true.
        assert!(
            adapter
                .probe_loopback_controller_alive("127.0.0.1", port, &secret, Some("v1.19.10"), Duration::from_millis(600))
                .await
        );
        // Step 1: valid HTTP 200 + cached_version=None -> true.
        assert!(
            adapter
                .probe_loopback_controller_alive("127.0.0.1", port, &secret, None, Duration::from_millis(600))
                .await
        );
        // Step 2: version mismatch -> false.
        assert!(
            !adapter
                .probe_loopback_controller_alive("127.0.0.1", port, &secret, Some("v1.19.10"), Duration::from_millis(600))
                .await
        );
        // Step 3: blank version -> false.
        assert!(
            !adapter
                .probe_loopback_controller_alive("127.0.0.1", port, &secret, None, Duration::from_millis(600))
                .await
        );
        // Step 4: HTTP 204 (non-200) -> false.
        assert!(
            !adapter
                .probe_loopback_controller_alive("127.0.0.1", port, &secret, None, Duration::from_millis(600))
                .await
        );
        // Step 5: malformed JSON -> false.
        assert!(
            !adapter
                .probe_loopback_controller_alive("127.0.0.1", port, &secret, None, Duration::from_millis(600))
                .await
        );
        // Wrong Bearer secret (401) -> false.
        assert!(
            !adapter
                .probe_loopback_controller_alive("127.0.0.1", port, "wrong-secret", Some("v1.19.10"), Duration::from_millis(600))
                .await
        );

        server.abort();
    }

    #[tokio::test]
    async fn service_liveness_uses_loopback_only_on_rpc_error_and_never_masks_explicit_exit() {
        use crate::core_adapter::helper_service::HelperRpcResponse;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let secret = generate_controller_secret();
        let expected_auth = format!("Bearer {secret}");
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let mut raw_bytes = Vec::with_capacity(1024);
                let mut chunk = [0u8; 1024];
                loop {
                    let n = socket.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    raw_bytes.extend_from_slice(&chunk[..n]);
                    if raw_bytes.windows(4).any(|w| w == b"\r\n\r\n") || raw_bytes.len() >= 8192 {
                        break;
                    }
                }
                if raw_bytes.is_empty() {
                    continue;
                }
                let req = String::from_utf8_lossy(&raw_bytes);
                let (status_line, body) = if req.contains(&expected_auth) {
                    ("HTTP/1.1 200 OK", r#"{"version":"v1.19.10"}"#)
                } else {
                    ("HTTP/1.1 401 Unauthorized", "")
                };
                let resp = format!(
                    "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(resp.as_bytes()).await;
            }
        });

        let dir = std::env::temp_dir().join(format!(
            "catcloud-mihomo-svc-liveness-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let guard = Arc::new(JobGuard::new().unwrap());
        let adapter = MihomoAdapter::new(guard).unwrap();
        {
            let mut st = adapter.state.lock().await;
            st.managed_process = Some(ManagedCoreProcess::Service {
                pid: 4242,
                process_start_time_unix: Some(1_764_500_000),
                working_dir: dir.clone(),
                config_path: dir.join("runtime.yaml"),
            });
            st.pid = Some(4242);
            st.working_dir = Some(dir.clone());
            st.controller_host = "127.0.0.1".to_string();
            st.controller_port = port;
            st.controller_secret = secret.clone();
            st.version = Some("v1.19.10".to_string());
            st.tun_active_in_core = true;
            st.detach_on_drop = true;
        }
        adapter
            .managed_service_process_flag
            .store(true, Ordering::Release);

        let snap = ServiceProbeSnapshot {
            pid: 4242,
            working_dir: dir.clone(),
            controller_host: "127.0.0.1".to_string(),
            controller_port: port,
            controller_secret: secret.clone(),
            cached_version: Some("v1.19.10".to_string()),
        };

        // 1. Named Pipe transient Err(_) + healthy authenticated loopback /version -> Alive,
        //    preserving cached running state and zero crash evidence.
        let outcome_err_alive = adapter
            .evaluate_service_liveness_result(
                &snap,
                Err(CatError::Core("named pipe timeout".into())),
                Duration::from_millis(600),
            )
            .await;
        assert_eq!(outcome_err_alive, ServiceLivenessOutcome::Alive);
        let cached_ok = adapter.cached_runtime_status(true).await;
        assert!(cached_ok.running);
        assert!(cached_ok.managed_by_service);
        assert!(cached_ok.tun_active_in_core);
        assert_eq!(cached_ok.pid, Some(4242));

        // 2. Helper RPC `ok: false` (non-transport error) MUST NOT fall back to loopback HTTP.
        let outcome_not_ok = adapter
            .evaluate_service_liveness_result(
                &snap,
                Ok(HelperRpcResponse {
                    ok: false,
                    error: Some("unauthorized".into()),
                    ..Default::default()
                }),
                Duration::from_millis(600),
            )
            .await;
        assert_eq!(outcome_not_ok, ServiceLivenessOutcome::UnconfirmedDead);
        assert!(
            adapter.state.lock().await.last_unexpected_exit.is_none(),
            "non-ok RPC must not fabricate crash evidence"
        );

        // 3. Helper RPC explicitly reporting stopped (`running=Some(false)`) MUST NEVER fall back
        //    to loopback HTTP even while mock HTTP server is still responding 200.
        let outcome_exited = adapter
            .evaluate_service_liveness_result(
                &snap,
                Ok(HelperRpcResponse {
                    ok: true,
                    running: Some(false),
                    pid: None,
                    stderr_tail: Some("fatal: wintun ring closed".into()),
                    ..Default::default()
                }),
                Duration::from_millis(600),
            )
            .await;
        assert_eq!(outcome_exited, ServiceLivenessOutcome::ConfirmedExited);
        assert!(!adapter.has_managed_service_process());

        // Atomic `probe_managed_liveness()` consumes the captured crash evidence in one pass.
        let (alive_after, ev_after) = adapter.probe_managed_liveness().await;
        assert!(!alive_after);
        let ev = ev_after.expect("crash evidence must be returned atomically");
        assert_eq!(ev.pid, Some(4242));
        assert!(
            ev.stderr_tail
                .as_deref()
                .is_some_and(|t| t.contains("wintun ring closed"))
        );
        // Consumed once; second probe returns no duplicate evidence.
        assert_eq!(adapter.probe_managed_liveness().await, (false, None));

        // 4. Helper RPC reporting mismatched PID (`pid=Some(9999)`) also NEVER falls back.
        {
            let mut st = adapter.state.lock().await;
            st.managed_process = Some(ManagedCoreProcess::Service {
                pid: 4242,
                process_start_time_unix: Some(1_764_500_000),
                working_dir: dir.clone(),
                config_path: dir.join("runtime.yaml"),
            });
            st.pid = Some(4242);
        }
        let outcome_pid_mismatch = adapter
            .evaluate_service_liveness_result(
                &snap,
                Ok(HelperRpcResponse {
                    ok: true,
                    running: Some(true),
                    pid: Some(9999),
                    ..Default::default()
                }),
                Duration::from_millis(600),
            )
            .await;
        assert_eq!(outcome_pid_mismatch, ServiceLivenessOutcome::ConfirmedExited);
        assert_eq!(
            adapter
                .probe_managed_liveness()
                .await
                .1
                .and_then(|e| e.pid),
            Some(4242)
        );

        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_local_controller_probe_host_maps_wildcards_while_keeping_metadata_strict() {
        assert_eq!(normalize_loopback_controller_host("0.0.0.0"), None);
        assert_eq!(normalize_loopback_controller_host("::"), None);
        assert_eq!(resolve_local_controller_probe_host("127.0.0.1"), Some("127.0.0.1"));
        assert_eq!(resolve_local_controller_probe_host("0.0.0.0"), Some("127.0.0.1"));
        assert_eq!(resolve_local_controller_probe_host("::1"), Some("::1"));
        assert_eq!(resolve_local_controller_probe_host("[::]"), Some("::1"));
        assert_eq!(resolve_local_controller_probe_host("::"), Some("::1"));
        assert_eq!(resolve_local_controller_probe_host("localhost"), Some("localhost"));
        assert_eq!(resolve_local_controller_probe_host("192.168.1.10"), None);
    }
}
