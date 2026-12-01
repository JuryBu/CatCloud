//! Protected Mihomo core lifecycle manager for `catcloud-service`.
//!
//! Enforces strict runtime isolation:
//! - Runs `mihomo.exe` exclusively inside the protected `<service_root>\runtime\` directory.
//! - Synchronizes only whitelisted GeoData files (`<= 64 MiB`, non-reparse) read-only.
//! - Runs every config through the YAML AST sanitizer before writing `<runtime>\runtime.yaml`.
//! - Hosts a per-core filtered HTTP/WS proxy on `127.0.0.1:<controller_port>` forwarding to a
//!   service-private ephemeral internal port and secret.
//! - Spawns each core suspended (`CREATE_SUSPENDED | CREATE_NO_WINDOW`), attempts to drop
//!   redundant high-impact token privileges, binds to a dedicated anonymous Job Object
//!   (`KILL_ON_JOB_CLOSE | DIE_ON_UNHANDLED_EXCEPTION | UILIMIT_ALL`), and resumes.
//! - Captures merged `stdout+stderr` into a 16 KiB in-memory ring buffer (zero writes to user dirs).
//! - Runs an event-driven `OpenProcess(SYNCHRONIZE)` + `WaitForMultipleObjects` owner watchdog
//!   for sub-10ms orphan reclamation.

#![cfg(windows)]

use crate::pe_check::{
    ALLOWED_GEODATA_FILES, MAX_GEODATA_FILE_BYTES, validate_user_config_paths_syntax,
};
use crate::protocol::{
    HANDOFF_TOKEN_HEX_LEN, MAX_HANDOFF_GRACE_SECS, MIN_HANDOFF_GRACE_SECS, compute_sha256_file,
    constant_time_token_eq, generate_random_hex, is_valid_hex_token, quote_win32_arg,
};
use crate::proxy::{
    FilteredProxyHandle, internal_patch_disable_tun, internal_put_reload_config,
};
use crate::win_acl::{
    OwnedHandle, SendHandle, ensure_dir_no_reparse_unprivileged, ensure_protected_dir_elevated,
    open_path_no_reparse, os_to_wide_null, paths_equal_ci, paths_strictly_contained_ci,
    read_file_no_reparse_bounded, strip_verbatim_prefix, to_wide_null,
    verify_existing_path_no_reparse, write_protected_file_atomic,
};
use crate::yaml_guard::{
    MAX_YAML_BYTES, SanitizeYamlOptions, clamp_gogc, clamp_gomemlimit_mib, sanitize_runtime_yaml,
    validate_client_controller_port,
};
use chrono::Utc;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, VecDeque};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::TcpListener as StdTcpListener;
use std::os::windows::io::FromRawHandle;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::sync::Mutex as AsyncMutex;
use windows_sys::Win32::Foundation::{
    DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION,
    ERROR_USER_MAPPED_FILE, FILETIME, GENERIC_READ, GENERIC_WRITE, GetLastError, HANDLE,
    HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, LUID, STILL_ACTIVE, SetHandleInformation,
    WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, DuplicateTokenEx, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW,
    SE_PRIVILEGE_REMOVED, SECURITY_ATTRIBUTES, SecurityImpersonation, TOKEN_ADJUST_PRIVILEGES,
    TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_PRIVILEGES, TOKEN_QUERY, TokenPrimary,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, GetFileInformationByHandle, MOVEFILE_REPLACE_EXISTING,
    MOVEFILE_WRITE_THROUGH, MoveFileExW, OPEN_EXISTING,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_BASIC_UI_RESTRICTIONS,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectBasicUIRestrictions,
    JobObjectExtendedLimitInformation, SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateEventW,
    CreateProcessAsUserW, CreateProcessW, GetCurrentProcess, GetExitCodeProcess, GetProcessTimes,
    INFINITE, OpenProcess, OpenProcessToken, PROCESS_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, ResumeThread, STARTF_USESTDHANDLES,
    STARTUPINFOW, SetEvent, TerminateProcess, WaitForMultipleObjects, WaitForSingleObject,
};

const STDERR_RING_CAPACITY: usize = 16 * 1024;
const JOB_OBJECT_UILIMIT_ALL: u32 = 0x0000_00FF;
const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
const RUNTIME_PROTECTED_DIR_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
const RUNTIME_PROTECTED_FILE_SDDL: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)";

/// High-impact privileges stripped from the `mihomo.exe` primary token whenever running as SYSTEM.
const PRIVILEGES_TO_STRIP: &[&str] = &[
    "SeDebugPrivilege",
    "SeTakeOwnershipPrivilege",
    "SeBackupPrivilege",
    "SeRestorePrivilege",
    "SeTcbPrivilege",
    "SeAssignPrimaryTokenPrivilege",
    "SeCreateTokenPrivilege",
    "SeImpersonatePrivilege",
    "SeSystemtimePrivilege",
    "SeShutdownPrivilege",
    "SeManageVolumePrivilege",
];

/// Whitelisted base system environment variable keys passed through to `mihomo.exe`.
const ALLOWED_SYSTEM_ENV_KEYS: &[&str] = &[
    "COMSPEC",
    "NUMBER_OF_PROCESSORS",
    "OS",
    "PATHEXT",
    "PROCESSOR_ARCHITECTURE",
    "ProgramData",
    "SystemDrive",
    "SystemRoot",
    "WINDIR",
];

/// Bounded in-memory ring buffer capturing `mihomo.exe` merged stdout+stderr without touching user disks.
#[derive(Debug)]
pub struct StderrRingBuffer {
    buf: VecDeque<u8>,
    capacity: usize,
    total_written: u64,
}

impl StderrRingBuffer {
    pub fn new(capacity: usize) -> Self {
        Self {
            buf: VecDeque::with_capacity(capacity.min(4096)),
            capacity,
            total_written: 0,
        }
    }

    pub fn clear(&mut self) {
        self.buf.clear();
        self.total_written = 0;
    }

    pub fn total_written(&self) -> u64 {
        self.total_written
    }

    pub fn push_bytes(&mut self, data: &[u8]) {
        if self.capacity == 0 || data.is_empty() {
            return;
        }
        self.total_written = self.total_written.saturating_add(data.len() as u64);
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

    pub fn snapshot_utf8(&self) -> String {
        let bytes: Vec<u8> = self.buf.iter().copied().collect();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    /// Return only bytes written after `since_written` (clamped to current ring buffer bounds).
    pub fn snapshot_since_utf8(&self, since_written: u64) -> String {
        let delta = self.total_written.saturating_sub(since_written) as usize;
        if delta == 0 || self.buf.is_empty() {
            return String::new();
        }
        let take = delta.min(self.buf.len());
        let skip = self.buf.len() - take;
        let bytes: Vec<u8> = self.buf.iter().skip(skip).copied().collect();
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

/// Parameters required to start a managed Mihomo core.
pub struct StartCoreInput {
    pub working_dir: String,
    pub config_path: String,
    pub controller_port: u16,
    pub client_controller_secret: String,
    pub expected_mihomo_sha256: Option<String>,
    pub gomemlimit_mib: u64,
    pub gogc: u32,
    pub watch_owner_pid: bool,
    pub client_pid: u32,
}

/// Parameters required to hot-reload a managed Mihomo core.
pub struct ReloadCoreInput {
    pub working_dir: String,
    pub config_path: String,
    pub next_controller_secret: Option<String>,
    pub expected_pid: Option<u32>,
}

/// Parameters required to stop a managed Mihomo core.
pub struct StopCoreInput {
    pub disable_tun_first: bool,
    pub expected_pid: Option<u32>,
    pub expected_working_dir: Option<String>,
}

/// Parameters required to arm a bounded zero-downtime core handoff window.
pub struct PrepareHandoffInput {
    pub expected_pid: Option<u32>,
    pub expected_working_dir: Option<String>,
    pub grace_secs: u64,
}

/// Parameters required for a newly launched desktop shell to claim a live core handoff.
pub struct ClaimHandoffInput {
    pub handoff_token: String,
    pub next_controller_secret: String,
    pub expected_working_dir: Option<String>,
    pub watch_owner_pid: bool,
    pub client_pid: u32,
}

struct PendingHandoffState {
    token: String,
    expires_at: std::time::Instant,
    working_dir: String,
}

/// Snapshot of a running managed core reported to RPC callers.
#[derive(Debug, Clone)]
pub struct CoreStatusSnapshot {
    pub running: bool,
    pub pid: Option<u32>,
    pub process_start_time_unix: Option<u64>,
    pub working_dir: Option<String>,
    pub config_path: Option<String>,
    pub controller_port: Option<u16>,
    pub started_at: Option<String>,
}

/// Structured runtime operation error mapping directly to RPC `code` + `error`
/// (with optional current-attempt `stderr_tail` attached only when a core was actually spawned/reloaded).
#[derive(Debug, Clone)]
pub struct RuntimeError {
    pub code: &'static str,
    pub message: String,
    pub stderr_tail: Option<String>,
}

impl RuntimeError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            stderr_tail: None,
        }
    }

    pub fn with_stderr_tail(mut self, tail: String) -> Self {
        if !tail.trim().is_empty() {
            self.stderr_tail = Some(tail);
        }
        self
    }
}

struct RunningCoreInstance {
    pid: u32,
    process_start_time_unix: u64,
    working_dir: String,
    config_path: String,
    client_controller_port: u16,
    internal_controller_port: u16,
    internal_controller_secret: String,
    started_at: String,
    job_handle: SendHandle,
    process_handle: SendHandle,
    core_alive: Arc<AtomicBool>,
    stopping: Arc<AtomicBool>,
    output_thread: Option<std::thread::JoinHandle<()>>,
    proxy: FilteredProxyHandle,
    watchdog_cancel: Option<SendHandle>,
    watchdog_thread: Option<std::thread::JoinHandle<()>>,
    pending_handoff: Option<PendingHandoffState>,
}

impl RunningCoreInstance {
    fn is_process_alive(&self) -> bool {
        // SAFETY: Non-blocking liveness poll (`timeout = 0`) on owned process handle.
        let alive = unsafe { WaitForSingleObject(self.process_handle.0, 0) == WAIT_TIMEOUT };
        if !alive {
            self.core_alive.store(false, Ordering::Release);
        }
        alive
    }

    fn snapshot(&self) -> CoreStatusSnapshot {
        CoreStatusSnapshot {
            running: true,
            pid: Some(self.pid),
            process_start_time_unix: Some(self.process_start_time_unix),
            working_dir: Some(self.working_dir.clone()),
            config_path: Some(self.config_path.clone()),
            controller_port: Some(self.client_controller_port),
            started_at: Some(self.started_at.clone()),
        }
    }
}

/// Serialized lifecycle manager for the service-hosted Mihomo core.
pub struct CoreRuntimeManager {
    runtime_root: PathBuf,
    mihomo_exe: PathBuf,
    test_mode: bool,
    authorized_user_sid: String,
    op_lock: Arc<AsyncMutex<()>>,
    active: Arc<AsyncMutex<Option<RunningCoreInstance>>>,
    stderr_ring: Arc<StdMutex<StderrRingBuffer>>,
}

impl CoreRuntimeManager {
    pub fn new(
        service_root: PathBuf,
        mihomo_exe: PathBuf,
        authorized_user_sid: String,
        test_mode: bool,
    ) -> Self {
        Self {
            runtime_root: service_root.join("runtime"),
            mihomo_exe,
            test_mode,
            authorized_user_sid,
            op_lock: Arc::new(AsyncMutex::new(())),
            active: Arc::new(AsyncMutex::new(None)),
            stderr_ring: Arc::new(StdMutex::new(StderrRingBuffer::new(STDERR_RING_CAPACITY))),
        }
    }

    pub fn stderr_tail(&self) -> String {
        self.stderr_ring
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .snapshot_utf8()
    }

    /// Return current core status, cleaning up stale state & proxy if the process exited.
    pub async fn status(&self) -> CoreStatusSnapshot {
        let mut stale: Option<RunningCoreInstance> = None;
        let snap = {
            let mut guard = self.active.lock().await;
            if let Some(inst) = guard.as_ref() {
                if inst.is_process_alive() {
                    inst.snapshot()
                } else {
                    stale = guard.take();
                    CoreStatusSnapshot {
                        running: false,
                        pid: None,
                        process_start_time_unix: None,
                        working_dir: None,
                        config_path: None,
                        controller_port: None,
                        started_at: None,
                    }
                }
            } else {
                CoreStatusSnapshot {
                    running: false,
                    pid: None,
                    process_start_time_unix: None,
                    working_dir: None,
                    config_path: None,
                    controller_port: None,
                    started_at: None,
                }
            }
        };

        if let Some(dead) = stale {
            teardown_instance(dead, false, false).await;
        }
        snap
    }

    /// Start (or idempotently replace) the managed Mihomo core inside `<service_root>\runtime\`.
    pub async fn start_core(
        self: &Arc<Self>,
        input: StartCoreInput,
    ) -> Result<CoreStatusSnapshot, RuntimeError> {
        let _op_guard = self.op_lock.lock().await;

        // 1. Validate port and client controller secret.
        let client_port = validate_client_controller_port(input.controller_port)
            .map_err(|e| RuntimeError::new(e.code, e.message))?;
        if input.client_controller_secret.trim().is_empty() {
            return Err(RuntimeError::new(
                "ERR:BAD_REQUEST",
                "client_controller_secret must not be empty",
            ));
        }

        // 2. Verify protected mihomo.exe exists (no reparse) and matches expected SHA-256 if given.
        verify_existing_path_no_reparse(&self.mihomo_exe)
            .map_err(|e| RuntimeError::new("ERR:START_FAILED", format!("mihomo.exe invalid: {e}")))?;
        if let Some(ref expected_hash) = input.expected_mihomo_sha256 {
            let expected_trimmed = expected_hash.trim();
            if !expected_trimmed.is_empty() {
                let actual = compute_sha256_file(&self.mihomo_exe).map_err(|e| {
                    RuntimeError::new(
                        "ERR:START_FAILED",
                        format!("failed to hash managed mihomo.exe: {e}"),
                    )
                })?;
                if !actual.eq_ignore_ascii_case(expected_trimmed) {
                    return Err(RuntimeError::new(
                        "ERR:CORE_MISMATCH",
                        "managed mihomo.exe SHA-256 does not match expected_mihomo_sha256",
                    ));
                }
            }
        }

        // 3. Strictly validate user working_dir & config_path (syntax + reparse + drive + containment).
        let (final_working_dir, final_config_path) =
            validate_and_resolve_user_paths(&input.working_dir, &input.config_path)?;

        // 4. Read raw YAML in a single non-reparse bounded open.
        let raw_yaml = read_file_no_reparse_bounded(&final_config_path, MAX_YAML_BYTES)
            .map_err(|e| RuntimeError::new("ERR:UNSAFE_CONFIG_PATH", e))?;

        // 5. Pick ephemeral internal loopback port & high-entropy internal secret, then sanitize YAML.
        let internal_port = pick_ephemeral_loopback_port()
            .map_err(|e| RuntimeError::new("ERR:START_FAILED", e))?;
        let internal_secret = generate_random_hex(32)
            .map_err(|e| RuntimeError::new("ERR:START_FAILED", e))?;
        let sanitized_yaml = sanitize_runtime_yaml(
            &raw_yaml,
            &SanitizeYamlOptions {
                internal_controller_port: internal_port,
                internal_controller_secret: &internal_secret,
            },
        )
        .map_err(|e| RuntimeError::new(e.code, e.message))?;

        // 6. Capture owner process SYNCHRONIZE handle BEFORE launching core if watchdog requested.
        let owner_handle_opt = if input.watch_owner_pid {
            if input.client_pid == 0 {
                return Err(RuntimeError::new(
                    "ERR:START_FAILED",
                    "cannot enable owner watchdog with client PID 0",
                ));
            }
            // SAFETY: Acquires SYNCHRONIZE-only wait handle on authenticated pipe client process.
            let raw_owner = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, input.client_pid) };
            if raw_owner.is_null() {
                let err = unsafe { GetLastError() };
                return Err(RuntimeError::new(
                    "ERR:START_FAILED",
                    format!(
                        "failed to open owner process pid={} for watchdog (win32_err={err})",
                        input.client_pid
                    ),
                ));
            }
            Some(SendHandle(raw_owner))
        } else {
            None
        };

        // 7. Stop any previously running core idempotently so client_port is cleanly freed.
        let prev = {
            let mut guard = self.active.lock().await;
            guard.take()
        };
        if let Some(old_inst) = prev {
            teardown_instance(old_inst, true, true).await;
        }

        // 8. Prepare protected `<service_root>\runtime\` & `\tmp`, sync whitelisted GeoData,
        //    and write sanitized `<runtime>\runtime.yaml`.
        self.prepare_runtime_directories()?;
        sync_whitelisted_geodata(
            &final_working_dir,
            &self.runtime_root,
            self.test_mode,
            &self.authorized_user_sid,
            false,
        )?;

        let runtime_yaml_path = self.runtime_root.join("runtime.yaml");
        let yaml_sddl = self.runtime_file_sddl();
        write_protected_file_atomic(
            &runtime_yaml_path,
            sanitized_yaml.as_bytes(),
            &yaml_sddl,
            !self.test_mode,
        )
        .map_err(|e| RuntimeError::new("ERR:START_FAILED", e))?;

        // 9. Reset output ring buffer and start filtered HTTP/WS proxy on client_port with
        //    lock-free core liveness awareness (immediate 503 if the core exits prematurely).
        {
            let mut ring = self.stderr_ring.lock().unwrap_or_else(|e| e.into_inner());
            ring.clear();
        }
        let core_alive = Arc::new(AtomicBool::new(true));
        let stopping = Arc::new(AtomicBool::new(false));
        let core_alive_for_proxy = Arc::clone(&core_alive);
        let liveness_probe: crate::proxy::CoreLivenessProbe =
            Arc::new(move || core_alive_for_proxy.load(Ordering::Acquire));

        let proxy = FilteredProxyHandle::start_with_liveness(
            client_port,
            internal_port,
            input.client_controller_secret.clone(),
            internal_secret.clone(),
            Some(liveness_probe),
        )
        .await
        .map_err(|e| RuntimeError::new("ERR:START_FAILED", e))?;

        // 10. Spawn `mihomo.exe` suspended -> Job Object -> ResumeThread.
        let gomemlimit = clamp_gomemlimit_mib(input.gomemlimit_mib);
        let gogc = clamp_gogc(input.gogc);
        let spawned = match spawn_managed_mihomo(
            &self.mihomo_exe,
            &self.runtime_root,
            &runtime_yaml_path,
            gomemlimit,
            gogc,
            Arc::clone(&self.stderr_ring),
            Arc::clone(&core_alive),
            Arc::clone(&stopping),
        ) {
            Ok(s) => s,
            Err(e) => {
                stopping.store(true, Ordering::Release);
                core_alive.store(false, Ordering::Release);
                proxy.shutdown().await;
                return Err(RuntimeError::new("ERR:START_FAILED", e).with_stderr_tail(self.stderr_tail()));
            }
        };

        let pid = spawned.pid;
        let process_start_time_unix = spawned.process_start_time_unix;
        let started_at = Utc::now().to_rfc3339();

        // 11. Arm event-driven owner watchdog if requested.
        let (watchdog_cancel, watchdog_thread) = if let Some(owner_handle) = owner_handle_opt {
            match spawn_owner_watchdog(
                Arc::clone(self),
                pid,
                owner_handle,
                tokio::runtime::Handle::current(),
            ) {
                Ok((cancel, thread)) => (Some(cancel), Some(thread)),
                Err(e) => {
                    stopping.store(true, Ordering::Release);
                    core_alive.store(false, Ordering::Release);
                    unsafe {
                        let _ = TerminateJobObject(spawned.job_handle.0, 1);
                    }
                    if let Some(out_t) = spawned.output_thread {
                        let _ = tokio::task::spawn_blocking(move || {
                            let _ = out_t.join();
                        })
                        .await;
                    }
                    proxy.shutdown().await;
                    return Err(RuntimeError::new("ERR:START_FAILED", e).with_stderr_tail(self.stderr_tail()));
                }
            }
        } else {
            (None, None)
        };

        let inst = RunningCoreInstance {
            pid,
            process_start_time_unix,
            working_dir: final_working_dir.to_string_lossy().into_owned(),
            config_path: final_config_path.to_string_lossy().into_owned(),
            client_controller_port: client_port,
            internal_controller_port: internal_port,
            internal_controller_secret: internal_secret,
            started_at,
            job_handle: spawned.job_handle,
            process_handle: spawned.process_handle,
            core_alive,
            stopping,
            output_thread: spawned.output_thread,
            proxy,
            watchdog_cancel,
            watchdog_thread,
            pending_handoff: None,
        };
        let snap = inst.snapshot();

        let mut guard = self.active.lock().await;
        *guard = Some(inst);
        Ok(snap)
    }

    /// Hot-reload the running Mihomo core via YAML AST sanitization, protected `runtime.yaml`
    /// replacement, internal loopback `PUT /configs?force=true`, and atomic proxy secret rotation.
    pub async fn reload_core(
        &self,
        input: ReloadCoreInput,
    ) -> Result<CoreStatusSnapshot, RuntimeError> {
        let _op_guard = self.op_lock.lock().await;

        let (internal_port, internal_secret, current_pid) = {
            let mut guard = self.active.lock().await;
            let Some(inst) = guard.as_ref() else {
                return Err(RuntimeError::new(
                    "ERR:NOT_RUNNING",
                    "no managed core is currently running",
                ));
            };
            if !inst.is_process_alive() {
                let dead = guard.take();
                drop(guard);
                if let Some(d) = dead {
                    teardown_instance(d, false, false).await;
                }
                return Err(
                    RuntimeError::new("ERR:NOT_RUNNING", "managed core process has already exited")
                        .with_stderr_tail(self.stderr_tail()),
                );
            }
            if let Some(exp_pid) = input.expected_pid {
                if inst.pid != exp_pid {
                    return Err(RuntimeError::new(
                        "ERR:NOT_RUNNING",
                        format!(
                            "running core pid {} does not match expected_pid {exp_pid}",
                            inst.pid
                        ),
                    ));
                }
            }
            (
                inst.internal_controller_port,
                inst.internal_controller_secret.clone(),
                inst.pid,
            )
        };

        let (final_working_dir, final_config_path) =
            validate_and_resolve_user_paths(&input.working_dir, &input.config_path)?;
        let raw_yaml = read_file_no_reparse_bounded(&final_config_path, MAX_YAML_BYTES)
            .map_err(|e| RuntimeError::new("ERR:UNSAFE_CONFIG_PATH", e))?;
        let sanitized_yaml = sanitize_runtime_yaml(
            &raw_yaml,
            &SanitizeYamlOptions {
                internal_controller_port: internal_port,
                internal_controller_secret: &internal_secret,
            },
        )
        .map_err(|e| RuntimeError::new(e.code, e.message))?;

        self.prepare_runtime_directories()?;
        sync_whitelisted_geodata(
            &final_working_dir,
            &self.runtime_root,
            self.test_mode,
            &self.authorized_user_sid,
            true,
        )?;

        let runtime_yaml_path = self.runtime_root.join("runtime.yaml");
        let yaml_sddl = self.runtime_file_sddl();
        write_protected_file_atomic(
            &runtime_yaml_path,
            sanitized_yaml.as_bytes(),
            &yaml_sddl,
            !self.test_mode,
        )
        .map_err(|e| RuntimeError::new("ERR:RELOAD_FAILED", e))?;

        let ring_mark = self
            .stderr_ring
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .total_written();

        internal_put_reload_config(
            internal_port,
            &internal_secret,
            &runtime_yaml_path,
            Duration::from_secs(4),
        )
        .await
        .map_err(|e| {
            let delta_tail = self
                .stderr_ring
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .snapshot_since_utf8(ring_mark);
            RuntimeError::new("ERR:RELOAD_FAILED", e).with_stderr_tail(delta_tail)
        })?;

        let mut guard = self.active.lock().await;
        let Some(inst) = guard.as_mut() else {
            return Err(RuntimeError::new(
                "ERR:NOT_RUNNING",
                "managed core stopped during reload",
            ));
        };
        if inst.pid != current_pid {
            return Err(RuntimeError::new(
                "ERR:RELOAD_FAILED",
                "managed core changed during reload",
            ));
        }
        if let Some(next_secret) = input
            .next_controller_secret
            .filter(|s| !s.trim().is_empty())
        {
            inst.proxy.rotate_client_secret(next_secret).await;
        }
        inst.working_dir = final_working_dir.to_string_lossy().into_owned();
        inst.config_path = final_config_path.to_string_lossy().into_owned();
        Ok(inst.snapshot())
    }

    /// Stop the managed Mihomo core, honoring optional `expected_pid` and `expected_working_dir`
    /// guards so unrelated instances cannot kill another instance's core.
    pub async fn stop_core(&self, input: StopCoreInput) -> (CoreStatusSnapshot, Option<u32>) {
        let _op_guard = self.op_lock.lock().await;

        let to_stop = {
            let mut guard = self.active.lock().await;
            let alive = match guard.as_ref() {
                None => {
                    return (
                        CoreStatusSnapshot {
                            running: false,
                            pid: None,
                            process_start_time_unix: None,
                            working_dir: None,
                            config_path: None,
                            controller_port: None,
                            started_at: None,
                        },
                        None,
                    );
                }
                Some(inst) => inst.is_process_alive(),
            };

            // If process already died, clean up regardless of filters.
            if !alive {
                let dead = guard.take();
                drop(guard);
                if let Some(d) = dead {
                    let old_pid = d.pid;
                    teardown_instance(d, false, false).await;
                    return (
                        CoreStatusSnapshot {
                            running: false,
                            pid: None,
                            process_start_time_unix: None,
                            working_dir: None,
                            config_path: None,
                            controller_port: None,
                            started_at: None,
                        },
                        Some(old_pid),
                    );
                }
                return (
                    CoreStatusSnapshot {
                        running: false,
                        pid: None,
                        process_start_time_unix: None,
                        working_dir: None,
                        config_path: None,
                        controller_port: None,
                        started_at: None,
                    },
                    None,
                );
            }

            if let Some(inst) = guard.as_ref() {
                if let Some(exp_pid) = input.expected_pid {
                    if inst.pid != exp_pid {
                        return (inst.snapshot(), None);
                    }
                }
                if let Some(ref exp_dir) = input.expected_working_dir {
                    let exp_norm = verify_existing_path_no_reparse(Path::new(exp_dir))
                        .unwrap_or_else(|_| strip_verbatim_prefix(Path::new(exp_dir)));
                    let cur_norm = strip_verbatim_prefix(Path::new(&inst.working_dir));
                    if !paths_equal_ci(&exp_norm, &cur_norm) {
                        return (inst.snapshot(), None);
                    }
                }
            }

            guard.take()
        };

        if let Some(inst) = to_stop {
            let stopped_pid = inst.pid;
            teardown_instance(inst, input.disable_tun_first, true).await;
            return (
                CoreStatusSnapshot {
                    running: false,
                    pid: None,
                    process_start_time_unix: None,
                    working_dir: None,
                    config_path: None,
                    controller_port: None,
                    started_at: None,
                },
                Some(stopped_pid),
            );
        }

        (
            CoreStatusSnapshot {
                running: false,
                pid: None,
                process_start_time_unix: None,
                working_dir: None,
                config_path: None,
                controller_port: None,
                started_at: None,
            },
            None,
        )
    }

    /// Transition a live managed core into a bounded zero-downtime handoff window so the owner
    /// desktop shell can exit, replace its executable on disk, and have the new shell reclaim the
    /// exact same Mihomo process with zero traffic interruption.
    ///
    /// Security & orphan guarantees:
    /// - Requires `expected_pid` / `expected_working_dir` match when supplied.
    /// - Replaces the immediate owner-exit watchdog with a bounded `5..=60s` grace timer that
    ///   automatically tears down TUN and kills the core if no authenticated replacement claims it.
    /// - Issues a single-use 32-byte CSPRNG `handoff_token`.
    pub async fn prepare_handoff(
        self: &Arc<Self>,
        input: PrepareHandoffInput,
    ) -> Result<(CoreStatusSnapshot, String, u64), RuntimeError> {
        let _op_guard = self.op_lock.lock().await;
        let grace_secs = input
            .grace_secs
            .clamp(MIN_HANDOFF_GRACE_SECS, MAX_HANDOFF_GRACE_SECS);
        let token = generate_random_hex(32)
            .map_err(|e| RuntimeError::new("ERR:HANDOFF_FAILED", e))?;

        let (managed_pid, working_dir, old_wd) = {
            let mut guard = self.active.lock().await;
            let Some(inst) = guard.as_mut() else {
                return Err(RuntimeError::new(
                    "ERR:NOT_RUNNING",
                    "no managed core is currently running",
                ));
            };
            if !inst.is_process_alive() {
                let dead = guard.take();
                drop(guard);
                if let Some(d) = dead {
                    teardown_instance(d, false, false).await;
                }
                return Err(
                    RuntimeError::new("ERR:NOT_RUNNING", "managed core process has already exited")
                        .with_stderr_tail(self.stderr_tail()),
                );
            }
            if let Some(exp_pid) = input.expected_pid {
                if inst.pid != exp_pid {
                    return Err(RuntimeError::new(
                        "ERR:NOT_RUNNING",
                        format!(
                            "running core pid {} does not match expected_pid {exp_pid}",
                            inst.pid
                        ),
                    ));
                }
            }
            if let Some(ref exp_dir) = input.expected_working_dir {
                let exp_norm = verify_existing_path_no_reparse(Path::new(exp_dir))
                    .unwrap_or_else(|_| strip_verbatim_prefix(Path::new(exp_dir)));
                let cur_norm = strip_verbatim_prefix(Path::new(&inst.working_dir));
                if !paths_equal_ci(&exp_norm, &cur_norm) {
                    return Err(RuntimeError::new(
                        "ERR:UNSAFE_CONFIG_PATH",
                        "expected_working_dir does not match running core working_dir",
                    ));
                }
            }
            let prev_wd = (inst.watchdog_cancel.take(), inst.watchdog_thread.take());
            (inst.pid, inst.working_dir.clone(), prev_wd)
        };

        // Join old owner watchdog cleanly outside `self.active` lock.
        disarm_watchdog_pair(old_wd.0, old_wd.1).await;

        let (grace_cancel, grace_thread) = spawn_handoff_timeout_watchdog(
            Arc::clone(self),
            managed_pid,
            token.clone(),
            grace_secs,
            tokio::runtime::Handle::current(),
        )
        .map_err(|e| RuntimeError::new("ERR:HANDOFF_FAILED", e))?;

        let expires_at = std::time::Instant::now() + Duration::from_secs(grace_secs);
        let mut guard = self.active.lock().await;
        let Some(inst) = guard.as_mut() else {
            drop(guard);
            disarm_watchdog_pair(Some(grace_cancel), Some(grace_thread)).await;
            return Err(RuntimeError::new(
                "ERR:NOT_RUNNING",
                "managed core exited while preparing handoff",
            ));
        };
        if inst.pid != managed_pid || !inst.is_process_alive() {
            drop(guard);
            disarm_watchdog_pair(Some(grace_cancel), Some(grace_thread)).await;
            return Err(RuntimeError::new(
                "ERR:NOT_RUNNING",
                "managed core changed while preparing handoff",
            ));
        }

        inst.watchdog_cancel = Some(grace_cancel);
        inst.watchdog_thread = Some(grace_thread);
        inst.pending_handoff = Some(PendingHandoffState {
            token: token.clone(),
            expires_at,
            working_dir,
        });
        Ok((inst.snapshot(), token, grace_secs))
    }

    /// Claim an armed zero-downtime handoff from a newly launched desktop shell:
    /// validates the single-use `handoff_token` in constant time, cancels the grace expiry timer,
    /// atomically rotates the filtered HTTP/WS proxy bearer secret with zero dropped connections,
    /// and arms a fresh owner-PID watchdog on the new shell.
    pub async fn claim_handoff(
        self: &Arc<Self>,
        input: ClaimHandoffInput,
    ) -> Result<CoreStatusSnapshot, RuntimeError> {
        let _op_guard = self.op_lock.lock().await;

        if !is_valid_hex_token(&input.handoff_token, HANDOFF_TOKEN_HEX_LEN) {
            return Err(RuntimeError::new(
                "ERR:UNAUTHORIZED",
                "invalid handoff_token format",
            ));
        }
        let next_secret = input.next_controller_secret.trim().to_string();
        if next_secret.is_empty() || next_secret.chars().any(char::is_control) {
            return Err(RuntimeError::new(
                "ERR:BAD_REQUEST",
                "next_controller_secret must be a non-empty string without control characters",
            ));
        }

        let owner_handle_opt = if input.watch_owner_pid {
            if input.client_pid == 0 {
                return Err(RuntimeError::new(
                    "ERR:HANDOFF_FAILED",
                    "cannot arm owner watchdog with client PID 0",
                ));
            }
            // SAFETY: Acquires SYNCHRONIZE-only wait handle on authenticated replacement client.
            let raw_owner = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, input.client_pid) };
            if raw_owner.is_null() {
                let err = unsafe { GetLastError() };
                return Err(RuntimeError::new(
                    "ERR:HANDOFF_FAILED",
                    format!(
                        "failed to open replacement owner process pid={} (win32_err={err})",
                        input.client_pid
                    ),
                ));
            }
            Some(SendHandle(raw_owner))
        } else {
            None
        };

        let (managed_pid, grace_wd) = {
            let mut guard = self.active.lock().await;
            let Some(inst) = guard.as_mut() else {
                return Err(RuntimeError::new(
                    "ERR:NOT_RUNNING",
                    "no managed core is currently running",
                ));
            };
            if !inst.is_process_alive() {
                let dead = guard.take();
                drop(guard);
                if let Some(d) = dead {
                    teardown_instance(d, false, false).await;
                }
                return Err(
                    RuntimeError::new("ERR:NOT_RUNNING", "managed core process has already exited")
                        .with_stderr_tail(self.stderr_tail()),
                );
            }
            let Some(ref pending) = inst.pending_handoff else {
                return Err(RuntimeError::new(
                    "ERR:NO_PENDING_HANDOFF",
                    "no active handoff window exists for the running core",
                ));
            };
            if std::time::Instant::now() > pending.expires_at {
                return Err(RuntimeError::new(
                    "ERR:HANDOFF_EXPIRED",
                    "handoff grace window has expired",
                ));
            }
            if !constant_time_token_eq(&input.handoff_token, &pending.token) {
                return Err(RuntimeError::new(
                    "ERR:UNAUTHORIZED",
                    "handoff_token mismatch",
                ));
            }
            if let Some(ref exp_dir) = input.expected_working_dir {
                let exp_norm = verify_existing_path_no_reparse(Path::new(exp_dir))
                    .unwrap_or_else(|_| strip_verbatim_prefix(Path::new(exp_dir)));
                let cur_norm = strip_verbatim_prefix(Path::new(&pending.working_dir));
                if !paths_equal_ci(&exp_norm, &cur_norm) {
                    return Err(RuntimeError::new(
                        "ERR:UNSAFE_CONFIG_PATH",
                        "expected_working_dir does not match pending handoff working_dir",
                    ));
                }
            }

            // Single-use consumption prevents token replay.
            inst.pending_handoff = None;
            let old_wd = (inst.watchdog_cancel.take(), inst.watchdog_thread.take());
            (inst.pid, old_wd)
        };

        // Disarm grace timeout watchdog cleanly before installing the new owner watchdog.
        disarm_watchdog_pair(grace_wd.0, grace_wd.1).await;

        let new_wd = if let Some(owner_handle) = owner_handle_opt {
            let (cancel, thread) = spawn_owner_watchdog(
                Arc::clone(self),
                managed_pid,
                owner_handle,
                tokio::runtime::Handle::current(),
            )
            .map_err(|e| RuntimeError::new("ERR:HANDOFF_FAILED", e))?;
            Some((cancel, thread))
        } else {
            None
        };

        let mut guard = self.active.lock().await;
        let Some(inst) = guard.as_mut() else {
            drop(guard);
            if let Some((c, t)) = new_wd {
                disarm_watchdog_pair(Some(c), Some(t)).await;
            }
            return Err(RuntimeError::new(
                "ERR:NOT_RUNNING",
                "managed core stopped during handoff claim",
            ));
        };
        if inst.pid != managed_pid || !inst.is_process_alive() {
            drop(guard);
            if let Some((c, t)) = new_wd {
                disarm_watchdog_pair(Some(c), Some(t)).await;
            }
            return Err(RuntimeError::new(
                "ERR:NOT_RUNNING",
                "managed core changed during handoff claim",
            ));
        }

        inst.proxy.rotate_client_secret(next_secret).await;
        if let Some((cancel, thread)) = new_wd {
            inst.watchdog_cancel = Some(cancel);
            inst.watchdog_thread = Some(thread);
        }
        Ok(inst.snapshot())
    }

    /// Invoked by the handoff grace timeout watchdog if no replacement shell claimed the core
    /// before `grace_secs` elapsed. Matches both `expected_pid` and `expected_token` so a freshly
    /// claimed core can never be torn down by a racing timer expiry.
    async fn stop_core_if_handoff_expired(&self, expected_pid: u32, expected_token: String) {
        let _op_guard = self.op_lock.lock().await;
        let expired_inst = {
            let mut guard = self.active.lock().await;
            let should_stop = guard.as_ref().is_some_and(|inst| {
                inst.pid == expected_pid
                    && inst
                        .pending_handoff
                        .as_ref()
                        .is_some_and(|h| constant_time_token_eq(&h.token, &expected_token))
            });
            if should_stop {
                guard.take()
            } else {
                None
            }
        };
        if let Some(inst) = expired_inst {
            teardown_instance(inst, true, true).await;
        }
    }

    /// Invoked by the owner watchdog thread when the owner desktop process exits.
    async fn stop_core_from_watchdog(&self, expected_pid: u32) {
        let _ = self
            .stop_core(StopCoreInput {
                disable_tun_first: true,
                expected_pid: Some(expected_pid),
                expected_working_dir: None,
            })
            .await;
    }

    /// Gracefully tear down any active core on SCM STOP / PRESHUTDOWN or test exit.
    pub async fn shutdown_all(&self) {
        let _ = self
            .stop_core(StopCoreInput {
                disable_tun_first: true,
                expected_pid: None,
                expected_working_dir: None,
            })
            .await;
    }

    fn prepare_runtime_directories(&self) -> Result<(), RuntimeError> {
        let tmp_dir = self.runtime_root.join("tmp");
        if self.test_mode {
            ensure_dir_no_reparse_unprivileged(&self.runtime_root)
                .map_err(|e| RuntimeError::new("ERR:START_FAILED", e))?;
            ensure_dir_no_reparse_unprivileged(&tmp_dir)
                .map_err(|e| RuntimeError::new("ERR:START_FAILED", e))?;
        } else {
            ensure_protected_dir_elevated(&self.runtime_root, RUNTIME_PROTECTED_DIR_SDDL)
                .map_err(|e| RuntimeError::new("ERR:START_FAILED", e))?;
            ensure_protected_dir_elevated(&tmp_dir, RUNTIME_PROTECTED_DIR_SDDL)
                .map_err(|e| RuntimeError::new("ERR:START_FAILED", e))?;
        }
        Ok(())
    }

    fn runtime_file_sddl(&self) -> String {
        if self.test_mode {
            format!(
                "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{})",
                self.authorized_user_sid
            )
        } else {
            RUNTIME_PROTECTED_FILE_SDDL.to_string()
        }
    }
}

async fn disarm_watchdog_pair(
    cancel_guard: Option<SendHandle>,
    thread: Option<std::thread::JoinHandle<()>>,
) {
    if let Some(ref cancel) = cancel_guard {
        // SAFETY: Valid anonymous event handle kept alive across `join()`.
        unsafe {
            let _ = SetEvent(cancel.0);
        }
    }
    if let Some(handle) = thread {
        // Avoid joining our own thread if invoked directly from a watchdog callback.
        if handle.thread().id() != std::thread::current().id() {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = handle.join();
            })
            .await;
        }
    }
    drop(cancel_guard);
}

async fn teardown_instance(
    mut inst: RunningCoreInstance,
    disable_tun_first: bool,
    intentional_stop: bool,
) {
    // Only mark intentional teardown when actively stopping the core so an already-exited
    // process still lets its output reader thread record the real Win32 exit code & fatal lines.
    if intentional_stop {
        inst.stopping.store(true, Ordering::Release);
    }

    // 1. Disarm watchdog first and keep `cancel_guard` open until the watchdog thread finishes.
    disarm_watchdog_pair(inst.watchdog_cancel.take(), inst.watchdog_thread.take()).await;

    // 2. Gracefully disable TUN first if requested and the core is still alive
    //    (tightened total budget: 150ms PATCH + 180ms settle + 150ms proxy + 80ms wait = 560ms < 600ms).
    if disable_tun_first && inst.is_process_alive() {
        let patched = internal_patch_disable_tun(
            inst.internal_controller_port,
            &inst.internal_controller_secret,
            Duration::from_millis(150),
        )
        .await;
        if patched.is_ok() {
            tokio::time::sleep(Duration::from_millis(180)).await;
        }
    }

    // 3. Terminate the dedicated Job Object and shut down the filtered proxy.
    // SAFETY: `inst.job_handle` is a valid owned Job Object handle.
    unsafe {
        let _ = TerminateJobObject(inst.job_handle.0, 0);
    }
    inst.proxy
        .shutdown_with_timeout(Duration::from_millis(150))
        .await;

    // Brief wait so OS reclaims process & Wintun handles cleanly.
    let proc_h = inst.process_handle.0 as usize;
    let _ = tokio::task::spawn_blocking(move || {
        // SAFETY: `inst.process_handle` stays alive until after this await completes.
        unsafe {
            let _ = WaitForSingleObject(proc_h as HANDLE, 80);
        }
    })
    .await;

    // Join the output reader thread so final fatal lines & Win32 exit code finish draining into
    // `stderr_ring` before returning and no stale reader thread can leak into a subsequent StartCore.
    if let Some(out_thread) = inst.output_thread.take() {
        let _ = tokio::time::timeout(
            Duration::from_millis(250),
            tokio::task::spawn_blocking(move || {
                let _ = out_thread.join();
            }),
        )
        .await;
    }

    inst.core_alive.store(false, Ordering::Release);
}

fn validate_and_resolve_user_paths(
    working_dir: &str,
    config_path: &str,
) -> Result<(PathBuf, PathBuf), RuntimeError> {
    let work_p = Path::new(working_dir);
    let cfg_p = Path::new(config_path);
    validate_user_config_paths_syntax(work_p, cfg_p)
        .map_err(|e| RuntimeError::new("ERR:UNSAFE_CONFIG_PATH", e))?;

    let final_work = verify_existing_path_no_reparse(work_p)
        .map_err(|e| RuntimeError::new("ERR:UNSAFE_CONFIG_PATH", e))?;
    let final_cfg = verify_existing_path_no_reparse(cfg_p)
        .map_err(|e| RuntimeError::new("ERR:UNSAFE_CONFIG_PATH", e))?;

    if !paths_strictly_contained_ci(&final_cfg, &final_work) {
        return Err(RuntimeError::new(
            "ERR:UNSAFE_CONFIG_PATH",
            "config_path must resolve strictly inside working_dir",
        ));
    }

    Ok((final_work, final_cfg))
}

fn hash_file_streaming_bounded(
    file: &mut std::fs::File,
    max_bytes: u64,
    label: &str,
) -> Result<[u8; 32], String> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("failed to read {label} for hash: {e}"))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err(format!("{label} grew past {max_bytes} byte limit"));
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

fn probe_existing_geodata_hash(
    dst: &Path,
    expected_size: u64,
    name: &str,
) -> Result<Option<[u8; 32]>, RuntimeError> {
    if !dst.exists() {
        return Ok(None);
    }
    verify_existing_path_no_reparse(dst)
        .map_err(|e| RuntimeError::new("ERR:UNSAFE_CONFIG_PATH", e))?;

    let dst_handle = match open_path_no_reparse(
        dst,
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        false,
    ) {
        Ok(h) => h,
        Err(_) => return Ok(None),
    };

    let mut dst_info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(dst_handle.0, &mut dst_info) } == 0 {
        return Ok(None);
    }
    if (dst_info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Err(RuntimeError::new(
            "ERR:UNSAFE_CONFIG_PATH",
            format!("runtime GeoData `{name}` target is a directory"),
        ));
    }
    let dst_size = ((dst_info.nFileSizeHigh as u64) << 32) | (dst_info.nFileSizeLow as u64);
    if dst_size != expected_size {
        return Ok(None);
    }

    let mut dst_file = unsafe { std::fs::File::from_raw_handle(dst_handle.into_raw()) };
    match hash_file_streaming_bounded(&mut dst_file, MAX_GEODATA_FILE_BYTES, name) {
        Ok(digest) => Ok(Some(digest)),
        Err(_) => Ok(None),
    }
}

fn sync_whitelisted_geodata(
    user_working_dir: &Path,
    runtime_root: &Path,
    test_mode: bool,
    authorized_user_sid: &str,
    is_reload: bool,
) -> Result<(), RuntimeError> {
    let err_code = if is_reload {
        "ERR:RELOAD_FAILED"
    } else {
        "ERR:START_FAILED"
    };
    let file_sddl = if test_mode {
        format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{authorized_user_sid})")
    } else {
        RUNTIME_PROTECTED_FILE_SDDL.to_string()
    };

    for name in ALLOWED_GEODATA_FILES {
        let src = user_working_dir.join(name);
        if !src.exists() {
            continue;
        }
        // Single non-reparse read-only handle open to eliminate TOCTOU.
        let src_handle = open_path_no_reparse(&src, GENERIC_READ, FILE_SHARE_READ, false)
            .map_err(|e| RuntimeError::new("ERR:UNSAFE_CONFIG_PATH", e))?;

        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        if unsafe { GetFileInformationByHandle(src_handle.0, &mut info) } == 0 {
            let err = unsafe { GetLastError() };
            return Err(RuntimeError::new(
                err_code,
                format!("failed to stat GeoData {name} (win32_err={err})"),
            ));
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
            return Err(RuntimeError::new(
                "ERR:UNSAFE_CONFIG_PATH",
                format!("GeoData `{name}` must be a regular file, not a directory"),
            ));
        }
        let size = ((info.nFileSizeHigh as u64) << 32) | (info.nFileSizeLow as u64);
        if size > MAX_GEODATA_FILE_BYTES {
            return Err(RuntimeError::new(
                "ERR:UNSAFE_CONFIG_PATH",
                format!("GeoData `{name}` size {size} exceeds 64 MiB limit"),
            ));
        }

        let dst = runtime_root.join(name);
        let mut src_file = unsafe { std::fs::File::from_raw_handle(src_handle.into_raw()) };

        // Fast-path skip when `dst` already exists with identical size and streaming SHA-256.
        // Avoids replacing memory-mapped GeoData (`Country.mmdb` / `GeoLite2-ASN.mmdb`) during
        // `ReloadCore`, which would otherwise fail with Win32 5/32/1224.
        if let Some(dst_sha256) = probe_existing_geodata_hash(&dst, size, name)? {
            let src_sha256 = hash_file_streaming_bounded(&mut src_file, MAX_GEODATA_FILE_BYTES, name)
                .map_err(|e| RuntimeError::new(err_code, e))?;
            if src_sha256 == dst_sha256 {
                continue;
            }
            src_file
                .seek(SeekFrom::Start(0))
                .map_err(|e| RuntimeError::new(err_code, format!("rewind GeoData {name}: {e}")))?;
        }

        let nonce = generate_random_hex(8).map_err(|e| RuntimeError::new(err_code, e))?;
        let tmp_dst = runtime_root.join(format!(".{name}.{nonce}.tmp"));

        let sd = crate::win_acl::OwnedSecurityDescriptor::from_sddl(&file_sddl)
            .map_err(|e| RuntimeError::new(err_code, e))?;
        let sa = sd.as_security_attributes();
        let tmp_wide = os_to_wide_null(tmp_dst.as_os_str());
        // SAFETY: Valid UTF-16 temp destination path with protected SECURITY_ATTRIBUTES.
        let dst_raw = unsafe {
            CreateFileW(
                tmp_wide.as_ptr(),
                GENERIC_WRITE,
                0,
                &sa,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        drop(sd);
        if dst_raw == INVALID_HANDLE_VALUE || dst_raw.is_null() {
            let err = unsafe { GetLastError() };
            return Err(RuntimeError::new(
                err_code,
                format!("failed to create staging GeoData {name} (win32_err={err})"),
            ));
        }

        let mut dst_file = unsafe { std::fs::File::from_raw_handle(dst_raw) };

        let mut buf = [0u8; 64 * 1024];
        let mut copied: u64 = 0;
        let copy_res: Result<(), String> = (|| {
            loop {
                let n = src_file
                    .read(&mut buf)
                    .map_err(|e| format!("read GeoData {name}: {e}"))?;
                if n == 0 {
                    break;
                }
                copied = copied.saturating_add(n as u64);
                if copied > MAX_GEODATA_FILE_BYTES {
                    return Err(format!("GeoData `{name}` grew past 64 MiB limit during copy"));
                }
                dst_file
                    .write_all(&buf[..n])
                    .map_err(|e| format!("write GeoData {name}: {e}"))?;
            }
            dst_file
                .sync_all()
                .map_err(|e| format!("flush GeoData {name}: {e}"))
        })();

        drop(src_file);
        drop(dst_file);

        if let Err(e) = copy_res {
            let _ = std::fs::remove_file(&tmp_dst);
            return Err(RuntimeError::new(err_code, e));
        }

        let dst_wide = os_to_wide_null(dst.as_os_str());
        let moved = unsafe {
            MoveFileExW(
                tmp_wide.as_ptr(),
                dst_wide.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if moved == 0 {
            let err = unsafe { GetLastError() };
            let _ = std::fs::remove_file(&tmp_dst);
            if is_reload
                && matches!(
                    err,
                    ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION | ERROR_USER_MAPPED_FILE
                )
            {
                return Err(RuntimeError::new(
                    "ERR:GEODATA_LOCKED",
                    format!(
                        "GeoData `{name}` changed while memory-mapped by running core (win32_err={err}); full core restart required"
                    ),
                ));
            }
            return Err(RuntimeError::new(
                err_code,
                format!("MoveFileExW for GeoData {name} failed (win32_err={err})"),
            ));
        }
    }

    Ok(())
}

fn pick_ephemeral_loopback_port() -> Result<u16, String> {
    let listener = StdTcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("failed to allocate ephemeral loopback port: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("failed to inspect ephemeral port: {e}"))?
        .port();
    drop(listener);
    Ok(port)
}

struct SpawnedMihomo {
    pid: u32,
    process_start_time_unix: u64,
    job_handle: SendHandle,
    process_handle: SendHandle,
    output_thread: Option<std::thread::JoinHandle<()>>,
}

fn create_isolated_core_job() -> Result<SendHandle, String> {
    // SAFETY: Creating an anonymous Job Object with default security attributes.
    let raw = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
    if raw.is_null() {
        let err = unsafe { GetLastError() };
        return Err(format!("CreateJobObjectW failed (win32_err={err})"));
    }
    let job = SendHandle(raw);

    let mut ext: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    ext.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    let ok1 = unsafe {
        SetInformationJobObject(
            job.0,
            JobObjectExtendedLimitInformation,
            (&ext as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    if ok1 == 0 {
        let err = unsafe { GetLastError() };
        return Err(format!(
            "SetInformationJobObject(ExtendedLimit) failed (win32_err={err})"
        ));
    }

    let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
        UIRestrictionsClass: JOB_OBJECT_UILIMIT_ALL,
    };
    let ok2 = unsafe {
        SetInformationJobObject(
            job.0,
            JobObjectBasicUIRestrictions,
            (&ui as *const JOBOBJECT_BASIC_UI_RESTRICTIONS).cast(),
            std::mem::size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
        )
    };
    if ok2 == 0 {
        let err = unsafe { GetLastError() };
        return Err(format!(
            "SetInformationJobObject(UIRestrictions) failed (win32_err={err})"
        ));
    }

    Ok(job)
}

/// Attempt to duplicate the current process token as a primary token with high-impact
/// privileges permanently removed (`SE_PRIVILEGE_REMOVED`).
fn try_create_privilege_stripped_primary_token() -> Option<OwnedHandle> {
    let mut cur_tok_raw: HANDLE = std::ptr::null_mut();
    let open_ok = unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_PRIVILEGES,
            &mut cur_tok_raw,
        )
    };
    if open_ok == 0 || cur_tok_raw.is_null() {
        return None;
    }
    let cur_tok = OwnedHandle(cur_tok_raw);

    let mut dup_raw: HANDLE = std::ptr::null_mut();
    let dup_ok = unsafe {
        DuplicateTokenEx(
            cur_tok.0,
            MAXIMUM_ALLOWED,
            std::ptr::null(),
            SecurityImpersonation,
            TokenPrimary,
            &mut dup_raw,
        )
    };
    if dup_ok == 0 || dup_raw.is_null() {
        return None;
    }
    let dup_tok = OwnedHandle(dup_raw);

    for priv_name in PRIVILEGES_TO_STRIP {
        let wide = to_wide_null(priv_name);
        let mut luid = LUID {
            LowPart: 0,
            HighPart: 0,
        };
        if unsafe { LookupPrivilegeValueW(std::ptr::null(), wide.as_ptr(), &mut luid) } == 0 {
            continue;
        }
        let tp = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_REMOVED,
            }],
        };
        // Ignore ERROR_NOT_ALL_ASSIGNED when a privilege is absent on this token.
        unsafe {
            let _ = AdjustTokenPrivileges(
                dup_tok.0,
                0,
                &tp,
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            );
        }
    }

    Some(dup_tok)
}

/// Build a sorted UTF-16 `CREATE_UNICODE_ENVIRONMENT` block containing only minimal whitelisted
/// system variables plus `TEMP`/`TMP`, `GOMEMLIMIT`, `GOGC`, and `GODEBUG=madvdontneed=1`.
fn build_minimal_environment_block(
    runtime_tmp_dir: &Path,
    gomemlimit_mib: u64,
    gogc: u32,
) -> Vec<u16> {
    let mut env_map: BTreeMap<String, (String, String)> = BTreeMap::new();

    for &key in ALLOWED_SYSTEM_ENV_KEYS {
        if let Ok(val) = std::env::var(key) {
            if !val.is_empty() && !val.contains('\0') {
                env_map.insert(key.to_ascii_uppercase(), (key.to_string(), val));
            }
        }
    }

    let sys_root = std::env::var("SystemRoot")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| r"C:\Windows".to_string());
    let safe_path = format!(r"{sys_root}\System32;{sys_root};{sys_root}\System32\Wbem");
    let tmp_str = strip_verbatim_prefix(runtime_tmp_dir)
        .to_string_lossy()
        .into_owned();

    let forced = [
        ("PATH", safe_path),
        ("TEMP", tmp_str.clone()),
        ("TMP", tmp_str),
        ("GOMEMLIMIT", format!("{gomemlimit_mib}MiB")),
        ("GOGC", gogc.to_string()),
        ("GODEBUG", "madvdontneed=1".to_string()),
    ];
    for (k, v) in forced {
        env_map.insert(k.to_ascii_uppercase(), (k.to_string(), v));
    }

    let mut block: Vec<u16> = Vec::new();
    for (_sort_key, (k, v)) in env_map {
        let entry = format!("{k}={v}");
        block.extend(entry.encode_utf16());
        block.push(0);
    }
    block.push(0);
    block
}

fn open_inheritable_nul_handle(access: u32) -> Result<OwnedHandle, String> {
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: 1,
    };
    let wide = to_wide_null("NUL");
    // SAFETY: Opening built-in NUL device with inheritable handle flag.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &sa,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE || raw.is_null() {
        let err = unsafe { GetLastError() };
        return Err(format!("CreateFileW(NUL) failed (win32_err={err})"));
    }
    Ok(OwnedHandle(raw))
}

fn spawn_managed_mihomo(
    mihomo_exe: &Path,
    runtime_root: &Path,
    runtime_yaml: &Path,
    gomemlimit_mib: u64,
    gogc: u32,
    stderr_ring: Arc<StdMutex<StderrRingBuffer>>,
    core_alive: Arc<AtomicBool>,
    stopping: Arc<AtomicBool>,
) -> Result<SpawnedMihomo, String> {
    let job = create_isolated_core_job()?;

    // Create anonymous merged stdout+stderr pipe: write ends inheritable, read end strictly
    // non-inheritable. Mihomo writes all `Infoln`/`Warnln`/`Errorln`/`Fatalln` diagnostics to
    // `os.Stdout` (only Go panics write `os.Stderr`), so capturing both into the bounded 16 KiB
    // in-memory ring buffer eliminates blank startup diagnostics without touching user disks.
    let pipe_sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: 1,
    };
    let mut output_read_raw: HANDLE = std::ptr::null_mut();
    let mut stderr_write_raw: HANDLE = std::ptr::null_mut();
    if unsafe { CreatePipe(&mut output_read_raw, &mut stderr_write_raw, &pipe_sa, 16 * 1024) } == 0
    {
        let err = unsafe { GetLastError() };
        return Err(format!("CreatePipe(output) failed (win32_err={err})"));
    }
    let output_read = OwnedHandle(output_read_raw);
    let stderr_write = OwnedHandle(stderr_write_raw);
    if unsafe { SetHandleInformation(output_read.0, HANDLE_FLAG_INHERIT, 0) } == 0 {
        let err = unsafe { GetLastError() };
        return Err(format!(
            "SetHandleInformation(output_read, !INHERIT) failed (win32_err={err})"
        ));
    }

    let mut stdout_write_raw: HANDLE = std::ptr::null_mut();
    // SAFETY: Duplicates inheritable anonymous pipe write handle for `hStdOutput`.
    if unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            stderr_write.0,
            GetCurrentProcess(),
            &mut stdout_write_raw,
            0,
            1,
            DUPLICATE_SAME_ACCESS,
        )
    } == 0
    {
        let err = unsafe { GetLastError() };
        return Err(format!(
            "DuplicateHandle(stdout_write) failed (win32_err={err})"
        ));
    }
    let stdout_write = OwnedHandle(stdout_write_raw);

    let nul_in = open_inheritable_nul_handle(GENERIC_READ)?;

    let clean_exe = strip_verbatim_prefix(mihomo_exe);
    let clean_runtime = strip_verbatim_prefix(runtime_root);
    let clean_yaml = strip_verbatim_prefix(runtime_yaml);

    let cmdline_str = format!(
        "{} -d {} -f {}",
        quote_win32_arg(&clean_exe.to_string_lossy()),
        quote_win32_arg(&clean_runtime.to_string_lossy()),
        quote_win32_arg(&clean_yaml.to_string_lossy()),
    );
    let app_wide = os_to_wide_null(clean_exe.as_os_str());
    let cwd_wide = os_to_wide_null(clean_runtime.as_os_str());
    let env_block = build_minimal_environment_block(&clean_runtime.join("tmp"), gomemlimit_mib, gogc);

    let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
    si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = nul_in.0;
    si.hStdOutput = stdout_write.0;
    si.hStdError = stderr_write.0;

    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let creation_flags = CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT;

    let mut launched = false;
    if let Some(stripped_tok) = try_create_privilege_stripped_primary_token() {
        let mut cmd_buf = to_wide_null(&cmdline_str);
        // SAFETY: Valid primary token, application path, mutable UTF-16 cmdline, and STARTUPINFOW.
        let ok = unsafe {
            CreateProcessAsUserW(
                stripped_tok.0,
                app_wide.as_ptr(),
                cmd_buf.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1,
                creation_flags,
                env_block.as_ptr().cast(),
                cwd_wide.as_ptr(),
                &si,
                &mut pi,
            )
        };
        if ok != 0 {
            launched = true;
        }
    }

    if !launched {
        let mut cmd_buf = to_wide_null(&cmdline_str);
        // SAFETY: Fallback when running unprivileged (e.g., `--console-test-pipe`) without
        // `SeAssignPrimaryTokenPrivilege`.
        let ok = unsafe {
            CreateProcessW(
                app_wide.as_ptr(),
                cmd_buf.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1,
                creation_flags,
                env_block.as_ptr().cast(),
                cwd_wide.as_ptr(),
                &si,
                &mut pi,
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(format!(
                "CreateProcessW({}) failed (win32_err={err})",
                clean_exe.display()
            ));
        }
    }

    // Close child-inherited write ends immediately in parent so output reader sees EOF on exit.
    drop(stderr_write);
    drop(stdout_write);
    drop(nul_in);

    let proc_handle = SendHandle(pi.hProcess);
    let thread_handle = OwnedHandle(pi.hThread);
    let pid = pi.dwProcessId;

    // Bind suspended process to dedicated Job Object BEFORE resuming its main thread.
    if unsafe { AssignProcessToJobObject(job.0, proc_handle.0) } == 0 {
        let err = unsafe { GetLastError() };
        unsafe {
            let _ = TerminateProcess(proc_handle.0, 1);
            let _ = TerminateJobObject(job.0, 1);
        }
        return Err(format!(
            "AssignProcessToJobObject(pid={pid}) failed (win32_err={err})"
        ));
    }

    if unsafe { ResumeThread(thread_handle.0) } == u32::MAX {
        let err = unsafe { GetLastError() };
        unsafe {
            let _ = TerminateJobObject(job.0, 1);
        }
        return Err(format!("ResumeThread(pid={pid}) failed (win32_err={err})"));
    }
    drop(thread_handle);

    let process_start_time_unix = query_process_start_time_unix(proc_handle.0);

    // Duplicate a non-inheritable query/wait handle for the output drainer thread so unexpected
    // exits immediately flip `core_alive = false` and record the exact Win32 exit code.
    let mut proc_dup_raw: HANDLE = std::ptr::null_mut();
    let proc_dup_opt = if unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            proc_handle.0,
            GetCurrentProcess(),
            &mut proc_dup_raw,
            PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            0,
        )
    } != 0
        && !proc_dup_raw.is_null()
    {
        Some(SendHandle(proc_dup_raw))
    } else {
        None
    };

    // Spawn dedicated lightweight reader thread draining merged stdout+stderr into the 16 KiB ring.
    // Transfer the pipe read handle inside `SendHandle` so spawn failure closes it cleanly without leaking.
    let read_guard = SendHandle(output_read.into_raw());
    let stopping_for_thread = Arc::clone(&stopping);
    let core_alive_for_thread = Arc::clone(&core_alive);
    let output_thread = std::thread::Builder::new()
        .name("catcloud-svc-output".to_string())
        .spawn(move || {
            // SAFETY: Transfers unique ownership of the non-inheritable anonymous pipe read end.
            let mut file = unsafe { std::fs::File::from_raw_handle(read_guard.into_raw()) };
            let mut chunk = [0u8; 2048];
            loop {
                match file.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let mut ring = stderr_ring.lock().unwrap_or_else(|e| e.into_inner());
                        ring.push_bytes(&chunk[..n]);
                    }
                }
            }
            if let Some(proc_dup) = proc_dup_opt {
                if !stopping_for_thread.load(Ordering::Acquire) {
                    let exited =
                        unsafe { WaitForSingleObject(proc_dup.0, 1000) == WAIT_OBJECT_0 };
                    if exited {
                        let mut code: u32 = STILL_ACTIVE as u32;
                        if unsafe { GetExitCodeProcess(proc_dup.0, &mut code) } != 0
                            && code != STILL_ACTIVE as u32
                        {
                            let note = format!(
                                "\n[catcloud-service] managed mihomo exited (exit_code={code}, hex=0x{code:08x})\n"
                            );
                            let mut ring =
                                stderr_ring.lock().unwrap_or_else(|e| e.into_inner());
                            ring.push_bytes(note.as_bytes());
                        }
                        // Flip `core_alive = false` AFTER recording exit code so fast 503 callers
                        // reading `stderr_tail` immediately observe both fatal logs and exit code.
                        core_alive_for_thread.store(false, Ordering::Release);
                    }
                }
                drop(proc_dup);
            } else if !stopping_for_thread.load(Ordering::Acquire) {
                core_alive_for_thread.store(false, Ordering::Release);
            }
        })
        .map_err(|e| {
            stopping.store(true, Ordering::Release);
            core_alive.store(false, Ordering::Release);
            unsafe {
                let _ = TerminateJobObject(job.0, 1);
            }
            format!("failed to spawn output reader thread: {e}")
        })?;

    Ok(SpawnedMihomo {
        pid,
        process_start_time_unix,
        job_handle: job,
        process_handle: proc_handle,
        output_thread: Some(output_thread),
    })
}

/// Convert a Windows process creation `FILETIME` (100ns ticks since 1601-01-01) to Unix seconds.
pub fn query_process_start_time_unix(process_handle: HANDLE) -> u64 {
    const WINDOWS_TO_UNIX_EPOCH_SECS: u64 = 11_644_473_600;
    let mut create_ft: FILETIME = unsafe { std::mem::zeroed() };
    let mut exit_ft: FILETIME = unsafe { std::mem::zeroed() };
    let mut kernel_ft: FILETIME = unsafe { std::mem::zeroed() };
    let mut user_ft: FILETIME = unsafe { std::mem::zeroed() };

    let ok = unsafe {
        GetProcessTimes(
            process_handle,
            &mut create_ft,
            &mut exit_ft,
            &mut kernel_ft,
            &mut user_ft,
        )
    };
    if ok == 0 {
        return Utc::now().timestamp().max(0) as u64;
    }
    let ticks = ((create_ft.dwHighDateTime as u64) << 32) | (create_ft.dwLowDateTime as u64);
    (ticks / 10_000_000).saturating_sub(WINDOWS_TO_UNIX_EPOCH_SECS)
}

fn spawn_owner_watchdog(
    manager: Arc<CoreRuntimeManager>,
    managed_pid: u32,
    owner_handle: SendHandle,
    rt_handle: tokio::runtime::Handle,
) -> Result<(SendHandle, std::thread::JoinHandle<()>), String> {
    // SAFETY: Anonymous manual-reset cancellation event.
    let cancel_raw = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
    if cancel_raw.is_null() {
        let err = unsafe { GetLastError() };
        return Err(format!("CreateEventW(watchdog cancel) failed (win32_err={err})"));
    }
    let cancel_for_owner = SendHandle(cancel_raw);
    // Pass raw usize value to thread; `cancel_for_owner` remains alive until teardown joins thread.
    let cancel_addr = cancel_for_owner.0 as usize;

    let thread = std::thread::Builder::new()
        .name(format!("catcloud-owner-wd-{managed_pid}"))
        .spawn(move || {
            let handles = [owner_handle.0, cancel_addr as HANDLE];
            // SAFETY: Both `owner_handle` (owned by thread) and `cancel_addr` (outlives join)
            // are valid kernel wait handles.
            let wait_res = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
            drop(owner_handle);
            if wait_res == WAIT_OBJECT_0 {
                // Owner desktop process exited; immediately trigger graceful TUN teardown + Job kill.
                rt_handle.spawn(async move {
                    manager.stop_core_from_watchdog(managed_pid).await;
                });
            }
        })
        .map_err(|e| format!("failed to spawn owner watchdog thread: {e}"))?;

    Ok((cancel_for_owner, thread))
}

fn spawn_handoff_timeout_watchdog(
    manager: Arc<CoreRuntimeManager>,
    managed_pid: u32,
    expected_token: String,
    grace_secs: u64,
    rt_handle: tokio::runtime::Handle,
) -> Result<(SendHandle, std::thread::JoinHandle<()>), String> {
    // SAFETY: Anonymous manual-reset cancellation event.
    let cancel_raw = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
    if cancel_raw.is_null() {
        let err = unsafe { GetLastError() };
        return Err(format!(
            "CreateEventW(handoff watchdog cancel) failed (win32_err={err})"
        ));
    }
    let cancel_for_owner = SendHandle(cancel_raw);
    let cancel_addr = cancel_for_owner.0 as usize;
    let timeout_ms = grace_secs.saturating_mul(1000).min(u32::MAX as u64) as u32;

    let thread = std::thread::Builder::new()
        .name(format!("catcloud-handoff-wd-{managed_pid}"))
        .spawn(move || {
            // SAFETY: `cancel_addr` remains alive until `disarm_watchdog_pair` joins this thread.
            let wait_res = unsafe { WaitForSingleObject(cancel_addr as HANDLE, timeout_ms) };
            if wait_res == WAIT_TIMEOUT {
                rt_handle.spawn(async move {
                    manager
                        .stop_core_if_handoff_expired(managed_pid, expected_token)
                        .await;
                });
            }
        })
        .map_err(|e| format!("failed to spawn handoff timeout watchdog thread: {e}"))?;

    Ok((cancel_for_owner, thread))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stderr_ring_buffer_retains_latest_16kib_tail() {
        let mut ring = StderrRingBuffer::new(16);
        ring.push_bytes(b"0123456789");
        assert_eq!(ring.snapshot_utf8(), "0123456789");
        ring.push_bytes(b"abcdefghij");
        assert_eq!(ring.snapshot_utf8(), "456789abcdefghij");
        ring.push_bytes(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ");
        assert_eq!(ring.snapshot_utf8(), "KLMNOPQRSTUVWXYZ");
    }

    #[test]
    fn minimal_env_block_contains_only_whitelisted_and_forced_vars() {
        let block = build_minimal_environment_block(Path::new(r"C:\CatCloudTest\runtime\tmp"), 128, 40);
        assert!(block.ends_with(&[0, 0]));
        let decoded = String::from_utf16_lossy(&block[..block.len() - 2]);
        let entries: Vec<&str> = decoded.split('\0').collect();
        assert!(entries.iter().any(|e| *e == "GOMEMLIMIT=128MiB"));
        assert!(entries.iter().any(|e| *e == "GOGC=40"));
        assert!(entries.iter().any(|e| *e == "GODEBUG=madvdontneed=1"));
        assert!(entries.iter().any(|e| *e == r"TEMP=C:\CatCloudTest\runtime\tmp"));
        assert!(entries.iter().any(|e| *e == r"TMP=C:\CatCloudTest\runtime\tmp"));
        // Verify PATH is strictly locked to System32 + SystemRoot.
        let path_entry = entries
            .iter()
            .find(|e| e.starts_with("PATH="))
            .expect("PATH present");
        assert!(path_entry.contains(r"\System32;"));
    }
}
