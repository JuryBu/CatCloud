//! Windows Service Control Manager (SCM) lifecycle dispatcher and isolated
//! `--console-test-pipe` server entry point.
//!
//! Both entry points share 100% of the Named Pipe RPC server (`win_pipe`), YAML AST sanitizer
//! (`yaml_guard`), HTTP/WS controller filter (`proxy`), and core lifecycle manager (`runtime`).

#![cfg(windows)]

use crate::install::{current_module_exe_path, production_service_root};
use crate::protocol::{
    AUTH_TOKEN_HEX_LEN, HELPER_SERVICE_NAME, HELPER_SERVICE_PIPE_NAME, ServiceAuthFile,
    ServiceStateFile, TEST_HELPER_PIPE_PREFIX, compute_sha256_file, generate_random_hex,
    is_valid_hex_token,
};
use crate::runtime::CoreRuntimeManager;
use crate::win_acl::{
    ensure_dir_no_reparse_unprivileged, paths_equal_ci, paths_strictly_contained_ci,
    read_file_no_reparse_bounded, strip_verbatim_prefix, to_wide_null,
    verify_and_canonicalize_user_sid, verify_existing_path_no_reparse, write_protected_file_atomic,
};
use crate::win_pipe::{PipeServerContext, bind_first_pipe_instance, serve_pipe_loop};
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use tokio::sync::watch;
use windows_sys::Win32::Foundation::{ERROR_CALL_NOT_IMPLEMENTED, GetLastError, NO_ERROR};
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_PRESHUTDOWN, SERVICE_ACCEPT_SHUTDOWN,
    SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_PRESHUTDOWN,
    SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING,
    SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOP_PENDING, SERVICE_STOPPED,
    SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus,
    StartServiceCtrlDispatcherW,
};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn SetConsoleCtrlHandler(
        handler_routine: Option<unsafe extern "system" fn(u32) -> i32>,
        add: i32,
    ) -> i32;
}

static SCM_STATUS_HANDLE: AtomicUsize = AtomicUsize::new(0);
static SCM_SHUTDOWN_TX: OnceLock<watch::Sender<bool>> = OnceLock::new();
static CONSOLE_SHUTDOWN_TX: OnceLock<watch::Sender<bool>> = OnceLock::new();

/// Entry point for `--run-service` invoked by Windows SCM.
pub fn run_scm_service() -> Result<(), String> {
    let mut name_w = to_wide_null(HELPER_SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name_w.as_mut_ptr(),
            lpServiceProc: Some(scm_service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: std::ptr::null_mut(),
            lpServiceProc: None,
        },
    ];

    // SAFETY: `table` is null-terminated and `name_w` stays alive until dispatcher returns.
    let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if ok == 0 {
        let err = unsafe { GetLastError() };
        return Err(format!(
            "StartServiceCtrlDispatcherW failed (win32_err={err}); `--run-service` must be started by Windows SCM"
        ));
    }
    Ok(())
}

fn report_scm_status(
    handle: SERVICE_STATUS_HANDLE,
    current_state: u32,
    controls_accepted: u32,
    win32_exit_code: u32,
    wait_hint: u32,
) {
    if handle.is_null() {
        return;
    }
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: current_state,
        dwControlsAccepted: controls_accepted,
        dwWin32ExitCode: win32_exit_code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: wait_hint,
    };
    // SAFETY: `handle` is registered by `RegisterServiceCtrlHandlerExW`.
    unsafe {
        let _ = SetServiceStatus(handle, &status);
    }
}

/// Non-blocking SCM control handler: immediately reports `SERVICE_STOP_PENDING` and signals
/// the lock-free `watch::Sender` without ever blocking the SCM callback thread.
unsafe extern "system" fn scm_ctrl_handler(
    dw_control: u32,
    _dw_event_type: u32,
    _lp_event_data: *mut c_void,
    _lp_context: *mut c_void,
) -> u32 {
    match dw_control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_PRESHUTDOWN | SERVICE_CONTROL_SHUTDOWN => {
            let h = SCM_STATUS_HANDLE.load(Ordering::Acquire) as SERVICE_STATUS_HANDLE;
            report_scm_status(h, SERVICE_STOP_PENDING, 0, NO_ERROR, 5000);
            if let Some(tx) = SCM_SHUTDOWN_TX.get() {
                let _ = tx.send(true);
            }
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

unsafe extern "system" fn scm_service_main(
    _dw_num_services_args: u32,
    _lp_service_arg_vectors: *mut *mut u16,
) {
    let name_w = to_wide_null(HELPER_SERVICE_NAME);
    // SAFETY: Registers lock-free `scm_ctrl_handler` for `HELPER_SERVICE_NAME`.
    let handle = unsafe {
        RegisterServiceCtrlHandlerExW(
            name_w.as_ptr(),
            Some(scm_ctrl_handler),
            std::ptr::null(),
        )
    };
    if handle.is_null() {
        return;
    }
    SCM_STATUS_HANDLE.store(handle as usize, Ordering::Release);
    report_scm_status(handle, SERVICE_START_PENDING, 0, NO_ERROR, 5000);

    let exit_code = match run_scm_service_body(handle) {
        Ok(()) => NO_ERROR,
        Err(_) => 1,
    };

    report_scm_status(handle, SERVICE_STOPPED, 0, exit_code, 0);
}

fn run_scm_service_body(status_handle: SERVICE_STATUS_HANDLE) -> Result<(), String> {
    let service_root = production_service_root();
    verify_existing_path_no_reparse(&service_root)?;

    let raw_state = read_file_no_reparse_bounded(&service_root.join("state.json"), 64 * 1024)?;
    let state: ServiceStateFile = serde_json::from_slice(&raw_state)
        .map_err(|e| format!("failed to parse state.json: {e}"))?;
    let user_sid = verify_and_canonicalize_user_sid(&state.authorized_user_sid)?;

    let raw_auth = read_file_no_reparse_bounded(&service_root.join("auth.json"), 4096)?;
    let auth: ServiceAuthFile = serde_json::from_slice(&raw_auth)
        .map_err(|e| format!("failed to parse auth.json: {e}"))?;
    if !is_valid_hex_token(&auth.auth_token, AUTH_TOKEN_HEX_LEN) {
        return Err("auth.json does not contain a valid 64-hex token".to_string());
    }

    let self_exe = current_module_exe_path()?;
    let service_sha256 = compute_sha256_file(&self_exe)
        .unwrap_or_else(|_| state.service_sha256.clone());

    let mihomo_exe = service_root.join("mihomo.exe");
    let mihomo_sha256 = compute_sha256_file(&mihomo_exe)
        .unwrap_or_else(|_| state.mihomo_sha256.clone());

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| format!("failed to build Tokio runtime: {e}"))?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let _ = SCM_SHUTDOWN_TX.set(shutdown_tx);

    let runtime_mgr = Arc::new(CoreRuntimeManager::new(
        service_root,
        mihomo_exe,
        user_sid.clone(),
        false,
    ));

    let ctx = Arc::new(PipeServerContext {
        pipe_name: HELPER_SERVICE_PIPE_NAME.to_string(),
        authorized_user_sid: user_sid.clone(),
        auth_token: auth.auth_token,
        service_sha256,
        mihomo_version: state.mihomo_version,
        mihomo_sha256,
        runtime: Arc::clone(&runtime_mgr),
    });

    rt.block_on(async move {
        // Bind exclusive first Named Pipe instance BEFORE announcing SERVICE_RUNNING.
        let (initial_server, active_sddl) =
            bind_first_pipe_instance(&ctx.pipe_name, &user_sid, false)?;

        report_scm_status(
            status_handle,
            SERVICE_RUNNING,
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_PRESHUTDOWN | SERVICE_ACCEPT_SHUTDOWN,
            NO_ERROR,
            0,
        );

        serve_pipe_loop(initial_server, active_sddl, ctx, shutdown_rx).await;

        // Gracefully tear down TUN & managed core before reporting SERVICE_STOPPED.
        runtime_mgr.shutdown_all().await;
        Ok(())
    })
}

unsafe extern "system" fn console_ctrl_handler(_ctrl_type: u32) -> i32 {
    if let Some(tx) = CONSOLE_SHUTDOWN_TX.get() {
        let _ = tx.send(true);
    }
    1
}

struct PidFileGuard(PathBuf);

impl Drop for PidFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Entry point for isolated black-box testing:
/// `--console-test-pipe <pipe_name> --test-root <dir> --user-sid <sid>`
///
/// Runs the exact same Named Pipe server, YAML AST sanitizer, HTTP/WS controller proxy,
/// Job Object core runtime, and owner watchdog without touching Windows SCM or `%ProgramData%`.
pub fn run_console_test_pipe(
    pipe_name: &str,
    test_root: &Path,
    raw_user_sid: &str,
) -> Result<(), String> {
    // 1. Refuse production pipe name or malformed test pipe names.
    let Some(suffix) = pipe_name.strip_prefix(TEST_HELPER_PIPE_PREFIX) else {
        return Err(format!(
            "--console-test-pipe must start with `{TEST_HELPER_PIPE_PREFIX}`"
        ));
    };
    if suffix.is_empty()
        || suffix.len() > 120
        || !suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err("invalid test pipe suffix".to_string());
    }

    // 2. Refuse production `%ProgramData%\CatCloud` directories.
    let prod_root = production_service_root();
    let prod_parent = prod_root.parent().unwrap_or(&prod_root);
    let clean_test_root = strip_verbatim_prefix(test_root);
    if paths_equal_ci(&clean_test_root, &prod_root)
        || paths_equal_ci(&clean_test_root, prod_parent)
        || paths_strictly_contained_ci(&clean_test_root, prod_parent)
    {
        return Err("--test-root must never target production %ProgramData%\\CatCloud".to_string());
    }

    let user_sid = verify_and_canonicalize_user_sid(raw_user_sid)?;
    ensure_dir_no_reparse_unprivileged(&clean_test_root)?;
    let final_root = verify_existing_path_no_reparse(&clean_test_root)?;
    ensure_dir_no_reparse_unprivileged(&final_root.join("runtime"))?;

    // 3. Load or generate `auth.json` (64-hex token) in `<test_root>`.
    let auth_path = final_root.join("auth.json");
    let test_file_sddl = format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{user_sid})");
    let auth_token = read_file_no_reparse_bounded(&auth_path, 4096)
        .ok()
        .and_then(|raw| serde_json::from_slice::<ServiceAuthFile>(&raw).ok())
        .map(|a| a.auth_token)
        .filter(|t| is_valid_hex_token(t, AUTH_TOKEN_HEX_LEN));

    let auth_token = match auth_token {
        Some(existing) => existing,
        None => {
            let generated = generate_random_hex(32)?;
            let bytes = serde_json::to_vec_pretty(&ServiceAuthFile {
                auth_token: generated.clone(),
            })
            .map_err(|e| format!("failed to serialize test auth.json: {e}"))?;
            write_protected_file_atomic(&auth_path, &bytes, &test_file_sddl, false)?;
            generated
        }
    };

    // 4. Load metadata from optional `state.json` or compute directly from `<test_root>\mihomo.exe`.
    let mihomo_exe = final_root.join("mihomo.exe");
    let state_opt = read_file_no_reparse_bounded(&final_root.join("state.json"), 64 * 1024)
        .ok()
        .and_then(|raw| serde_json::from_slice::<ServiceStateFile>(&raw).ok());

    let self_exe = current_module_exe_path()?;
    let service_sha256 = compute_sha256_file(&self_exe).unwrap_or_default();
    let mihomo_sha256 = if mihomo_exe.is_file() {
        compute_sha256_file(&mihomo_exe).unwrap_or_default()
    } else {
        state_opt
            .as_ref()
            .map(|s| s.mihomo_sha256.clone())
            .unwrap_or_default()
    };
    let mihomo_version = state_opt
        .as_ref()
        .map(|s| s.mihomo_version.clone())
        .unwrap_or_else(|| "test-mode".to_string());

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| format!("failed to build test Tokio runtime: {e}"))?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let _ = CONSOLE_SHUTDOWN_TX.set(shutdown_tx);
    // SAFETY: Installs a lightweight lock-free console Ctrl-C handler.
    unsafe {
        let _ = SetConsoleCtrlHandler(Some(console_ctrl_handler), 1);
    }

    let runtime_mgr = Arc::new(CoreRuntimeManager::new(
        final_root.clone(),
        mihomo_exe,
        user_sid.clone(),
        true,
    ));

    let ctx = Arc::new(PipeServerContext {
        pipe_name: pipe_name.to_string(),
        authorized_user_sid: user_sid.clone(),
        auth_token,
        service_sha256,
        mihomo_version,
        mihomo_sha256,
        runtime: Arc::clone(&runtime_mgr),
    });

    let pid_file_path = final_root.join("test-server.pid");

    rt.block_on(async move {
        // Bind exclusive Named Pipe BEFORE publishing `test-server.pid` so test harnesses that
        // wait on `test-server.pid` can connect immediately with zero startup race.
        let (initial_server, active_sddl) =
            bind_first_pipe_instance(&ctx.pipe_name, &user_sid, true)?;

        let pid_text = format!("{}\n", std::process::id());
        write_protected_file_atomic(&pid_file_path, pid_text.as_bytes(), &test_file_sddl, false)?;
        let _pid_cleanup = PidFileGuard(pid_file_path);

        serve_pipe_loop(initial_server, active_sddl, ctx, shutdown_rx).await;
        runtime_mgr.shutdown_all().await;
        Ok(())
    })
}
