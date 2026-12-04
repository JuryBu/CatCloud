//! Hardened asynchronous Named Pipe JSON-line RPC server shared identically between
//! Windows SCM production mode (`--run-service`) and isolated `%TEMP%` test mode
//! (`--console-test-pipe`).
//!
//! Security guarantees:
//! - First pipe instance strictly requires `first_pipe_instance(true)` +
//!   `reject_remote_clients(true)` + SDDL `0x0012019b` (explicitly excluding
//!   `FILE_CREATE_PIPE_INSTANCE = 0x0004`), retrying `ERROR_ACCESS_DENIED` up to 5x300ms
//!   without ever downgrading `first_pipe_instance(true)`.
//! - Immediately opens the next listening instance upon every accept so `>= 1` server
//!   instance always exists (zero squatting window).
//! - Caps concurrent active connections at 8 via `tokio::sync::Semaphore`.
//! - Enforces 3-second read timeout and `take(65_537)` hard byte ceiling per request.
//! - Verifies client identity via zero-race `ImpersonateNamedPipeClient` + `OpenThreadToken`
//!   + `RevertToSelf` and constant-time SHA-256 auth token comparison.

#![cfg(windows)]

use crate::protocol::{
    HELPER_PROTOCOL_VERSION, HelperRpcCommand, HelperRpcRequest, HelperRpcResponse,
    MAX_RPC_LINE_BYTES, SERVICE_VERSION, constant_time_token_eq,
};
#[cfg(not(target_arch = "aarch64"))]
use crate::runtime::{
    ReverifyGlobalPreAccelInput, StartGlobalPreAccelInput, StopGlobalPreAccelInput,
    SyncGlobalPreAccelRuntimeInput,
};
use crate::runtime::{CoreRuntimeManager, ReloadCoreInput, StartCoreInput, StopCoreInput};
use crate::win_acl::{OwnedSecurityDescriptor, build_pipe_sddl, verify_pipe_client_identity};
use std::ffi::c_void;
use std::os::windows::io::AsRawHandle;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::{NamedPipeServer, PipeMode, ServerOptions};
use tokio::sync::{Semaphore, watch};
use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;

const MAX_CONCURRENT_PIPE_REQUESTS: usize = 8;
const PIPE_READ_TIMEOUT: Duration = Duration::from_secs(3);
const PIPE_WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const FIRST_INSTANCE_RETRY_COUNT: usize = 5;
const FIRST_INSTANCE_RETRY_DELAY: Duration = Duration::from_millis(300);

/// Immutable metadata and runtime handles shared across all Named Pipe connections.
pub struct PipeServerContext {
    pub pipe_name: String,
    pub authorized_user_sid: String,
    pub auth_token: String,
    pub service_sha256: String,
    pub mihomo_version: String,
    pub mihomo_sha256: String,
    pub runtime: Arc<CoreRuntimeManager>,
}

/// Bind the initial exclusive Named Pipe instance (retrying `ERROR_ACCESS_DENIED` up to 5x300ms
/// without ever dropping `first_pipe_instance(true)`).
pub fn bind_first_pipe_instance(
    pipe_name: &str,
    authorized_user_sid: &str,
    test_mode: bool,
) -> Result<(NamedPipeServer, String), String> {
    // Production mode (`test_mode == false`, LocalSystem) strictly enforces `0x0012019b`
    // (explicitly stripping `0x0004 FILE_CREATE_PIPE_INSTANCE`) + `S:(ML;;NW;;;ME)` so
    // unprivileged users can never spawn a second pipe instance.
    // Unprivileged `--console-test-pipe` runs AS `authorized_user_sid`, so the test server itself
    // needs `GA` (including `FILE_CREATE_PIPE_INSTANCE`) to create replacement listening instances
    // while still keeping `first_pipe_instance(true)` strictly enforced against squatting.
    let active_sddl = if test_mode {
        if !catcloud_service_sid_ok(authorized_user_sid) {
            return Err("invalid authorized_user_sid for test pipe".to_string());
        }
        format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{authorized_user_sid})")
    } else {
        build_pipe_sddl(authorized_user_sid, true)?
    };

    for attempt in 0..=FIRST_INSTANCE_RETRY_COUNT {
        match create_pipe_instance_with_sddl(pipe_name, &active_sddl, true) {
            Ok(server) => return Ok((server, active_sddl)),
            Err(err) => {
                let raw = err.raw_os_error().map(|c| c as u32);
                if raw == Some(ERROR_ACCESS_DENIED) && attempt < FIRST_INSTANCE_RETRY_COUNT {
                    std::thread::sleep(FIRST_INSTANCE_RETRY_DELAY);
                    continue;
                }
                return Err(format!(
                    "failed to create first Named Pipe instance `{pipe_name}` (attempt {}/{}): {err}",
                    attempt + 1,
                    FIRST_INSTANCE_RETRY_COUNT + 1
                ));
            }
        }
    }

    Err(format!(
        "exhausted retries creating exclusive Named Pipe `{pipe_name}`"
    ))
}

fn catcloud_service_sid_ok(sid: &str) -> bool {
    crate::protocol::validate_user_sid_syntax(sid)
}

fn create_pipe_instance_with_sddl(
    pipe_name: &str,
    sddl: &str,
    first_instance: bool,
) -> std::io::Result<NamedPipeServer> {
    let sd = OwnedSecurityDescriptor::from_sddl(sddl).map_err(|e| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, e)
    })?;
    let mut sa = sd.as_security_attributes();

    let mut opts = ServerOptions::new();
    opts.pipe_mode(PipeMode::Byte)
        .first_pipe_instance(first_instance)
        .reject_remote_clients(true)
        .in_buffer_size(MAX_RPC_LINE_BYTES as u32)
        .out_buffer_size(MAX_RPC_LINE_BYTES as u32);

    // SAFETY: `sa` points to a valid Win32 `SECURITY_ATTRIBUTES` whose security descriptor (`sd`)
    // remains alive throughout the synchronous `CreateNamedPipeW` call inside Tokio.
    let res = unsafe {
        opts.create_with_security_attributes_raw(
            pipe_name,
            (&mut sa as *mut windows_sys::Win32::Security::SECURITY_ATTRIBUTES).cast::<c_void>(),
        )
    };
    drop(sd);
    res
}

/// Run the Named Pipe accept loop using an already-bound initial exclusive instance until
/// `shutdown_rx` signals `true`.
pub async fn serve_pipe_loop(
    initial_server: NamedPipeServer,
    active_sddl: String,
    ctx: Arc<PipeServerContext>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let concurrency = Arc::new(Semaphore::new(MAX_CONCURRENT_PIPE_REQUESTS));
    let mut current_server = initial_server;

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        let accept_res = tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            res = current_server.connect() => res,
        };

        // Immediately create the replacement listening instance BEFORE handling the accepted
        // connection so at least one server instance is always present (zero squatting gap).
        let next_server = match create_pipe_instance_with_sddl(&ctx.pipe_name, &active_sddl, false) {
            Ok(s) => s,
            Err(_) => {
                // Retry briefly once before yielding to shutdown check.
                tokio::time::sleep(Duration::from_millis(25)).await;
                match create_pipe_instance_with_sddl(&ctx.pipe_name, &active_sddl, false) {
                    Ok(s) => s,
                    Err(_) => break,
                }
            }
        };

        let connected = std::mem::replace(&mut current_server, next_server);
        if accept_res.is_err() {
            continue;
        }

        let Ok(permit) = Arc::clone(&concurrency).try_acquire_owned() else {
            // Saturated: reject cleanly without blocking the accept loop.
            tokio::spawn(async move {
                let mut pipe = connected;
                let resp = HelperRpcResponse::err("ERR:BUSY", "helper service is busy");
                let _ = write_rpc_response(&mut pipe, &resp).await;
                let _ = pipe.disconnect();
            });
            continue;
        };

        let shared = Arc::clone(&ctx);
        tokio::spawn(async move {
            let _permit = permit;
            handle_pipe_client(connected, shared).await;
        });
    }
}

async fn handle_pipe_client(mut pipe: NamedPipeServer, ctx: Arc<PipeServerContext>) {
    // 1. Bounded single-line JSON read (`<= 64 KiB`, 3-second timeout).
    // Reading at least 1 byte BEFORE `ImpersonateNamedPipeClient` is mandatory on Windows
    // (otherwise Win32 returns `ERROR_CANNOT_IMPERSONATE = 1368`). No untrusted payload is parsed
    // or dispatched until step 2 verifies the caller's token SID.
    let mut line_bytes: Vec<u8> = Vec::new();
    let read_outcome = {
        let limited = (&mut pipe).take((MAX_RPC_LINE_BYTES + 1) as u64);
        let mut reader = BufReader::new(limited);
        tokio::time::timeout(PIPE_READ_TIMEOUT, reader.read_until(b'\n', &mut line_bytes)).await
    };

    let response = match read_outcome {
        Err(_) => HelperRpcResponse::err("ERR:TIMEOUT", "RPC request read timed out"),
        Ok(Err(e)) => HelperRpcResponse::err("ERR:IO", format!("RPC read failed: {e}")),
        Ok(Ok(0)) => {
            return;
        }
        Ok(Ok(_)) if line_bytes.len() > MAX_RPC_LINE_BYTES => {
            HelperRpcResponse::err("ERR:BAD_REQUEST", "RPC request exceeds 64 KiB limit")
        }
        Ok(Ok(_)) => {
            // 2. Zero-race client identity check via ImpersonateNamedPipeClient -> OpenThreadToken
            //    -> RevertToSelf BEFORE parsing or acting on the request payload.
            let raw_handle = pipe.as_raw_handle();
            match verify_pipe_client_identity(raw_handle, &ctx.authorized_user_sid) {
                Err(_) => HelperRpcResponse::err(
                    "ERR:UNAUTHORIZED",
                    "pipe client identity verification failed",
                ),
                Ok(client_pid) => match serde_json::from_slice::<HelperRpcRequest>(&line_bytes) {
                    Err(e) => {
                        HelperRpcResponse::err("ERR:BAD_REQUEST", format!("invalid RPC JSON: {e}"))
                    }
                    Ok(req) => {
                        if !constant_time_token_eq(&req.auth_token, &ctx.auth_token) {
                            HelperRpcResponse::err(
                                "ERR:UNAUTHORIZED",
                                "invalid authentication token",
                            )
                        } else {
                            dispatch_rpc_command(&ctx, req.command, client_pid).await
                        }
                    }
                },
            }
        }
    };

    let _ = write_rpc_response(&mut pipe, &response).await;
    // Wait briefly for the client to finish draining the response and close its end instead of
    // calling `DisconnectNamedPipe` immediately (which would discard unread buffered bytes).
    let mut drain_buf = [0u8; 1];
    let _ = tokio::time::timeout(Duration::from_millis(250), pipe.read(&mut drain_buf)).await;
}

async fn dispatch_rpc_command(
    ctx: &PipeServerContext,
    command: HelperRpcCommand,
    client_pid: u32,
) -> HelperRpcResponse {
    match command {
        HelperRpcCommand::Ping => {
            let snap = ctx.runtime.status().await;
            HelperRpcResponse {
                ok: true,
                service_version: Some(SERVICE_VERSION.to_string()),
                protocol_version: Some(HELPER_PROTOCOL_VERSION),
                service_sha256: Some(ctx.service_sha256.clone()),
                mihomo_version: Some(ctx.mihomo_version.clone()),
                mihomo_sha256: Some(ctx.mihomo_sha256.clone()),
                running: snap.running,
                pid: snap.pid,
                process_start_time_unix: snap.process_start_time_unix,
                working_dir: snap.working_dir,
                config_path: snap.config_path,
                controller_port: snap.controller_port,
                started_at: snap.started_at,
                supports_global_preaccel: Some(cfg!(all(windows, not(target_arch = "aarch64")))),
                global_preaccel_running: Some(ctx.runtime.is_global_preaccel_running()),
                ..HelperRpcResponse::default()
            }
        }
        HelperRpcCommand::StartCore {
            working_dir,
            config_path,
            controller_port,
            client_controller_secret,
            expected_mihomo_sha256,
            gomemlimit_mib,
            gogc,
            watch_owner_pid,
        } => {
            let input = StartCoreInput {
                working_dir,
                config_path,
                controller_port,
                client_controller_secret,
                expected_mihomo_sha256,
                gomemlimit_mib,
                gogc,
                watch_owner_pid,
                client_pid,
            };
            match ctx.runtime.start_core(input).await {
                Ok(snap) => HelperRpcResponse {
                    ok: true,
                    service_version: Some(SERVICE_VERSION.to_string()),
                    protocol_version: Some(HELPER_PROTOCOL_VERSION),
                    service_sha256: Some(ctx.service_sha256.clone()),
                    mihomo_version: Some(ctx.mihomo_version.clone()),
                    mihomo_sha256: Some(ctx.mihomo_sha256.clone()),
                    running: snap.running,
                    pid: snap.pid,
                    process_start_time_unix: snap.process_start_time_unix,
                    working_dir: snap.working_dir,
                    config_path: snap.config_path,
                    controller_port: snap.controller_port,
                    started_at: snap.started_at,
                    ..HelperRpcResponse::default()
                },
                Err(err) => {
                    let mut resp = HelperRpcResponse::err(err.code, err.message);
                    if let Some(tail) = err.stderr_tail.filter(|s| !s.trim().is_empty()) {
                        resp.stderr_tail = Some(tail);
                    }
                    resp
                }
            }
        }
        HelperRpcCommand::ReloadCore {
            working_dir,
            config_path,
            next_controller_secret,
            expected_pid,
        } => {
            let input = ReloadCoreInput {
                working_dir,
                config_path,
                next_controller_secret,
                expected_pid,
            };
            match ctx.runtime.reload_core(input).await {
                Ok(snap) => HelperRpcResponse {
                    ok: true,
                    service_version: Some(SERVICE_VERSION.to_string()),
                    protocol_version: Some(HELPER_PROTOCOL_VERSION),
                    service_sha256: Some(ctx.service_sha256.clone()),
                    mihomo_version: Some(ctx.mihomo_version.clone()),
                    mihomo_sha256: Some(ctx.mihomo_sha256.clone()),
                    running: snap.running,
                    pid: snap.pid,
                    process_start_time_unix: snap.process_start_time_unix,
                    working_dir: snap.working_dir,
                    config_path: snap.config_path,
                    controller_port: snap.controller_port,
                    started_at: snap.started_at,
                    ..HelperRpcResponse::default()
                },
                Err(err) => {
                    let mut resp = HelperRpcResponse::err(err.code, err.message);
                    if let Some(tail) = err.stderr_tail.filter(|s| !s.trim().is_empty()) {
                        resp.stderr_tail = Some(tail);
                    }
                    resp
                }
            }
        }
        HelperRpcCommand::StopCore {
            disable_tun_first,
            expected_pid,
            expected_working_dir,
        } => {
            let (snap, stopped_pid) = ctx
                .runtime
                .stop_core(StopCoreInput {
                    disable_tun_first,
                    expected_pid,
                    expected_working_dir,
                })
                .await;
            HelperRpcResponse {
                ok: true,
                service_version: Some(SERVICE_VERSION.to_string()),
                protocol_version: Some(HELPER_PROTOCOL_VERSION),
                service_sha256: Some(ctx.service_sha256.clone()),
                mihomo_version: Some(ctx.mihomo_version.clone()),
                mihomo_sha256: Some(ctx.mihomo_sha256.clone()),
                running: snap.running,
                pid: snap.pid,
                process_start_time_unix: snap.process_start_time_unix,
                working_dir: snap.working_dir,
                config_path: snap.config_path,
                controller_port: snap.controller_port,
                started_at: snap.started_at,
                stopped_pid,
                ..HelperRpcResponse::default()
            }
        }
        HelperRpcCommand::PrepareHandoff {
            expected_pid,
            expected_working_dir,
            grace_secs,
        } => {
            let input = crate::runtime::PrepareHandoffInput {
                expected_pid,
                expected_working_dir,
                grace_secs,
            };
            match ctx.runtime.prepare_handoff(input).await {
                Ok((snap, handoff_token, expires_in)) => HelperRpcResponse {
                    ok: true,
                    service_version: Some(SERVICE_VERSION.to_string()),
                    protocol_version: Some(HELPER_PROTOCOL_VERSION),
                    service_sha256: Some(ctx.service_sha256.clone()),
                    mihomo_version: Some(ctx.mihomo_version.clone()),
                    mihomo_sha256: Some(ctx.mihomo_sha256.clone()),
                    running: snap.running,
                    pid: snap.pid,
                    process_start_time_unix: snap.process_start_time_unix,
                    working_dir: snap.working_dir,
                    config_path: snap.config_path,
                    controller_port: snap.controller_port,
                    started_at: snap.started_at,
                    handoff_token: Some(handoff_token),
                    handoff_expires_in_secs: Some(expires_in),
                    ..HelperRpcResponse::default()
                },
                Err(err) => HelperRpcResponse::err(err.code, err.message),
            }
        }
        HelperRpcCommand::ClaimHandoff {
            handoff_token,
            next_controller_secret,
            expected_working_dir,
            watch_owner_pid,
        } => {
            let input = crate::runtime::ClaimHandoffInput {
                handoff_token,
                next_controller_secret,
                expected_working_dir,
                watch_owner_pid,
                client_pid,
            };
            match ctx.runtime.claim_handoff(input).await {
                Ok(snap) => HelperRpcResponse {
                    ok: true,
                    service_version: Some(SERVICE_VERSION.to_string()),
                    protocol_version: Some(HELPER_PROTOCOL_VERSION),
                    service_sha256: Some(ctx.service_sha256.clone()),
                    mihomo_version: Some(ctx.mihomo_version.clone()),
                    mihomo_sha256: Some(ctx.mihomo_sha256.clone()),
                    running: snap.running,
                    pid: snap.pid,
                    process_start_time_unix: snap.process_start_time_unix,
                    working_dir: snap.working_dir,
                    config_path: snap.config_path,
                    controller_port: snap.controller_port,
                    started_at: snap.started_at,
                    ..HelperRpcResponse::default()
                },
                Err(err) => HelperRpcResponse::err(err.code, err.message),
            }
        }
        HelperRpcCommand::Status => {
            let snap = ctx.runtime.status().await;
            HelperRpcResponse {
                ok: true,
                service_version: Some(SERVICE_VERSION.to_string()),
                protocol_version: Some(HELPER_PROTOCOL_VERSION),
                service_sha256: Some(ctx.service_sha256.clone()),
                mihomo_version: Some(ctx.mihomo_version.clone()),
                mihomo_sha256: Some(ctx.mihomo_sha256.clone()),
                running: snap.running,
                pid: snap.pid,
                process_start_time_unix: snap.process_start_time_unix,
                working_dir: snap.working_dir,
                config_path: snap.config_path,
                controller_port: snap.controller_port,
                started_at: snap.started_at,
                stderr_tail: Some(ctx.runtime.stderr_tail()),
                supports_global_preaccel: Some(cfg!(all(windows, not(target_arch = "aarch64")))),
                global_preaccel_running: Some(ctx.runtime.is_global_preaccel_running()),
                ..HelperRpcResponse::default()
            }
        }
        HelperRpcCommand::GetStderrTail => HelperRpcResponse {
            ok: true,
            service_version: Some(SERVICE_VERSION.to_string()),
            protocol_version: Some(HELPER_PROTOCOL_VERSION),
            stderr_tail: Some(ctx.runtime.stderr_tail()),
            ..HelperRpcResponse::default()
        },
        HelperRpcCommand::StartGlobalPreAccel {
            source_windivert_dir,
            socks_port,
            tunnel_pid,
            relay_ipv4s,
            skip_443_native,
            scope,
            target_processes,
            excluded_processes,
            excluded_pids,
            main_core_pid,
            system_proxy_port,
            probe_urls,
        } => {
            #[cfg(target_arch = "aarch64")]
            {
                let _ = (
                    source_windivert_dir,
                    socks_port,
                    tunnel_pid,
                    relay_ipv4s,
                    skip_443_native,
                    scope,
                    target_processes,
                    excluded_processes,
                    excluded_pids,
                    main_core_pid,
                    system_proxy_port,
                    probe_urls,
                );
                HelperRpcResponse::err(
                    "ERR:UNSUPPORTED_ARCH",
                    catcloud_windivert::WINDIVERT_ARM64_UNSUPPORTED_MSG,
                )
            }
            #[cfg(not(target_arch = "aarch64"))]
            {
                let input = StartGlobalPreAccelInput {
                    source_windivert_dir,
                    socks_port,
                    tunnel_pid,
                    relay_ipv4s,
                    skip_443_native,
                    scope,
                    target_processes,
                    excluded_processes,
                    excluded_pids,
                    main_core_pid,
                    system_proxy_port,
                    probe_urls,
                    client_pid,
                };
                match ctx.runtime.start_global_preaccel(input).await {
                    Ok(gp_snap) => HelperRpcResponse {
                        ok: true,
                        service_version: Some(SERVICE_VERSION.to_string()),
                        protocol_version: Some(HELPER_PROTOCOL_VERSION),
                        supports_global_preaccel: Some(true),
                        global_preaccel_running: Some(gp_snap.running),
                        global_preaccel: Some(gp_snap),
                        ..HelperRpcResponse::default()
                    },
                    Err(err) => HelperRpcResponse::err(err.code, err.message),
                }
            }
        }
        HelperRpcCommand::StopGlobalPreAccel { teardown_service } => {
            #[cfg(target_arch = "aarch64")]
            {
                let _ = teardown_service;
                HelperRpcResponse::err(
                    "ERR:UNSUPPORTED_ARCH",
                    catcloud_windivert::WINDIVERT_ARM64_UNSUPPORTED_MSG,
                )
            }
            #[cfg(not(target_arch = "aarch64"))]
            {
                let gp_snap = ctx
                    .runtime
                    .stop_global_preaccel(StopGlobalPreAccelInput { teardown_service })
                    .await;
                HelperRpcResponse {
                    ok: true,
                    service_version: Some(SERVICE_VERSION.to_string()),
                    protocol_version: Some(HELPER_PROTOCOL_VERSION),
                    supports_global_preaccel: Some(true),
                    global_preaccel_running: Some(gp_snap.running),
                    global_preaccel: Some(gp_snap),
                    ..HelperRpcResponse::default()
                }
            }
        }
        HelperRpcCommand::StatusGlobalPreAccel => {
            #[cfg(target_arch = "aarch64")]
            {
                HelperRpcResponse::err(
                    "ERR:UNSUPPORTED_ARCH",
                    catcloud_windivert::WINDIVERT_ARM64_UNSUPPORTED_MSG,
                )
            }
            #[cfg(not(target_arch = "aarch64"))]
            {
                let gp_snap = ctx.runtime.status_global_preaccel();
                HelperRpcResponse {
                    ok: true,
                    service_version: Some(SERVICE_VERSION.to_string()),
                    protocol_version: Some(HELPER_PROTOCOL_VERSION),
                    supports_global_preaccel: Some(true),
                    global_preaccel_running: Some(gp_snap.running),
                    global_preaccel: Some(gp_snap),
                    ..HelperRpcResponse::default()
                }
            }
        }
        HelperRpcCommand::ReverifyGlobalPreAccel { probe_urls } => {
            #[cfg(target_arch = "aarch64")]
            {
                let _ = probe_urls;
                HelperRpcResponse::err(
                    "ERR:UNSUPPORTED_ARCH",
                    catcloud_windivert::WINDIVERT_ARM64_UNSUPPORTED_MSG,
                )
            }
            #[cfg(not(target_arch = "aarch64"))]
            {
                match ctx
                    .runtime
                    .reverify_global_preaccel(ReverifyGlobalPreAccelInput { probe_urls })
                    .await
                {
                    Ok(gp_snap) => HelperRpcResponse {
                        ok: true,
                        service_version: Some(SERVICE_VERSION.to_string()),
                        protocol_version: Some(HELPER_PROTOCOL_VERSION),
                        supports_global_preaccel: Some(true),
                        global_preaccel_running: Some(gp_snap.running),
                        global_preaccel: Some(gp_snap),
                        ..HelperRpcResponse::default()
                    },
                    Err(err) => HelperRpcResponse::err(err.code, err.message),
                }
            }
        }
        HelperRpcCommand::SyncGlobalPreAccelRuntime {
            main_core_pid,
            system_proxy_port,
        } => {
            #[cfg(target_arch = "aarch64")]
            {
                let _ = (main_core_pid, system_proxy_port);
                HelperRpcResponse::err(
                    "ERR:UNSUPPORTED_ARCH",
                    catcloud_windivert::WINDIVERT_ARM64_UNSUPPORTED_MSG,
                )
            }
            #[cfg(not(target_arch = "aarch64"))]
            {
                match ctx
                    .runtime
                    .sync_global_preaccel_runtime(SyncGlobalPreAccelRuntimeInput {
                        main_core_pid,
                        system_proxy_port,
                    })
                    .await
                {
                    Ok(gp_snap) => HelperRpcResponse {
                        ok: true,
                        service_version: Some(SERVICE_VERSION.to_string()),
                        protocol_version: Some(HELPER_PROTOCOL_VERSION),
                        supports_global_preaccel: Some(true),
                        global_preaccel_running: Some(gp_snap.running),
                        global_preaccel: Some(gp_snap),
                        ..HelperRpcResponse::default()
                    },
                    Err(err) => HelperRpcResponse::err(err.code, err.message),
                }
            }
        }
    }
}

async fn write_rpc_response(
    pipe: &mut NamedPipeServer,
    resp: &HelperRpcResponse,
) -> std::io::Result<()> {
    let mut payload = serde_json::to_vec(resp).unwrap_or_else(|_| {
        br#"{"ok":false,"code":"ERR:SERIALIZE","error":"failed to serialize response"}"#.to_vec()
    });
    payload.push(b'\n');
    tokio::time::timeout(PIPE_WRITE_TIMEOUT, async move {
        pipe.write_all(&payload).await?;
        pipe.flush().await
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "pipe write timed out"))?
}
