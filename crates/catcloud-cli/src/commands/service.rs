//! `service` subcommand handlers for managing Windows `CatCloudHelperService`.

use anyhow::Result;
use catcloud_core::AppPaths;
use catcloud_core::config;
use catcloud_core::core_adapter::{TunServiceStatus, resolve_mihomo_binary};
use catcloud_core::platform::default_platform;
use catcloud_core::sanitize::{redact_path_for_display, sanitize_json_value, sanitize_log_line};
use serde_json::{Value, json};

use super::args::{AlreadyEmittedJsonError, ServiceCommand};
use super::redact_helpers::emit_output;
use super::status_docs_update::{
    probe_cli_tun_service_snapshot, resolve_cli_tun_privilege_source,
};

pub(super) async fn handle_service(
    paths: &AppPaths,
    as_json: bool,
    action: ServiceCommand,
) -> Result<()> {
    match action {
        ServiceCommand::Status => {
            let (out, human) = build_service_status_payload(paths)?;
            emit_output(as_json, &out, &human)
        }
        ServiceCommand::Install => handle_service_install(paths, as_json).await,
        ServiceCommand::Uninstall => handle_service_uninstall(paths, as_json).await,
    }
}

pub(super) fn build_service_status_payload(paths: &AppPaths) -> Result<(Value, String)> {
    let cfg = config::load_or_default(paths)?;
    let caps = default_platform().capabilities();
    let mihomo_bin = resolve_mihomo_binary(&cfg, paths, &[], false)
        .ok()
        .and_then(|r| r.path);
    let snapshot = probe_cli_tun_service_snapshot(paths, mihomo_bin.as_deref());
    let priv_source = resolve_cli_tun_privilege_source(
        &caps,
        mihomo_bin.as_deref(),
        snapshot.can_operate_tun(),
    );
    let status_str = snapshot.status.as_wire_str();
    let detail = snapshot
        .detail
        .as_deref()
        .map(sanitize_log_line)
        .or_else(|| match &snapshot.status {
            TunServiceStatus::Error(msg) => Some(sanitize_log_line(msg)),
            _ => None,
        });
    let redacted_service_bin = snapshot
        .service_binary_path
        .as_ref()
        .map(|p| redact_path_for_display(&p.to_string_lossy()));

    let mut out = json!({
        "ok": true,
        "sanitized": true,
        "status": status_str,
        "service_available": snapshot.service_available,
        "service_binary_path": redacted_service_bin,
        "service_version": &snapshot.service_version,
        "protocol_version": snapshot.protocol_version,
        "mihomo_version": &snapshot.mihomo_version,
        "running_core_pid": snapshot.running_core_pid,
        "detail": &detail,
        "service_mode_configured": cfg.tun.service_mode,
        "tun_privilege_source": priv_source.as_wire_str(),
    });
    sanitize_json_value(&mut out);

    let pid_text = snapshot
        .running_core_pid
        .map(|p| p.to_string())
        .unwrap_or_else(|| "none".to_string());
    let mut human = format!(
        "CatCloudHelperService: status={} | available={} | service_version={} | mihomo_version={} | running_core_pid={} | tun_privilege_source={}",
        status_str,
        snapshot.service_available,
        snapshot.service_version.as_deref().unwrap_or("none"),
        snapshot.mihomo_version.as_deref().unwrap_or("none"),
        pid_text,
        priv_source.as_wire_str(),
    );
    if let Some(ref d) = detail {
        if !d.trim().is_empty() {
            human.push_str(&format!(" | detail={d}"));
        }
    }
    Ok((out, human))
}

fn fail_with_structured_json(as_json: bool, out: &Value, msg: String) -> Result<()> {
    if as_json {
        emit_output(true, out, "")?;
        return Err(AlreadyEmittedJsonError(msg).into());
    }
    anyhow::bail!("{msg}");
}

#[cfg(target_os = "windows")]
async fn handle_service_install(paths: &AppPaths, as_json: bool) -> Result<()> {
    use catcloud_core::core_adapter::{
        install_or_upgrade_tun_service_elevated, probe_tun_service_snapshot,
        resolve_bundled_helper_service_binary, resolve_helper_service_binary,
        sync_tun_service_core_elevated,
    };
    use std::path::Path;

    let mut cfg = config::load_or_default(paths)?;
    let caps = default_platform().capabilities();
    let bin_res = resolve_mihomo_binary(&cfg, paths, &[], false)?;
    let Some(mihomo_path) = bin_res.path else {
        let msg = "Mihomo core binary was not found; place mihomo.exe in the bin directory before installing CatCloudHelperService.".to_string();
        let mut out = json!({
            "ok": false,
            "sanitized": true,
            "installed": false,
            "already_running": false,
            "cancelled": false,
            "status": "not_installed",
            "error": &msg,
        });
        sanitize_json_value(&mut out);
        return fail_with_structured_json(as_json, &out, msg);
    };

    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    let snapshot = probe_tun_service_snapshot(paths, Some(&mihomo_path), exe_dir.as_deref());

    if snapshot.status == TunServiceStatus::Running {
        if !cfg.tun.service_mode {
            cfg.tun.service_mode = true;
            config::save_preserving_disk_preaccel_locked(paths, &mut cfg)?;
        }
        let priv_source = resolve_cli_tun_privilege_source(&caps, Some(&mihomo_path), true);
        let mut out = json!({
            "ok": true,
            "sanitized": true,
            "installed": true,
            "already_running": true,
            "cancelled": false,
            "action": "noop",
            "status": snapshot.status.as_wire_str(),
            "service_version": &snapshot.service_version,
            "mihomo_version": &snapshot.mihomo_version,
            "running_core_pid": snapshot.running_core_pid,
            "service_mode": cfg.tun.service_mode,
            "tun_privilege_source": priv_source.as_wire_str(),
            "detail": snapshot.detail.as_deref().map(sanitize_log_line),
        });
        sanitize_json_value(&mut out);
        let human = format!(
            "CatCloudHelperService is already running and up to date (service_version={}, mihomo_version={}, tun_privilege_source={}).",
            snapshot.service_version.as_deref().unwrap_or("unknown"),
            snapshot.mihomo_version.as_deref().unwrap_or("unknown"),
            priv_source.as_wire_str(),
        );
        return emit_output(as_json, &out, &human);
    }

    let service_exe = if snapshot.status == TunServiceStatus::ServiceOutdated {
        // When upgrading an outdated helper service, strictly require a bundled newer binary
        // instead of re-invoking the already-installed outdated executable under %ProgramData%.
        resolve_bundled_helper_service_binary(exe_dir.as_deref())
    } else {
        resolve_bundled_helper_service_binary(exe_dir.as_deref())
            .or_else(|| resolve_helper_service_binary(paths, exe_dir.as_deref()))
    };
    let Some(service_exe) = service_exe else {
        let msg = if snapshot.status == TunServiceStatus::ServiceOutdated {
            "CatCloudHelperService is outdated, and no newer bundled catcloud-service.exe was found next to this CLI; download the full Windows release bundle to upgrade.".to_string()
        } else {
            "catcloud-service.exe was not found next to this installation; reinstall a complete Windows release bundle.".to_string()
        };
        let mut out = json!({
            "ok": false,
            "sanitized": true,
            "installed": false,
            "already_running": false,
            "cancelled": false,
            "status": snapshot.status.as_wire_str(),
            "error": &msg,
        });
        sanitize_json_value(&mut out);
        return fail_with_structured_json(as_json, &out, msg);
    };

    let is_core_mismatch = snapshot.status == TunServiceStatus::CoreMismatch;
    let action_name = if is_core_mismatch {
        "sync_core"
    } else {
        "install_or_upgrade"
    };

    let svc_for_blocking = service_exe.clone();
    let mihomo_for_blocking = mihomo_path.clone();
    let elevated_res = tokio::task::spawn_blocking(move || {
        if is_core_mismatch {
            sync_tun_service_core_elevated(&svc_for_blocking, &mihomo_for_blocking)
        } else {
            install_or_upgrade_tun_service_elevated(&svc_for_blocking, &mihomo_for_blocking)
        }
    })
    .await
    .map_err(|e| anyhow::anyhow!("failed to join elevated helper service task: {e}"))?;

    match elevated_res {
        Ok(true) => {
            let wait_deadline = std::time::Instant::now() + std::time::Duration::from_millis(1500);
            let mut post_snap =
                probe_tun_service_snapshot(paths, Some(&mihomo_path), exe_dir.as_deref());
            while !post_snap.is_ready() && std::time::Instant::now() < wait_deadline {
                tokio::time::sleep(std::time::Duration::from_millis(150)).await;
                post_snap =
                    probe_tun_service_snapshot(paths, Some(&mihomo_path), exe_dir.as_deref());
            }
            let priv_source =
                resolve_cli_tun_privilege_source(&caps, Some(&mihomo_path), post_snap.is_ready());
            if !post_snap.is_ready() {
                let detail = post_snap
                    .detail
                    .as_deref()
                    .map(sanitize_log_line)
                    .unwrap_or_else(|| format!("status={}", post_snap.status.as_wire_str()));
                let msg = format!(
                    "CatCloudHelperService {action_name} finished UAC elevation, but service is not ready yet ({detail})."
                );
                let mut out = json!({
                    "ok": false,
                    "sanitized": true,
                    "installed": false,
                    "already_running": false,
                    "cancelled": false,
                    "action": action_name,
                    "status": post_snap.status.as_wire_str(),
                    "service_version": &post_snap.service_version,
                    "mihomo_version": &post_snap.mihomo_version,
                    "running_core_pid": post_snap.running_core_pid,
                    "service_mode": cfg.tun.service_mode,
                    "tun_privilege_source": priv_source.as_wire_str(),
                    "detail": post_snap.detail.as_deref().map(sanitize_log_line),
                    "error": &msg,
                });
                sanitize_json_value(&mut out);
                return fail_with_structured_json(as_json, &out, msg);
            }
            cfg.tun.service_mode = true;
            config::save_preserving_disk_preaccel_locked(paths, &mut cfg)?;
            let mut out = json!({
                "ok": true,
                "sanitized": true,
                "installed": true,
                "already_running": false,
                "cancelled": false,
                "action": action_name,
                "status": post_snap.status.as_wire_str(),
                "service_version": &post_snap.service_version,
                "mihomo_version": &post_snap.mihomo_version,
                "running_core_pid": post_snap.running_core_pid,
                "service_mode": cfg.tun.service_mode,
                "tun_privilege_source": priv_source.as_wire_str(),
                "detail": post_snap.detail.as_deref().map(sanitize_log_line),
            });
            sanitize_json_value(&mut out);
            let human = format!(
                "CatCloudHelperService {action_name} succeeded (status={}, service_version={}, mihomo_version={}, tun_privilege_source={}).",
                post_snap.status.as_wire_str(),
                post_snap.service_version.as_deref().unwrap_or("unknown"),
                post_snap.mihomo_version.as_deref().unwrap_or("unknown"),
                priv_source.as_wire_str(),
            );
            emit_output(as_json, &out, &human)
        }
        Ok(false) => {
            let msg = "UAC elevation was cancelled by user.".to_string();
            let mut out = json!({
                "ok": false,
                "sanitized": true,
                "installed": false,
                "already_running": false,
                "cancelled": true,
                "action": action_name,
                "status": snapshot.status.as_wire_str(),
                "error": &msg,
            });
            sanitize_json_value(&mut out);
            fail_with_structured_json(as_json, &out, msg)
        }
        Err(err) => {
            let msg = sanitize_log_line(&err.to_string());
            let mut out = json!({
                "ok": false,
                "sanitized": true,
                "installed": false,
                "already_running": false,
                "cancelled": false,
                "action": action_name,
                "status": snapshot.status.as_wire_str(),
                "error": &msg,
            });
            sanitize_json_value(&mut out);
            fail_with_structured_json(as_json, &out, msg)
        }
    }
}

#[cfg(not(target_os = "windows"))]
async fn handle_service_install(_paths: &AppPaths, as_json: bool) -> Result<()> {
    let msg = "CatCloudHelperService installation is only supported on Windows.".to_string();
    let out = json!({
        "ok": false,
        "sanitized": true,
        "installed": false,
        "already_running": false,
        "cancelled": false,
        "status": "unsupported",
        "error": &msg,
    });
    fail_with_structured_json(as_json, &out, msg)
}

#[cfg(target_os = "windows")]
async fn handle_service_uninstall(paths: &AppPaths, as_json: bool) -> Result<()> {
    use catcloud_core::core_adapter::{
        HELPER_BINARY_NAME, probe_tun_service_snapshot, production_service_root,
        read_live_runtime_controller_meta, remove_runtime_controller_meta,
        resolve_helper_service_binary, uninstall_tun_service_elevated,
    };
    use std::path::Path;

    let mut cfg = config::load_or_default(paths)?;
    let caps = default_platform().capabilities();
    let mihomo_bin = resolve_mihomo_binary(&cfg, paths, &[], false)
        .ok()
        .and_then(|r| r.path);
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    let snapshot = probe_tun_service_snapshot(paths, mihomo_bin.as_deref(), exe_dir.as_deref());

    if snapshot.status == TunServiceStatus::NotInstalled {
        let mut config_changed = false;
        if cfg.tun.service_mode {
            cfg.tun.service_mode = false;
            config_changed = true;
            if !caps.is_elevated && cfg.tun.enabled {
                cfg.tun.enabled = false;
            }
        }
        if config_changed {
            config::save_preserving_disk_preaccel_locked(paths, &mut cfg)?;
        }
        let mut out = json!({
            "ok": true,
            "sanitized": true,
            "uninstalled": true,
            "already_absent": true,
            "cancelled": false,
            "status": "not_installed",
            "stopped_core_pid": Value::Null,
            "service_mode": cfg.tun.service_mode,
            "tun_enabled": cfg.tun.enabled,
        });
        sanitize_json_value(&mut out);
        return emit_output(
            as_json,
            &out,
            "CatCloudHelperService is already not installed.",
        );
    }

    let local_service_meta =
        read_live_runtime_controller_meta(paths).filter(|m| m.managed_by_service);
    let running_core_pid = snapshot
        .running_core_pid
        .or_else(|| local_service_meta.as_ref().and_then(|m| m.pid));

    // Do NOT stop the running helper-managed core or delete `runtime-controller.json` BEFORE
    // UAC approval: if the user clicks "Cancel" on UAC, their active TUN connection and metadata
    // must remain completely untouched. `catcloud-service.exe --uninstall` gracefully stops the
    // service and its managed core once UAC is approved.
    let service_exe = resolve_helper_service_binary(paths, exe_dir.as_deref()).or_else(|| {
        let installed = production_service_root().join(HELPER_BINARY_NAME);
        installed.is_file().then_some(installed)
    });
    let Some(service_exe) = service_exe else {
        let msg = "catcloud-service.exe was not found in the application directory or %ProgramData%\\CatCloud\\service; cannot invoke elevated uninstall.".to_string();
        let mut out = json!({
            "ok": false,
            "sanitized": true,
            "uninstalled": false,
            "already_absent": false,
            "cancelled": false,
            "status": snapshot.status.as_wire_str(),
            "stopped_core_pid": Value::Null,
            "error": &msg,
        });
        sanitize_json_value(&mut out);
        return fail_with_structured_json(as_json, &out, msg);
    };

    let svc_for_blocking = service_exe.clone();
    let elevated_res =
        tokio::task::spawn_blocking(move || uninstall_tun_service_elevated(&svc_for_blocking))
            .await
            .map_err(|e| anyhow::anyhow!("failed to join elevated uninstall task: {e}"))?;

    match elevated_res {
        Ok(true) => {
            // Helper service uninstall has already gracefully stopped any service-managed core;
            // clean local stale controller metadata and update disk config now.
            if local_service_meta.is_some() {
                remove_runtime_controller_meta(&paths.runtime_dir);
            }
            let stopped_core_pid = running_core_pid;
            cfg.tun.service_mode = false;
            if !caps.is_elevated {
                cfg.tun.enabled = false;
            }
            config::save_preserving_disk_preaccel_locked(paths, &mut cfg)?;
            let mut out = json!({
                "ok": true,
                "sanitized": true,
                "uninstalled": true,
                "already_absent": false,
                "cancelled": false,
                "status": "not_installed",
                "stopped_core_pid": stopped_core_pid,
                "service_mode": cfg.tun.service_mode,
                "tun_enabled": cfg.tun.enabled,
            });
            sanitize_json_value(&mut out);
            let human = format!(
                "Uninstalled CatCloudHelperService (stopped_core_pid={}, service_mode={}, tun_enabled={}).",
                stopped_core_pid
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "none".to_string()),
                cfg.tun.service_mode,
                cfg.tun.enabled,
            );
            emit_output(as_json, &out, &human)
        }
        Ok(false) => {
            let msg = "UAC elevation was cancelled by user.".to_string();
            let mut out = json!({
                "ok": false,
                "sanitized": true,
                "uninstalled": false,
                "already_absent": false,
                "cancelled": true,
                "status": snapshot.status.as_wire_str(),
                "stopped_core_pid": Value::Null,
                "error": &msg,
            });
            sanitize_json_value(&mut out);
            fail_with_structured_json(as_json, &out, msg)
        }
        Err(err) => {
            let msg = sanitize_log_line(&err.to_string());
            let mut out = json!({
                "ok": false,
                "sanitized": true,
                "uninstalled": false,
                "already_absent": false,
                "cancelled": false,
                "status": snapshot.status.as_wire_str(),
                "stopped_core_pid": Value::Null,
                "error": &msg,
            });
            sanitize_json_value(&mut out);
            fail_with_structured_json(as_json, &out, msg)
        }
    }
}

#[cfg(not(target_os = "windows"))]
async fn handle_service_uninstall(_paths: &AppPaths, as_json: bool) -> Result<()> {
    let msg = "CatCloudHelperService uninstall is only supported on Windows.".to_string();
    let out = json!({
        "ok": false,
        "sanitized": true,
        "uninstalled": false,
        "already_absent": false,
        "cancelled": false,
        "status": "unsupported",
        "error": &msg,
    });
    fail_with_structured_json(as_json, &out, msg)
}
