use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use catcloud_core::config;
use catcloud_core::models::AppConfig;
use catcloud_core::models::GlobalPreAccelScope;
use catcloud_core::models::PreAccelDispatchStrategy;
use catcloud_core::models::PreAccelRelay;
use catcloud_core::platform::default_platform;
use catcloud_core::preaccel::classify_443_hosts_is_cn;
use catcloud_core::preaccel::generator::{
    describe_relay_degradation_reason, is_relay_degraded_in_pool, pick_best_healthy_relay_id,
};
use catcloud_core::preaccel::global_tunnel::GlobalPreAccelStatus;
use catcloud_core::preaccel::schema::select_physical_host_relays;
#[cfg(all(target_os = "windows", not(target_arch = "aarch64")))]
use catcloud_core::preaccel::global_tunnel::build_default_windivert_proxy_candidates;
#[cfg(all(target_os = "windows", not(target_arch = "aarch64")))]
use catcloud_core::preaccel::global_tunnel::download_and_install_windivert_with_fallbacks;
#[cfg(all(target_os = "windows", not(target_arch = "aarch64")))]
use catcloud_core::preaccel::global_tunnel::locate_windivert_files;
use tauri::AppHandle;
use tauri::Emitter;
use tauri::Manager;
use tauri::State;

use crate::commands::core_lifecycle::trigger_reload_if_running;
use crate::commands::state::AppState;
use crate::commands::state::AtomicFlagResetGuard;
use crate::commands::state::EVENT_CONFIG_UPDATED;
use crate::commands::state::NO_ENABLED_RELAY_ERROR;
use crate::commands::state::UiAppConfigDto;
use crate::commands::system_proxy::collect_excluded_pids_for_global_preaccel;
use crate::commands::system_proxy::load_enabled_preaccel_relays;
use crate::commands::system_proxy::log_global_preaccel_verify_status;
use crate::commands::system_proxy::maybe_spawn_auto_windivert_download;
#[cfg(target_os = "windows")]
use crate::commands::system_proxy::relaunch_self_with_elevation_flags;
use crate::commands::system_proxy::start_global_preaccel_engine;
use crate::commands::system_proxy::sync_running_global_preaccel_if_active;
use crate::commands::tray_runtime::emit_config_updated;
use crate::commands::tray_runtime::emit_nodes_updated;
use crate::commands::tray_runtime::emit_preaccel_verify_override_snapshots;
use crate::commands::tray_runtime::emit_relays_updated;
use crate::commands::tray_runtime::emit_runtime_snapshot;
use crate::commands::tray_runtime::format_mihomo_error_for_user;
use crate::commands::tray_runtime::is_live_tun_active;
use crate::commands::tray_runtime::is_proxy_takeover_active;
use crate::commands::tray_runtime::is_tun_privilege_ready;
use crate::commands::tray_runtime::refresh_tray;
use crate::commands::tray_runtime::sync_tray_and_window_side_effects;

#[tauri::command]
pub fn list_preaccel_relays(state: State<'_, AppState>) -> Result<Vec<PreAccelRelay>, String> {
    let db = state.storage.lock().map_err(|e| e.to_string())?;
    db.list_preaccel_relays(false).map_err(|e| e.to_string())
}


/// Locate `Country.mmdb` (case-tolerant on Linux/macOS) inside `runtime_dir`.
fn find_country_mmdb_path(runtime_dir: &std::path::Path) -> Option<std::path::PathBuf> {
    for name in ["Country.mmdb", "country.mmdb"] {
        let candidate = runtime_dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}


/// Resolve domestic (`CN`) vs overseas entry IPs for enabled non-UDP `:443` proxy nodes,
/// persist any changed `entry_is_cn` flags into SQLite, emit `nodes-updated`, and trigger
/// a silent hot-reload when `preaccel.enabled && preaccel.skip_443_native` is active.
pub async fn refresh_443_entry_geo_internal(
    app: &AppHandle,
    state: &AppState,
    force_recheck_all: bool,
) -> Result<usize, String> {
    if state.shutting_down.load(Ordering::SeqCst) {
        return Ok(0);
    }
    if state
        .entry_geo_refreshing
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        if force_recheck_all {
            state.entry_geo_pending_force.store(true, Ordering::SeqCst);
        }
        state.entry_geo_pending.store(true, Ordering::SeqCst);
        return Ok(0);
    }
    let _guard = AtomicFlagResetGuard(Arc::clone(&state.entry_geo_refreshing));

    let mut total_updated = 0usize;
    let mut current_force = force_recheck_all;

    // Coalesce at most 2 passes if a concurrent subscription/geodb update queued a follow-up.
    for _pass in 0..2 {
        if state.shutting_down.load(Ordering::SeqCst) {
            break;
        }
        let hosts = {
            let db = state.storage.lock().map_err(|e| e.to_string())?;
            db.list_443_servers_needing_geo(current_force)
                .map_err(|e| e.to_string())?
        };
        if !hosts.is_empty() {
            let mmdb_path = find_country_mmdb_path(&state.paths.runtime_dir);
            let classified = classify_443_hosts_is_cn(&hosts, mmdb_path.as_deref()).await;
            if !classified.is_empty() && !state.shutting_down.load(Ordering::SeqCst) {
                let updated_rows = {
                    let db = state.storage.lock().map_err(|e| e.to_string())?;
                    db.update_nodes_entry_is_cn_by_server(&classified)
                        .map_err(|e| e.to_string())?
                };
                if updated_rows > 0 {
                    total_updated += updated_rows;
                    let cn_hosts = classified.values().filter(|&&v| v).count();
                    let overseas_hosts = classified.len().saturating_sub(cn_hosts);
                    state.log_app_event(
                        "info",
                        "国内提速",
                        &format!(
                            "智能识别节点入口归属完成：更新 {updated_rows} 个节点（国内专线/直连入口主机 {cn_hosts} 个自动跳过、海外直连主机 {overseas_hosts} 个已纳管提速）"
                        ),
                    );
                    emit_nodes_updated(app);
                    let cfg = state.snapshot_config();
                    if cfg.preaccel.enabled {
                        let _ = trigger_reload_if_running(app, state, false).await;
                        sync_tray_and_window_side_effects(app, state, &cfg);
                    }
                }
            }
        }

        if state.entry_geo_pending.swap(false, Ordering::SeqCst) {
            current_force = state.entry_geo_pending_force.swap(false, Ordering::SeqCst);
            continue;
        }
        break;
    }

    Ok(total_updated)
}


/// Fire-and-forget background helper to classify any unclassified `:443` nodes without blocking
/// startup, subscription refresh, or UI toggles.
pub fn spawn_refresh_443_entry_geo(app: &AppHandle, force_recheck_all: bool) {
    let app_handle = app.clone();
    tauri::async_runtime::spawn(async move {
        if let Some(st) = app_handle.try_state::<AppState>() {
            if let Err(err) = refresh_443_entry_geo_internal(&app_handle, &st, force_recheck_all).await
            {
                tracing::debug!("background 443 entry-IP geo classification skipped: {err}");
            }
        }
    });
}


#[tauri::command]
pub async fn refresh_443_entry_geo(
    app: AppHandle,
    state: State<'_, AppState>,
    force_recheck_all: Option<bool>,
) -> Result<usize, String> {
    refresh_443_entry_geo_internal(&app, &state, force_recheck_all.unwrap_or(true)).await
}


pub(in crate::commands) fn parse_global_preaccel_scope(raw: &str) -> Result<GlobalPreAccelScope, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "proxy_apps_only" => Ok(GlobalPreAccelScope::ProxyAppsOnly),
        "all_non_443_tcp" | "all_non443_tcp" => Ok(GlobalPreAccelScope::AllNon443Tcp),
        other => Err(format!(
            "未知的全局底层预代理范围 `{other}`，仅支持 `proxy_apps_only` 或 `all_non_443_tcp`"
        )),
    }
}


pub(in crate::commands) fn normalize_global_target_processes(processes: Vec<String>) -> Vec<String> {
    let mut out = Vec::with_capacity(processes.len());
    let mut seen: HashSet<String> = HashSet::new();
    for raw in processes {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if seen.insert(lower) {
            out.push(trimmed.to_string());
        }
    }
    out
}


/// Reconcile active relay and enforce zero-relay auto-convergence after mutating `preaccel_relays`:
/// returns `(cfg_changed, auto_disabled_preaccel)`.
pub(in crate::commands) fn converge_preaccel_after_relay_mutation(
    cfg: &mut AppConfig,
    enabled_relay_ids: &HashSet<String>,
) -> (bool, bool) {
    let mut cfg_changed = config::reconcile_dangling_active_relay(cfg, enabled_relay_ids);
    let auto_disabled_preaccel = enabled_relay_ids.is_empty()
        && (cfg.preaccel.enabled || cfg.preaccel.global_bypass_enabled);
    if auto_disabled_preaccel {
        cfg.preaccel.sync_unified_enabled(false);
        cfg_changed = true;
    }
    (cfg_changed, auto_disabled_preaccel)
}


/// Preserve persisted `last_speed_ref_node` when editing a relay whose endpoint (`server`, `port`,
/// `protocol`) did not change and whose cached speed metrics are still present.
pub(in crate::commands) fn preserve_relay_speed_ref_on_edit(
    relay: &mut PreAccelRelay,
    prev: Option<&PreAccelRelay>,
) {
    let Some(old_relay) = prev else {
        return;
    };
    let endpoint_unchanged = old_relay.server.trim().eq_ignore_ascii_case(relay.server.trim())
        && old_relay.port == relay.port
        && old_relay
            .protocol
            .trim()
            .eq_ignore_ascii_case(relay.protocol.trim());
    let has_speed_metrics = relay.last_up_mbps.is_some()
        || relay.last_down_mbps.is_some()
        || relay.last_mbps.is_some();
    let incoming_ref_empty = relay
        .last_speed_ref_node
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_none();
    if !endpoint_unchanged {
        relay.last_probe_ms = None;
        relay.last_mbps = None;
        relay.last_up_mbps = None;
        relay.last_down_mbps = None;
        relay.last_direct_up_mbps = None;
        relay.last_direct_down_mbps = None;
        relay.last_speed_ref_node = None;
    } else if !has_speed_metrics {
        relay.last_speed_ref_node = None;
    } else if incoming_ref_empty {
        relay.last_speed_ref_node = old_relay.last_speed_ref_node.clone();
    }
    if endpoint_unchanged {
        if relay.last_direct_up_mbps.is_none() {
            relay.last_direct_up_mbps = old_relay.last_direct_up_mbps;
        }
        if relay.last_direct_down_mbps.is_none() {
            relay.last_direct_down_mbps = old_relay.last_direct_down_mbps;
        }
    }
}


#[tauri::command]
pub async fn upsert_preaccel_relay(
    app: AppHandle,
    state: State<'_, AppState>,
    mut relay: PreAccelRelay,
) -> Result<PreAccelRelay, String> {
    if relay.id.trim().is_empty() {
        relay.id = format!("relay-{}", uuid::Uuid::new_v4().simple());
    }
    catcloud_core::preaccel::schema::validate_relay_strict(&relay).map_err(|e| e.to_string())?;
    let _cfg_guard = state.config_transition_lock.lock().await;
    let prev_cfg = state.snapshot_config();
    let (prev_relay, enabled_relay_ids) = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        let prev = db
            .get_preaccel_relay(&relay.id)
            .map_err(|e| e.to_string())?;
        preserve_relay_speed_ref_on_edit(&mut relay, prev.as_ref());
        db.upsert_preaccel_relay(&relay).map_err(|e| e.to_string())?;
        let enabled_ids: HashSet<String> = db
            .list_preaccel_relays(true)
            .map_err(|e| e.to_string())?
            .into_iter()
            .map(|r| r.id)
            .collect();
        (prev, enabled_ids)
    };
    let mut cfg = (*prev_cfg).clone();
    let (cfg_changed, auto_disabled_preaccel) =
        converge_preaccel_after_relay_mutation(&mut cfg, &enabled_relay_ids);
    if cfg_changed {
        config::save(&state.paths, &cfg).map_err(|e| e.to_string())?;
        if let Ok(mut guard) = state.config.write() {
            *guard = Arc::new(cfg.clone());
        }
    }
    if let Some(outcome) = trigger_reload_if_running(&app, &state, false).await {
        if outcome.rejected {
            if let Ok(db) = state.storage.lock() {
                match prev_relay {
                    Some(ref old_relay) => {
                        let _ = db.upsert_preaccel_relay(old_relay);
                        if old_relay.last_speed_ref_node.is_none() {
                            let _ = db.update_preaccel_speed_metrics_with_ref(
                                &old_relay.id,
                                None,
                                None,
                                None,
                                Some(None),
                            );
                        }
                    }
                    None => {
                        let _ = db.delete_preaccel_relay(&relay.id);
                    }
                }
            }
            if cfg_changed {
                let _ = config::save(&state.paths, &prev_cfg);
                if let Ok(mut guard) = state.config.write() {
                    *guard = Arc::clone(&prev_cfg);
                }
            }
            sync_tray_and_window_side_effects(&app, &state, &prev_cfg);
            let detail = outcome
                .error
                .as_deref()
                .map(format_mihomo_error_for_user)
                .unwrap_or_else(|| "未知原因".to_string());
            return Err(format!(
                "保存国内中转「{}」失败，核心配置重载未通过：{detail}",
                relay.name
            ));
        }
    }
    let cfg = state.snapshot_config();
    if auto_disabled_preaccel {
        if state.global_preaccel.status().running
            || state.global_preaccel.status().mode == "suspended_for_tun"
        {
            let _ = state.global_preaccel.stop().await;
        }
        state.log_app_event(
            "info",
            "国内提速",
            "已无已启用的国内提速线路，已自动关闭国内提速开关并停止独立 443 隧道",
        );
    } else {
        sync_running_global_preaccel_if_active(&state, &cfg).await;
    }
    sync_tray_and_window_side_effects(&app, &state, &cfg);
    emit_config_updated(&app, &cfg);
    emit_relays_updated(&app);
    Ok(relay)
}


#[tauri::command]
pub async fn delete_preaccel_relay(
    app: AppHandle,
    state: State<'_, AppState>,
    relay_id: String,
) -> Result<bool, String> {
    let _cfg_guard = state.config_transition_lock.lock().await;
    let prev_cfg = state.snapshot_config();
    let (prev_relay, deleted, enabled_relay_ids) = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        let prev = db
            .get_preaccel_relay(&relay_id)
            .map_err(|e| e.to_string())?;
        let deleted = db
            .delete_preaccel_relay(&relay_id)
            .map_err(|e| e.to_string())?;
        let enabled_ids: HashSet<String> = db
            .list_preaccel_relays(true)
            .map_err(|e| e.to_string())?
            .into_iter()
            .map(|r| r.id)
            .collect();
        (prev, deleted, enabled_ids)
    };
    if deleted {
        let mut cfg = (*prev_cfg).clone();
        let (cfg_changed, auto_disabled_preaccel) =
            converge_preaccel_after_relay_mutation(&mut cfg, &enabled_relay_ids);
        if cfg_changed {
            config::save(&state.paths, &cfg).map_err(|e| e.to_string())?;
            if let Ok(mut guard) = state.config.write() {
                *guard = Arc::new(cfg.clone());
            }
        }
        if let Some(outcome) = trigger_reload_if_running(&app, &state, false).await {
            if outcome.rejected {
                if let Some(ref old_relay) = prev_relay {
                    if let Ok(db) = state.storage.lock() {
                        let _ = db.upsert_preaccel_relay(old_relay);
                    }
                }
                if cfg_changed {
                    let _ = config::save(&state.paths, &prev_cfg);
                    if let Ok(mut guard) = state.config.write() {
                        *guard = Arc::clone(&prev_cfg);
                    }
                }
                sync_tray_and_window_side_effects(&app, &state, &prev_cfg);
                let detail = outcome
                    .error
                    .as_deref()
                    .map(format_mihomo_error_for_user)
                    .unwrap_or_else(|| "未知原因".to_string());
                return Err(format!("删除国内中转失败，核心配置重载未通过：{detail}"));
            }
        }
        let cfg = state.snapshot_config();
        if auto_disabled_preaccel {
            if state.global_preaccel.status().running
                || state.global_preaccel.status().mode == "suspended_for_tun"
            {
                let _ = state.global_preaccel.stop().await;
            }
            state.log_app_event(
                "info",
                "国内提速",
                "删除中转后已无已启用的国内提速线路，已自动关闭国内提速开关并停止独立 443 隧道",
            );
        } else {
            sync_running_global_preaccel_if_active(&state, &cfg).await;
        }
        sync_tray_and_window_side_effects(&app, &state, &cfg);
        emit_config_updated(&app, &cfg);
        emit_relays_updated(&app);
    }
    Ok(deleted)
}


/// Single authoritative entry point for the app-wide unified "国内提速" master switch.
/// Keeps `preaccel.enabled` and `preaccel.global_bypass_enabled` strictly synchronized, reloads
/// the running main core when active, coordinates standalone 443 / WinDivert acceleration, and
/// automatically downloads + hot-upgrades WinDivert in the background on Windows x64 when missing.
pub async fn toggle_preaccel_internal(
    app: &AppHandle,
    state: &AppState,
    enabled: bool,
) -> Result<bool, String> {
    let _cfg_guard = state.config_transition_lock.lock().await;
    let old_cfg = state.snapshot_config();
    let old_preaccel_enabled = old_cfg.preaccel.enabled;
    let old_preaccel_global = old_cfg.preaccel.global_bypass_enabled;
    let mut cfg = (*old_cfg).clone();
    let rt_now = state.snapshot_runtime();
    let core_running = rt_now.running || state.adapter.has_live_controller().await;
    let tun_ready = is_tun_privilege_ready(state);
    let proxy_active = is_proxy_takeover_active(core_running, &cfg, tun_ready);
    let tun_active = is_live_tun_active(state, &cfg, &rt_now, core_running);

    if enabled {
        // Hard zero-relay gate: NEVER persist `preaccel.enabled = true` or spawn WinDivert
        // when no enabled domestic relay exists in SQLite.
        let enabled_relays = load_enabled_preaccel_relays(state)?;
        if enabled_relays.is_empty() {
            if cfg.preaccel.enabled || cfg.preaccel.global_bypass_enabled {
                cfg.preaccel.sync_unified_enabled(false);
                let _ = config::save(&state.paths, &cfg);
                if let Ok(mut guard) = state.config.write() {
                    *guard = Arc::new(cfg.clone());
                }
                sync_tray_and_window_side_effects(app, state, &cfg);
                emit_config_updated(app, &cfg);
            }
            state.log_app_event(
                "warning",
                "国内提速",
                "尝试开启国内提速但尚未添加已启用的国内提速线路，已拒绝开启",
            );
            return Err(NO_ENABLED_RELAY_ERROR.to_string());
        }

        cfg.preaccel.sync_unified_enabled(true);
        // When user turns ON domestic pre-acceleration while main proxy is OFF ("pure preaccel
        // standalone mode"), automatically re-enable standalone WinDivert so toggling the master
        // switch behaves intuitively even if the user previously turned off standalone WinDivert
        // while running CatCloud's main proxy.
        if !proxy_active && !cfg.preaccel.standalone_windivert_enabled {
            cfg.preaccel.standalone_windivert_enabled = true;
        }
        config::save(&state.paths, &cfg).map_err(|e| e.to_string())?;
        if let Ok(mut guard) = state.config.write() {
            *guard = Arc::new(cfg.clone());
        }

        // 1. If main proxy core is running, reload it to compile in-core 443 pre-acceleration.
        if core_running {
            let _ = trigger_reload_if_running(app, state, false).await;
        }

        // 2. When TUN is not already taking over all host traffic AND standalone WinDivert is
        //    enabled, ensure the standalone lightweight 443 engine is running (WinDivert excludes
        //    CatCloud's full PID tree and user-excluded processes).
        if !tun_active && cfg.preaccel.wants_standalone_windivert() {
            #[cfg(all(target_os = "windows", not(target_arch = "aarch64")))]
            let wd_present =
                locate_windivert_files(&state.paths, cfg.preaccel.windivert_dir.as_deref())
                    .is_some();
            #[cfg(all(target_os = "windows", not(target_arch = "aarch64")))]
            let can_host_wd = default_platform().capabilities().is_elevated
                || state.global_preaccel.helper_service_supports_global_preaccel()
                || state.cached_tun_service_snapshot().can_host_global_preaccel();

            let cur_global = state.snapshot_global_preaccel();
            let engine_res: Result<GlobalPreAccelStatus, String> = if cur_global.running {
                #[cfg(all(target_os = "windows", not(target_arch = "aarch64")))]
                {
                    if wd_present && can_host_wd && !cur_global.is_windivert_active {
                        let excluded_pids = collect_excluded_pids_for_global_preaccel(state);
                        state
                            .global_preaccel
                            .upgrade_to_windivert_in_place(&cfg, &enabled_relays, &excluded_pids)
                            .await
                            .map_err(|e| e.to_string())
                    } else {
                        if wd_present && !can_host_wd {
                            state.global_preaccel.set_install_state("need_elevation");
                        }
                        Ok(state.snapshot_global_preaccel())
                    }
                }
                #[cfg(not(all(target_os = "windows", not(target_arch = "aarch64"))))]
                {
                    Ok(cur_global)
                }
            } else {
                start_global_preaccel_engine(state, &cfg).await
            };

            match engine_res {
                Ok(global_st) => {
                    let detail = if global_st.is_windivert_active {
                        if proxy_active {
                            "已开启国内提速（猫猫代理 + WinDivert 底层透明加速同时运行）".to_string()
                        } else {
                            "已开启国内提速（WinDivert 底层透明加速运行中）".to_string()
                        }
                    } else if proxy_active {
                        "已开启国内提速（主代理核心已生效，独立通道待命中）".to_string()
                    } else if global_st.install_state == "need_elevation" {
                        "已开启国内提速（本地 443 通道待命，需管理员权限启用底层透明加速）"
                            .to_string()
                    } else if matches!(
                        global_st.install_state.as_str(),
                        "downloading" | "verifying"
                    ) {
                        "已开启国内提速（本地 443 通道已就绪，正在后台自动准备提速组件）"
                            .to_string()
                    } else {
                        match global_st.socks_port {
                            Some(port) => format!(
                                "已开启国内提速并启动本地独立 443 通道（127.0.0.1:{port}）"
                            ),
                            None => "已开启国内提速并启动本地独立 443 通道".to_string(),
                        }
                    };
                    state.log_app_event("info", "国内提速", &detail);
                }
                Err(err) => {
                    if proxy_active {
                        state.log_app_event(
                            "warning",
                            "国内提速",
                            &format!(
                                "猫猫代理内 443 提速已开启，但伴随独立底层通道启动失败：{err}"
                            ),
                        );
                    } else {
                        let mut rollback = state.clone_config();
                        rollback.preaccel.enabled = old_preaccel_enabled;
                        rollback.preaccel.global_bypass_enabled = old_preaccel_global;
                        rollback.preaccel.reconcile_unified_enabled();
                        let _ = config::save(&state.paths, &rollback);
                        if let Ok(mut guard) = state.config.write() {
                            *guard = Arc::new(rollback.clone());
                        }
                        state.log_app_event(
                            "error",
                            "国内提速",
                            &format!("启动独立底层国内提速失败：{err}"),
                        );
                        sync_tray_and_window_side_effects(app, state, &rollback);
                        let _ = app.emit(EVENT_CONFIG_UPDATED, UiAppConfigDto::from(&rollback));
                        return Err(err);
                    }
                }
            }

            #[cfg(all(target_os = "windows", not(target_arch = "aarch64")))]
            {
                if !wd_present {
                    maybe_spawn_auto_windivert_download(app, state, &cfg);
                } else if !can_host_wd {
                    state.global_preaccel.set_install_state("need_elevation");
                }
            }
        } else if !tun_active {
            if state.global_preaccel.status().running
                || state.global_preaccel.status().mode == "suspended_for_tun"
            {
                let _ = state.global_preaccel.stop().await;
            }
            state.log_app_event(
                "info",
                "国内提速",
                "已开启国内 443 提速（仅加速猫猫主代理，未启用底层 WinDivert 拦截第三方软件）",
            );
        } else {
            let active_relays: Vec<String> = load_enabled_preaccel_relays(state)
                .unwrap_or_default()
                .into_iter()
                .map(|r| r.name)
                .collect();
            let _ = state.global_preaccel.suspend_for_tun(active_relays).await;
            state.log_app_event("info", "国内提速", "已开启国内 443 提速（虚拟网卡主核心统一生效）");
            if cfg.preaccel.wants_standalone_windivert() {
                maybe_spawn_auto_windivert_download(app, state, &cfg);
            }
        }
    } else {
        cfg.preaccel.sync_unified_enabled(false);
        config::save(&state.paths, &cfg).map_err(|e| e.to_string())?;
        if let Ok(mut guard) = state.config.write() {
            *guard = Arc::new(cfg.clone());
        }
        if state.global_preaccel.status().running
            || state.global_preaccel.status().mode == "suspended_for_tun"
        {
            let _ = state.global_preaccel.stop().await;
        }
        if core_running {
            let _ = trigger_reload_if_running(app, state, false).await;
        }
        state.log_app_event("info", "国内提速", "已关闭国内 443 提速");
    }

    sync_tray_and_window_side_effects(app, state, &cfg);
    let _ = app.emit(EVENT_CONFIG_UPDATED, UiAppConfigDto::from(&cfg));
    if enabled {
        spawn_refresh_443_entry_geo(app, false);
    }
    Ok(enabled)
}


#[tauri::command]
pub async fn toggle_preaccel(
    app: AppHandle,
    state: State<'_, AppState>,
    enabled: bool,
) -> Result<bool, String> {
    toggle_preaccel_internal(&app, &state, enabled).await
}


#[tauri::command]
pub fn get_global_preaccel_status(
    state: State<'_, AppState>,
) -> Result<GlobalPreAccelStatus, String> {
    Ok(state.snapshot_global_preaccel())
}


/// Compatibility entry point delegating strictly to the single unified `toggle_preaccel_internal`.
pub async fn toggle_global_preaccel_internal(
    app: &AppHandle,
    state: &AppState,
    enabled: bool,
) -> Result<GlobalPreAccelStatus, String> {
    toggle_preaccel_internal(app, state, enabled).await?;
    Ok(state.snapshot_global_preaccel())
}


#[tauri::command]
pub async fn toggle_global_preaccel(
    app: AppHandle,
    state: State<'_, AppState>,
    enabled: bool,
) -> Result<GlobalPreAccelStatus, String> {
    toggle_global_preaccel_internal(&app, &state, enabled).await
}


#[tauri::command]
pub async fn update_global_preaccel_settings(
    app: AppHandle,
    state: State<'_, AppState>,
    scope: String,
    target_processes: Vec<String>,
    windivert_dir: Option<String>,
    excluded_processes: Option<Vec<String>>,
    standalone_windivert_enabled: Option<bool>,
) -> Result<GlobalPreAccelStatus, String> {
    let parsed_scope = parse_global_preaccel_scope(&scope)?;
    let normalized_processes = normalize_global_target_processes(target_processes);
    let normalized_excluded = excluded_processes.map(normalize_global_target_processes);
    let normalized_dir = windivert_dir
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let _cfg_guard = state.config_transition_lock.lock().await;
    let mut cfg = state.clone_config();
    cfg.preaccel.global_scope = parsed_scope;
    cfg.preaccel.global_target_processes = normalized_processes;
    if let Some(excluded) = normalized_excluded {
        cfg.preaccel.global_excluded_processes = excluded;
    }
    if let Some(standalone_flag) = standalone_windivert_enabled {
        cfg.preaccel.standalone_windivert_enabled = standalone_flag;
    }
    cfg.preaccel.windivert_dir = normalized_dir;

    config::save(&state.paths, &cfg).map_err(|e| format!("保存底层全局提速设置失败：{e}"))?;
    if let Ok(mut guard) = state.config.write() {
        *guard = Arc::new(cfg.clone());
    }

    let was_running = state.global_preaccel.status().running;
    let rt_now = state.snapshot_runtime();
    let core_running = rt_now.running || state.adapter.has_live_controller().await;
    let tun_active = is_live_tun_active(&state, &cfg, &rt_now, core_running);
    let status = if !cfg.preaccel.wants_standalone_windivert() {
        if was_running || state.global_preaccel.status().mode == "suspended_for_tun" {
            let _ = state.global_preaccel.stop().await;
        }
        state.snapshot_global_preaccel()
    } else if !tun_active {
        let relays = load_enabled_preaccel_relays(&state)?;
        if relays.is_empty() {
            if state.global_preaccel.status().mode == "suspended_for_tun" {
                let _ = state.global_preaccel.clear_suspended_for_tun().await;
            }
            state.snapshot_global_preaccel()
        } else if was_running {
            let excluded_pids = collect_excluded_pids_for_global_preaccel(&state);
            match state
                .global_preaccel
                .restart_windivert_if_running(&cfg, &relays, &excluded_pids)
                .await
            {
                Ok(st) => {
                    log_global_preaccel_verify_status(&state, "底层提速设置热重建", &st);
                    st
                }
                Err(err) => {
                    state.log_app_event(
                        "warning",
                        "国内提速",
                        &format!("更新底层全局提速设置后热重建引擎失败：{err}"),
                    );
                    sync_tray_and_window_side_effects(&app, &state, &cfg);
                    let _ = app.emit(EVENT_CONFIG_UPDATED, UiAppConfigDto::from(&cfg));
                    return Err(err.to_string());
                }
            }
        } else if standalone_windivert_enabled == Some(true) {
            match start_global_preaccel_engine(&state, &cfg).await {
                Ok(st) => {
                    log_global_preaccel_verify_status(&state, "开启独立底层提速启动", &st);
                    st
                }
                Err(err) => {
                    state.log_app_event(
                        "warning",
                        "国内提速",
                        &format!("开启独立底层提速引擎失败：{err}"),
                    );
                    sync_tray_and_window_side_effects(&app, &state, &cfg);
                    let _ = app.emit(EVENT_CONFIG_UPDATED, UiAppConfigDto::from(&cfg));
                    return Err(err);
                }
            }
        } else {
            if state.global_preaccel.status().mode == "suspended_for_tun" {
                let _ = state.global_preaccel.clear_suspended_for_tun().await;
            }
            state.snapshot_global_preaccel()
        }
    } else {
        state.snapshot_global_preaccel()
    };

    state.log_app_event(
        "info",
        "国内提速",
        &format!(
            "已更新底层全局提速设置（独立透明加速：{}，范围：{}，额外纳入 {} 个，排除进程 {} 个）",
            if cfg.preaccel.standalone_windivert_enabled {
                "开启"
            } else {
                "关闭"
            },
            cfg.preaccel.global_scope.as_str(),
            cfg.preaccel.global_target_processes.len(),
            cfg.preaccel.global_excluded_processes.len()
        ),
    );
    sync_tray_and_window_side_effects(&app, &state, &cfg);
    let _ = app.emit(EVENT_CONFIG_UPDATED, UiAppConfigDto::from(&cfg));
    Ok(status)
}


#[tauri::command]
pub async fn install_windivert_driver(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<GlobalPreAccelStatus, String> {
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (&app, &state);
        return Err(
            "WinDivert 驱动仅适用于 Windows 平台，当前系统请直接使用内置的本地独立 443 SOCKS5 通道"
                .to_string(),
        );
    }

    #[cfg(all(target_os = "windows", target_arch = "aarch64"))]
    {
        let _ = (&app, &state);
        return Err(
            "当前为 Windows ARM64 架构，官方 WinDivert v2.2.2 未提供原生 ARM64 内核驱动；请使用内置的「本地独立 443 通道 (SOCKS5)」为其它软件提速"
                .to_string(),
        );
    }

    #[cfg(all(target_os = "windows", not(target_arch = "aarch64")))]
    {
        if state
            .windivert_installing
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err("WinDivert 驱动正在下载安装中，请稍候片刻".to_string());
        }
        let _flag_guard = AtomicFlagResetGuard(Arc::clone(&state.windivert_installing));

        let cfg = state.snapshot_config();
        state.global_preaccel.set_install_state("downloading");
        sync_tray_and_window_side_effects(&app, &state, &cfg);

        let rt = state.snapshot_runtime();
        let active_mixed_port = if rt.running && rt.mixed_port > 0 {
            Some(rt.mixed_port)
        } else {
            None
        };
        let proxy_candidates = build_default_windivert_proxy_candidates(active_mixed_port);

        let installed_dir = match download_and_install_windivert_with_fallbacks(
            &state.paths,
            &proxy_candidates,
        )
        .await
        {
            Ok(dir) => dir,
            Err(e) => {
                let msg = e.to_string();
                state.global_preaccel.set_install_state("failed");
                state.log_app_event("error", "国内提速", &format!("安装 WinDivert 驱动失败：{msg}"));
                let latest_cfg = state.snapshot_config();
                sync_tray_and_window_side_effects(&app, &state, &latest_cfg);
                return Err(msg);
            }
        };

        state.global_preaccel.set_install_state("verifying");
        let latest_cfg = state.snapshot_config();
        sync_tray_and_window_side_effects(&app, &state, &latest_cfg);

        state.log_app_event(
            "info",
            "国内提速",
            &format!(
                "已下载并通过 SHA-256 校验安装官方 WinDivert v2.2.2 驱动至 {}",
                installed_dir.display()
            ),
        );

        let can_host_wd = default_platform().capabilities().is_elevated
            || state.global_preaccel.helper_service_supports_global_preaccel()
            || state.cached_tun_service_snapshot().can_host_global_preaccel();
        if can_host_wd {
            // Acquire outer `config_transition_lock` before checking latest config/TUN and
            // upgrading/starting WinDivert so TUN and WinDivert can never race open.
            let _cfg_guard = state.config_transition_lock.lock().await;
            let latest_cfg = state.snapshot_config();
            let latest_rt = state.snapshot_runtime();
            let core_running = latest_rt.running || state.adapter.has_live_controller().await;
            let tun_active = is_live_tun_active(&state, &latest_cfg, &latest_rt, core_running);
            let current = state.snapshot_global_preaccel();
            if !state.shutting_down.load(Ordering::SeqCst)
                && latest_cfg.preaccel.wants_standalone_windivert()
                && !tun_active
            {
                if current.running && !current.is_windivert_active {
                    match load_enabled_preaccel_relays(&state) {
                        Ok(relays) if !relays.is_empty() => {
                            let excluded_pids = collect_excluded_pids_for_global_preaccel(&state);
                            match state
                                .global_preaccel
                                .upgrade_to_windivert_in_place(&latest_cfg, &relays, &excluded_pids)
                                .await
                            {
                                Ok(upgraded) if upgraded.is_windivert_active => {
                                    log_global_preaccel_verify_status(
                                        &state,
                                        "WinDivert 安装后原地热升格",
                                        &upgraded,
                                    );
                                }
                                Ok(upgraded) => {
                                    if upgraded.install_state == "verifying" {
                                        state.global_preaccel.set_install_state(
                                            if upgraded.windivert_available {
                                                "ready"
                                            } else {
                                                "idle"
                                            },
                                        );
                                    }
                                    let final_upgraded = state.snapshot_global_preaccel();
                                    log_global_preaccel_verify_status(
                                        &state,
                                        "WinDivert 安装后热升格探测",
                                        &final_upgraded,
                                    );
                                }
                                Err(err) => {
                                    if state.snapshot_global_preaccel().install_state == "verifying"
                                    {
                                        state.global_preaccel.set_install_state("failed");
                                    }
                                    let failed_st = state.snapshot_global_preaccel();
                                    log_global_preaccel_verify_status(
                                        &state,
                                        "WinDivert 安装后原地热升格失败",
                                        &failed_st,
                                    );
                                    state.log_app_event(
                                        "warning",
                                        "国内提速",
                                        &format!(
                                            "驱动就绪后原地热升格 WinDivert 透明模式失败：{err}"
                                        ),
                                    );
                                }
                            }
                        }
                        _ => {
                            state.global_preaccel.set_install_state("ready");
                        }
                    }
                } else if !current.running {
                    if load_enabled_preaccel_relays(&state).is_ok_and(|relays| !relays.is_empty()) {
                        match start_global_preaccel_engine(&state, &latest_cfg).await {
                            Ok(_) => {
                                if state.snapshot_global_preaccel().install_state == "verifying" {
                                    state.global_preaccel.set_install_state("ready");
                                }
                            }
                            Err(err) => {
                                state.global_preaccel.set_install_state("ready");
                                state.log_app_event(
                                    "warning",
                                    "国内提速",
                                    &format!("驱动就绪后自动启动 WinDivert 透明模式失败：{err}"),
                                );
                            }
                        }
                    } else {
                        state.global_preaccel.set_install_state("ready");
                    }
                } else {
                    state.global_preaccel.set_install_state("ready");
                }
            } else {
                state.global_preaccel.set_install_state("ready");
            }
            drop(_cfg_guard);
        } else {
            state.global_preaccel.set_install_state("need_elevation");
        }

        let final_cfg = state.snapshot_config();
        sync_tray_and_window_side_effects(&app, &state, &final_cfg);
        let _ = app.emit(EVENT_CONFIG_UPDATED, UiAppConfigDto::from(&final_cfg));
        Ok(state.snapshot_global_preaccel())
    }
}


#[tauri::command]
pub async fn verify_global_preaccel(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<GlobalPreAccelStatus, String> {
    let _cfg_guard = state.config_transition_lock.lock().await;
    let cfg = state.snapshot_config();
    let rt = state.snapshot_runtime();
    let core_running = rt.running || state.adapter.has_live_controller().await;
    let tun_active = is_live_tun_active(&state, &cfg, &rt, core_running);
    if !cfg.preaccel.wants_standalone_windivert() || tun_active {
        return Ok(state.snapshot_global_preaccel());
    }

    let main_core_pid = if rt.running {
        rt.pid.filter(|&p| p > 0)
    } else {
        None
    };
    let is_admin = default_platform().capabilities().is_elevated;
    let relays = load_enabled_preaccel_relays(&state).unwrap_or_default();
    let excluded_pids = collect_excluded_pids_for_global_preaccel(&state);

    state.global_preaccel.sync_main_core_pid(main_core_pid);
    tracing::debug!(
        is_admin,
        ?main_core_pid,
        bin_dir = %state.paths.bin_dir.display(),
        preaccel_enabled = cfg.preaccel.enabled,
        "running on-demand WinDivert dataplane reverification"
    );

    // Push immediate `probing` runtime & tray snapshot before starting dataplane verification so
    // the UI and system tray never falsely show active status while probing is in flight.
    if cfg!(all(target_os = "windows", not(target_arch = "aarch64")))
        && state.snapshot_global_preaccel().running
    {
        emit_preaccel_verify_override_snapshots(&app, &state, "probing", None);
    }

    match state
        .global_preaccel
        .reverify_windivert(&cfg, &relays, &excluded_pids)
        .await
    {
        Ok(status) => {
            log_global_preaccel_verify_status(&state, "手动重新探测底层提速", &status);
            emit_runtime_snapshot(&app, &state);
            refresh_tray(&app, &state);
            Ok(status)
        }
        Err(err) => {
            let err_msg = err.to_string();
            let latest = state.snapshot_global_preaccel();
            log_global_preaccel_verify_status(&state, "手动重新探测底层提速失败", &latest);
            state.log_app_event(
                "warning",
                "国内提速",
                &format!(
                    "手动重新探测底层提速异常（权限：{}）：{err_msg}",
                    if is_admin { "管理员" } else { "普通用户" }
                ),
            );
            emit_runtime_snapshot(&app, &state);
            refresh_tray(&app, &state);
            Err(err_msg)
        }
    }
}


#[tauri::command]
pub async fn relaunch_as_admin_for_global_preaccel(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<bool, String> {
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (&app, &state);
        Err(
            "当前系统无需 Windows 管理员提权，可直接使用内置「本地独立 443 通道」为其它软件提速"
                .to_string(),
        )
    }

    #[cfg(target_os = "windows")]
    {
        // Never dirty-write `preaccel.enabled` / `global_bypass_enabled` to disk before UAC
        // succeeds. The elevated replacement instance receives `--enable-global-preaccel` and
        // persists config only after `toggle_global_preaccel_internal(..., true)` starts cleanly.
        relaunch_self_with_elevation_flags(&app, &state, false, true).await
    }
}


/// Apply a manual domestic pre-acceleration relay selection without bypassing the automatic
/// failover pool:
/// - Selecting `""` / `"auto"` / `"load_balance"` clears `active_relay_id` and restores multi-cloud
///   automatic dispatch (`Auto` or `LoadBalance`).
/// - Selecting a concrete relay sets `active_relay_id` with `auto_failover = true` so
///   `PREACCEL_SELECT_GROUP` continues pointing to `PREACCEL_FALLBACK_GROUP` (promoting this relay
///   to index 0 while retaining automatic failover + `DIRECT` safety net), and ALWAYS sets
///   `dispatch_strategy` to `PreAccelDispatchStrategy::Fallback` so strategy enum and actual
///   behavior remain 100% consistent (never leaving a misleading `Auto + Some(id)` pair).
pub(in crate::commands) fn apply_preaccel_relay_selection_to_config(
    cfg: &mut AppConfig,
    relay: Option<&PreAccelRelay>,
    explicit_auto_strategy: Option<PreAccelDispatchStrategy>,
) -> bool {
    cfg.preaccel.auto_failover = true;
    if let Some(target) = relay {
        let had_active_relay = cfg
            .preaccel
            .active_relay_id
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        let switched_from_lb = cfg.preaccel.dispatch_strategy
            == PreAccelDispatchStrategy::LoadBalance
            || (cfg.preaccel.dispatch_strategy == PreAccelDispatchStrategy::Auto
                && !had_active_relay);
        cfg.preaccel.active_relay_id = Some(target.id.clone());
        cfg.preaccel.dispatch_strategy = PreAccelDispatchStrategy::Fallback;
        switched_from_lb
    } else {
        cfg.preaccel.active_relay_id = None;
        cfg.preaccel.dispatch_strategy =
            explicit_auto_strategy.unwrap_or(PreAccelDispatchStrategy::Auto);
        false
    }
}


/// Switch active pre-acceleration relay while strictly preserving automatic failover fallback.
/// Caller MUST already hold outer `state.config_transition_lock`.
async fn select_preaccel_relay_locked(
    app: &AppHandle,
    state: &AppState,
    relay_id: String,
) -> Result<String, String> {
    let trimmed_id = relay_id.trim();
    let restore_auto_mode = trimmed_id.is_empty()
        || trimmed_id.eq_ignore_ascii_case("auto")
        || trimmed_id.eq_ignore_ascii_case("load_balance");

    if restore_auto_mode {
        let target_strategy = if trimmed_id.eq_ignore_ascii_case("load_balance") {
            PreAccelDispatchStrategy::LoadBalance
        } else {
            PreAccelDispatchStrategy::Auto
        };
        let prev_cfg = state.snapshot_config();
        let mut cfg = (*prev_cfg).clone();
        apply_preaccel_relay_selection_to_config(&mut cfg, None, Some(target_strategy));
        config::save(&state.paths, &cfg).map_err(|e| e.to_string())?;
        if let Ok(mut guard) = state.config.write() {
            *guard = Arc::new(cfg.clone());
        }
        if state.adapter.has_live_controller().await {
            if let Some(outcome) = trigger_reload_if_running(app, state, true).await {
                if outcome.rejected {
                    let _ = config::save(&state.paths, &prev_cfg);
                    if let Ok(mut guard) = state.config.write() {
                        *guard = Arc::clone(&prev_cfg);
                    }
                    sync_tray_and_window_side_effects(app, state, &prev_cfg);
                    let detail = outcome
                        .error
                        .as_deref()
                        .map(format_mihomo_error_for_user)
                        .unwrap_or_else(|| "未知原因".to_string());
                    return Err(format!(
                        "切换国内提速自动调度模式失败，核心配置重载未通过：{detail}"
                    ));
                }
            }
            let _ = state
                .adapter
                .select_group_proxy(
                    catcloud_core::core_adapter::PREACCEL_SELECT_GROUP_NAME,
                    catcloud_core::core_adapter::PREACCEL_FALLBACK_GROUP_NAME,
                )
                .await;
        }
        sync_running_global_preaccel_if_active(state, &cfg).await;
        state.log_app_event(
            "info",
            "国内提速",
            &format!(
                "已恢复国内提速自动多云调度（模式：{}，入口保持指向自动容灾池）",
                target_strategy.as_str()
            ),
        );
        sync_tray_and_window_side_effects(app, state, &cfg);
        emit_config_updated(app, &cfg);
        emit_relays_updated(app);
        return Ok(target_strategy.as_str().to_string());
    }

    let relay = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        db.get_preaccel_relay(trimmed_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("未找到指定国内中转（{trimmed_id}）"))?
    };
    let prev_cfg = state.snapshot_config();
    let mut cfg = (*prev_cfg).clone();
    let switched_from_lb = apply_preaccel_relay_selection_to_config(&mut cfg, Some(&relay), None);
    config::save(&state.paths, &cfg).map_err(|e| e.to_string())?;
    if let Ok(mut guard) = state.config.write() {
        *guard = Arc::new(cfg.clone());
    }
    if state.adapter.has_live_controller().await {
        // Trigger L2 hot reload so `PREACCEL_FALLBACK_GROUP` promotes this relay to index 0
        // while `PREACCEL_SELECT_GROUP` continues pointing to `PREACCEL_FALLBACK_GROUP` for
        // automatic failover + DIRECT safety net (never locking a single relay bare).
        if let Some(outcome) = trigger_reload_if_running(app, state, true).await {
            if outcome.rejected {
                let _ = config::save(&state.paths, &prev_cfg);
                if let Ok(mut guard) = state.config.write() {
                    *guard = Arc::clone(&prev_cfg);
                }
                sync_tray_and_window_side_effects(app, state, &prev_cfg);
                let detail = outcome
                    .error
                    .as_deref()
                    .map(format_mihomo_error_for_user)
                    .unwrap_or_else(|| "未知原因".to_string());
                return Err(format!(
                    "切换国内中转「{}」失败，核心配置重载未通过：{detail}",
                    relay.name
                ));
            }
        }
        let _ = state
            .adapter
            .select_group_proxy(
                catcloud_core::core_adapter::PREACCEL_SELECT_GROUP_NAME,
                catcloud_core::core_adapter::PREACCEL_FALLBACK_GROUP_NAME,
            )
            .await;
    }
    sync_running_global_preaccel_if_active(state, &cfg).await;
    let mode_note = if switched_from_lb {
        "（已从多云均衡切为主备置顶模式，保留其余中转与直连自动兜底；可随时一键切回多云均衡）"
    } else {
        "（已置顶至主备优先顺位，保留其余中转与直连自动故障转移兜底）"
    };
    state.log_app_event(
        "info",
        "国内提速",
        &format!("已切换国内提速优先中转至「{}」{mode_note}", relay.name),
    );
    sync_tray_and_window_side_effects(app, state, &cfg);
    emit_config_updated(app, &cfg);
    emit_relays_updated(app);
    Ok(relay.id)
}


fn format_relay_health_brief(relay: &PreAccelRelay) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(ms) = relay.last_probe_ms.filter(|v| v.is_finite() && *v > 0.0) {
        parts.push(format!("延迟 {ms:.1} ms"));
    }
    let e2e_up = relay
        .last_up_mbps
        .or(relay.last_mbps)
        .filter(|v| v.is_finite() && *v > 0.0);
    let e2e_down = relay.last_down_mbps.filter(|v| v.is_finite() && *v > 0.0);
    if e2e_up.is_some() || e2e_down.is_some() {
        let up_s = e2e_up
            .map(|v| format!("{v:.1}"))
            .unwrap_or_else(|| "--".to_string());
        let down_s = e2e_down
            .map(|v| format!("{v:.1}"))
            .unwrap_or_else(|| "--".to_string());
        parts.push(format!("端到端 {up_s}/{down_s} Mbps"));
    } else {
        let d_up = relay
            .last_direct_up_mbps
            .filter(|v| v.is_finite() && *v > 0.0);
        let d_down = relay
            .last_direct_down_mbps
            .filter(|v| v.is_finite() && *v > 0.0);
        if d_up.is_some() || d_down.is_some() {
            let up_s = d_up
                .map(|v| format!("{v:.1}"))
                .unwrap_or_else(|| "--".to_string());
            let down_s = d_down
                .map(|v| format!("{v:.1}"))
                .unwrap_or_else(|| "--".to_string());
            parts.push(format!("直连 {up_s}/{down_s} Mbps"));
        }
    }
    if parts.is_empty() {
        "未测速健康备线".to_string()
    } else {
        parts.join("，")
    }
}


/// After relay latency or throughput benchmarks persist fresh metrics, check whether the active
/// domestic pre-acceleration relay is degraded while a healthy enabled backup exists.
///
/// When `cfg.preaccel.enabled && cfg.preaccel.auto_failover`, automatically switches
/// `active_relay_id` to the best healthy backup, hot-reloads the running core & standalone
/// tunnel, records a clear `[国内提速]` event, and refreshes UI / tray state.
pub(in crate::commands) async fn maybe_auto_failover_degraded_preaccel_relay(
    app: &AppHandle,
    state: &AppState,
    trigger_source: &str,
) -> Option<String> {
    let quick_cfg = state.snapshot_config();
    if !quick_cfg.preaccel.enabled || !quick_cfg.preaccel.auto_failover {
        return None;
    }

    let _cfg_guard = state.config_transition_lock.lock().await;
    let prev_cfg = state.snapshot_config();
    if !prev_cfg.preaccel.enabled || !prev_cfg.preaccel.auto_failover {
        return None;
    }

    let mut enabled_relays = match state.storage.lock() {
        Ok(db) => db.list_preaccel_relays(true).unwrap_or_default(),
        Err(_) => return None,
    };
    if enabled_relays.len() < 2 {
        return None;
    }
    enabled_relays.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));

    let explicit_active_id = prev_cfg
        .preaccel
        .active_relay_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let host_selection = select_physical_host_relays(&enabled_relays);
    let in_two_layer_lb = explicit_active_id.is_none()
        && host_selection.distinct_host_count >= 2
        && matches!(
            prev_cfg.preaccel.dispatch_strategy,
            PreAccelDispatchStrategy::Auto | PreAccelDispatchStrategy::LoadBalance
        );

    let current_primary = if let Some(aid) = explicit_active_id {
        enabled_relays.iter().find(|r| r.id == aid)
    } else if in_two_layer_lb {
        host_selection
            .primary_host_relays
            .first()
            .and_then(|p| enabled_relays.iter().find(|r| r.id == p.id))
            .or_else(|| enabled_relays.first())
    } else {
        enabled_relays.first()
    };

    let current_primary = current_primary?;

    if !is_relay_degraded_in_pool(current_primary, &enabled_relays) {
        // In auto multi-cloud LB mode, if another primary host representative is degraded,
        // silently hot-reload so `build_preaccel_proxy_groups` demotes the degraded member
        // out of the inner LB group without overriding the user's multi-cloud auto mode.
        if in_two_layer_lb {
            let degraded_lb_members: Vec<String> = host_selection
                .primary_host_relays
                .iter()
                .filter(|r| is_relay_degraded_in_pool(r, &enabled_relays))
                .map(|r| {
                    let reason = describe_relay_degradation_reason(r, &enabled_relays)
                        .unwrap_or_else(|| "性能劣化".to_string());
                    format!("「{}」({reason})", r.name)
                })
                .collect();
            if !degraded_lb_members.is_empty() {
                let _ = trigger_reload_if_running(app, state, false).await;
                sync_running_global_preaccel_if_active(state, &prev_cfg).await;
                state.log_app_event(
                    "warning",
                    "国内提速",
                    &format!(
                        "{trigger_source}检测到多云均衡池内中转劣化：{}，已自动重编译并移出均衡主池（保留兜底）",
                        degraded_lb_members.join("、")
                    ),
                );
                sync_tray_and_window_side_effects(app, state, &prev_cfg);
                emit_relays_updated(app);
                emit_runtime_snapshot(app, state);
            }
        }
        return None;
    }

    let best_id = pick_best_healthy_relay_id(&enabled_relays, Some(&current_primary.id))?;
    if best_id == current_primary.id {
        return None;
    }
    let best_relay = enabled_relays.iter().find(|r| r.id == best_id)?;

    let degradation_reason = describe_relay_degradation_reason(current_primary, &enabled_relays)
        .unwrap_or_else(|| "吞吐或延迟劣化".to_string());
    let backup_brief = format_relay_health_brief(best_relay);

    let mut cfg = (*prev_cfg).clone();
    apply_preaccel_relay_selection_to_config(&mut cfg, Some(best_relay), None);
    if let Err(err) = config::save(&state.paths, &cfg) {
        state.log_app_event(
            "warning",
            "国内提速",
            &format!(
                "{trigger_source}检测到主力中转「{}」劣化（{degradation_reason}），自动切备至「{}」保存配置失败：{err}",
                current_primary.name, best_relay.name
            ),
        );
        return None;
    }
    if let Ok(mut guard) = state.config.write() {
        *guard = Arc::new(cfg.clone());
    }

    if state.adapter.has_live_controller().await {
        if let Some(outcome) = trigger_reload_if_running(app, state, true).await {
            if outcome.rejected {
                let _ = config::save(&state.paths, &prev_cfg);
                if let Ok(mut guard) = state.config.write() {
                    *guard = Arc::clone(&prev_cfg);
                }
                sync_tray_and_window_side_effects(app, state, &prev_cfg);
                let detail = outcome
                    .error
                    .as_deref()
                    .map(format_mihomo_error_for_user)
                    .unwrap_or_else(|| "未知原因".to_string());
                state.log_app_event(
                    "warning",
                    "国内提速",
                    &format!(
                        "{trigger_source}检测到主力中转「{}」劣化（{degradation_reason}），自动切备至「{}」热重载未通过已回滚：{detail}",
                        current_primary.name, best_relay.name
                    ),
                );
                return None;
            }
        }
        let _ = state
            .adapter
            .select_group_proxy(
                catcloud_core::core_adapter::PREACCEL_SELECT_GROUP_NAME,
                catcloud_core::core_adapter::PREACCEL_FALLBACK_GROUP_NAME,
            )
            .await;
    }

    sync_running_global_preaccel_if_active(state, &cfg).await;
    state.log_app_event(
        "warning",
        "国内提速",
        &format!(
            "{trigger_source}触发国内提速自动熔断切备：原主力「{}」劣化（{degradation_reason}）→ 已切换至健康备线「{}」（{backup_brief}）",
            current_primary.name, best_relay.name
        ),
    );
    sync_tray_and_window_side_effects(app, state, &cfg);
    emit_config_updated(app, &cfg);
    emit_relays_updated(app);
    emit_runtime_snapshot(app, state);
    Some(best_relay.id.clone())
}


#[tauri::command]
pub async fn select_preaccel_relay(
    app: AppHandle,
    state: State<'_, AppState>,
    relay_id: String,
) -> Result<String, String> {
    let _cfg_guard = state.config_transition_lock.lock().await;
    select_preaccel_relay_locked(&app, &state, relay_id).await
}


#[tauri::command]
pub async fn failover_preaccel(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Option<String>, String> {
    let _cfg_guard = state.config_transition_lock.lock().await;
    let relays = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        db.list_preaccel_relays(true).map_err(|e| e.to_string())?
    };
    if relays.is_empty() {
        return Ok(None);
    }
    let cfg = state.snapshot_config();
    let cur_idx = cfg
        .preaccel
        .active_relay_id
        .as_deref()
        .and_then(|id| relays.iter().position(|r| r.id == id))
        .unwrap_or(relays.len() - 1);
    let next = &relays[(cur_idx + 1) % relays.len()];
    let selected = select_preaccel_relay_locked(&app, &state, next.id.clone()).await?;
    Ok(Some(selected))
}


#[tauri::command]
pub async fn import_mmrelay_input(
    app: AppHandle,
    state: State<'_, AppState>,
    raw: String,
) -> Result<Vec<PreAccelRelay>, String> {
    let bundle =
        catcloud_core::preaccel::schema::parse_mmrelay_clipboard(&raw).map_err(|e| e.to_string())?;
    let expected_fps: HashSet<(String, String, u16)> = bundle
        .relays
        .iter()
        .map(|r| {
            let proto = catcloud_core::preaccel::schema::RelayProtocol::parse(&r.protocol)
                .map(|p| p.mihomo_type().to_string())
                .unwrap_or_else(|| r.protocol.trim().to_ascii_lowercase());
            (proto, r.server.trim().to_ascii_lowercase(), r.port)
        })
        .collect();
    let (imported_count, warnings, persisted) = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        let (count, warnings) =
            catcloud_core::preaccel::import_relays_dedup_into_storage(&db, bundle.relays)
                .map_err(|e| e.to_string())?;
        if count == 0 && !warnings.is_empty() {
            return Err(warnings.join("；"));
        }
        let all = db.list_preaccel_relays(false).map_err(|e| e.to_string())?;
        let matched: Vec<PreAccelRelay> = all
            .into_iter()
            .filter(|r| {
                let proto = catcloud_core::preaccel::schema::RelayProtocol::parse(&r.protocol)
                    .map(|p| p.mihomo_type().to_string())
                    .unwrap_or_else(|| r.protocol.trim().to_ascii_lowercase());
                expected_fps.contains(&(proto, r.server.trim().to_ascii_lowercase(), r.port))
            })
            .collect();
        (count, warnings, matched)
    };
    if !warnings.is_empty() {
        state.log_app_event(
            "warning",
            "国内提速",
            &format!("导入国内中转存在跳过项：{}", warnings.join("；")),
        );
    }
    if let Some(outcome) = trigger_reload_if_running(&app, &state, false).await {
        if outcome.rejected {
            let detail = outcome
                .error
                .as_deref()
                .map(format_mihomo_error_for_user)
                .unwrap_or_else(|| "未知原因".to_string());
            let cfg = state.snapshot_config();
            sync_tray_and_window_side_effects(&app, &state, &cfg);
            emit_relays_updated(&app);
            return Err(format!(
                "已去重导入 {imported_count} 条国内中转，但核心配置热重载未通过：{detail}"
            ));
        }
    }
    let latest_cfg = state.snapshot_config();
    sync_running_global_preaccel_if_active(&state, &latest_cfg).await;
    sync_tray_and_window_side_effects(&app, &state, &latest_cfg);
    emit_config_updated(&app, &latest_cfg);
    emit_relays_updated(&app);
    Ok(persisted)
}

