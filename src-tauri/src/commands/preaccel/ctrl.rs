use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use catcloud_core::CatError;
use catcloud_core::config;
use catcloud_core::core_adapter::{ActiveConnection, MihomoAdapter};
use catcloud_core::models::AppConfig;
use catcloud_core::models::GlobalPreAccelScope;
use catcloud_core::models::HostRelayAffinity;
use catcloud_core::models::PreAccelDispatchStrategy;
use catcloud_core::models::PreAccelRelay;
use catcloud_core::platform::default_platform;
use catcloud_core::preaccel::classify_443_hosts_is_cn;
use catcloud_core::preaccel::generator::{
    PREACCEL_AFFINITY_GROUP_PREFIX, PREACCEL_DEGRADED_DIRECT_TOKEN, PREACCEL_FALLBACK_GROUP,
    PREACCEL_LB_GROUP, PREACCEL_SELECT_GROUP, cmp_healthy_relays,
    describe_relay_degradation_reason, format_preaccel_drain_target_label,
    is_preaccel_degraded_direct_chain, is_preaccel_dialer_target, is_relay_degraded_in_pool,
    is_relay_high_latency_degraded,
};
use catcloud_core::preaccel::global_tunnel::GlobalPreAccelStatus;
use catcloud_core::preaccel::schema::{PhysicalRelaySelection, select_physical_host_relays};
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
use crate::commands::core_lifecycle::trigger_reload_if_running_with_options;
use crate::commands::state::AppState;
use crate::commands::state::AtomicFlagResetGuard;
use crate::commands::state::EVENT_CONFIG_UPDATED;
use crate::commands::state::NO_ENABLED_RELAY_ERROR;
use crate::commands::state::UiAppConfigDto;
use crate::commands::state::percent_encode_path_segment;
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
    let (prev_relay, prev_affinities, enabled_relay_ids) = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        let prev = db
            .get_preaccel_relay(&relay.id)
            .map_err(|e| e.to_string())?;
        let endpoint_changed = prev.as_ref().is_some_and(|old| {
            !old.server.trim().eq_ignore_ascii_case(relay.server.trim())
                || old.port != relay.port
                || !old
                    .protocol
                    .trim()
                    .eq_ignore_ascii_case(relay.protocol.trim())
        });
        preserve_relay_speed_ref_on_edit(&mut relay, prev.as_ref());
        db.upsert_preaccel_relay(&relay).map_err(|e| e.to_string())?;
        let prev_affinities: Vec<HostRelayAffinity> = if endpoint_changed
            && let Some(ref old_relay) = prev
        {
            let old_server_norm =
                catcloud_core::storage::normalize_affinity_host_key(&old_relay.server);
            let affected: Vec<HostRelayAffinity> = db
                .list_host_relay_affinities()
                .map_err(|e| e.to_string())?
                .into_values()
                .filter(|aff| {
                    let has_relay = aff.relay_ids.iter().any(|id| id == &relay.id);
                    let remaining_empty = if has_relay {
                        aff.relay_ids.iter().all(|id| id == &relay.id)
                    } else {
                        aff.relay_ids.is_empty()
                    };
                    let has_old_tested_host = !old_server_norm.is_empty()
                        && remaining_empty
                        && aff.tested_relay_hosts.iter().any(|h| {
                            catcloud_core::storage::normalize_affinity_host_key(h)
                                == old_server_norm
                        });
                    has_relay || has_old_tested_host
                })
                .collect();
            if !affected.is_empty() {
                db.prune_relay_endpoint_from_affinities(&relay.id, Some(&old_relay.server))
                    .map_err(|e| e.to_string())?;
            }
            affected
        } else {
            Vec::new()
        };
        let enabled_ids: HashSet<String> = db
            .list_preaccel_relays(true)
            .map_err(|e| e.to_string())?
            .into_iter()
            .map(|r| r.id)
            .collect();
        (prev, prev_affinities, enabled_ids)
    };
    let mut cfg = (*prev_cfg).clone();
    let (cfg_changed, auto_disabled_preaccel) =
        converge_preaccel_after_relay_mutation(&mut cfg, &enabled_relay_ids);
    if cfg_changed {
        if let Err(err) = config::save(&state.paths, &cfg) {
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
                for aff in &prev_affinities {
                    let _ = db.upsert_host_relay_affinity(
                        &aff.host_key,
                        &aff.relay_ids,
                        &aff.tested_relay_hosts,
                    );
                }
            }
            return Err(err.to_string());
        }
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
                for aff in &prev_affinities {
                    let _ = db.upsert_host_relay_affinity(
                        &aff.host_key,
                        &aff.relay_ids,
                        &aff.tested_relay_hosts,
                    );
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
    state.reset_relay_low_down_streak(&relay.id);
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
    if !prev_affinities.is_empty() {
        emit_nodes_updated(&app);
    }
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
    let (prev_relay, prev_affinities, deleted, enabled_relay_ids) = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        let prev = db
            .get_preaccel_relay(&relay_id)
            .map_err(|e| e.to_string())?;
        let deleted = db
            .delete_preaccel_relay(&relay_id)
            .map_err(|e| e.to_string())?;
        let prev_affinities: Vec<HostRelayAffinity> = if deleted {
            let affected: Vec<HostRelayAffinity> = db
                .list_host_relay_affinities()
                .map_err(|e| e.to_string())?
                .into_values()
                .filter(|aff| aff.relay_ids.iter().any(|id| id == &relay_id))
                .collect();
            if !affected.is_empty() {
                db.prune_relay_id_from_affinities(&relay_id)
                    .map_err(|e| e.to_string())?;
            }
            affected
        } else {
            Vec::new()
        };
        let enabled_ids: HashSet<String> = db
            .list_preaccel_relays(true)
            .map_err(|e| e.to_string())?
            .into_iter()
            .map(|r| r.id)
            .collect();
        (prev, prev_affinities, deleted, enabled_ids)
    };
    if deleted {
        let mut cfg = (*prev_cfg).clone();
        let (cfg_changed, auto_disabled_preaccel) =
            converge_preaccel_after_relay_mutation(&mut cfg, &enabled_relay_ids);
        if cfg_changed {
            if let Err(err) = config::save(&state.paths, &cfg) {
                if let Ok(db) = state.storage.lock() {
                    if let Some(ref old_relay) = prev_relay {
                        let _ = db.upsert_preaccel_relay(old_relay);
                    }
                    for aff in &prev_affinities {
                        let _ = db.upsert_host_relay_affinity(
                            &aff.host_key,
                            &aff.relay_ids,
                            &aff.tested_relay_hosts,
                        );
                    }
                }
                return Err(err.to_string());
            }
            if let Ok(mut guard) = state.config.write() {
                *guard = Arc::new(cfg.clone());
            }
        }
        if let Some(outcome) = trigger_reload_if_running(&app, &state, false).await {
            if outcome.rejected {
                if let Ok(db) = state.storage.lock() {
                    if let Some(ref old_relay) = prev_relay {
                        let _ = db.upsert_preaccel_relay(old_relay);
                    }
                    for aff in &prev_affinities {
                        let _ = db.upsert_host_relay_affinity(
                            &aff.host_key,
                            &aff.relay_ids,
                            &aff.tested_relay_hosts,
                        );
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
        state.reset_relay_low_down_streak(&relay_id);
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
        if !prev_affinities.is_empty() {
            emit_nodes_updated(&app);
        }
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


/// Live delay threshold (ms) matching `preaccel_guard::PREACCEL_GUARD_HIGH_LATENCY_MS`
/// used when inspecting Mihomo controller proxy `history` during manual/failover switches.
pub(crate) const PREACCEL_LIVE_FAULTY_DELAY_THRESHOLD_MS: u64 = 120;

/// Return `true` for control/meta proxy group entries that must NEVER be used as a zombie-connection
/// match filter (preventing accidental teardown of `DIRECT` connections or healthy relay traffic).
pub(crate) fn is_preaccel_control_proxy_name(name: &str) -> bool {
    let trimmed = name.trim();
    trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("DIRECT")
        || trimmed.eq_ignore_ascii_case("REJECT")
        || trimmed.eq_ignore_ascii_case("PASS")
        || is_preaccel_dialer_target(trimmed)
}

fn is_drainable_preaccel_faulty_target(name: &str) -> bool {
    let trimmed = name.trim();
    trimmed == PREACCEL_DEGRADED_DIRECT_TOKEN || !is_preaccel_control_proxy_name(trimmed)
}

/// Authoritative 1-to-1 mapping from persisted `PreAccelRelay` IDs to their exact compiled Mihomo
/// proxy names (delegating directly to `catcloud_core::preaccel::generator` so controller URL
/// sanitization such as `/` -> `／` always stays in lockstep with compiled `runtime.yaml`).
pub(crate) fn build_compiled_preaccel_relay_id_to_name(
    enabled_relays_sorted: &[PreAccelRelay],
) -> HashMap<String, String> {
    catcloud_core::preaccel::generator::build_compiled_relay_id_to_proxy_name(
        enabled_relays_sorted,
    )
}

/// Collect compiled Mihomo proxy names of enabled per-host affinity relays that are NOT degraded
/// in SQLite and NOT flagged faulty in `live_faulty_proxy_names`, so global relay switches and
/// priority reorders never sever healthy per-host affinity connections.
pub(crate) fn collect_healthy_affinity_relay_names_for_ctrl(
    enabled_relays_sorted: &[PreAccelRelay],
    affinity_relay_ids: &HashSet<String>,
    live_faulty_proxy_names: &HashSet<String>,
) -> HashSet<String> {
    if enabled_relays_sorted.is_empty() || affinity_relay_ids.is_empty() {
        return HashSet::new();
    }
    let id_to_name = build_compiled_preaccel_relay_id_to_name(enabled_relays_sorted);
    let mut healthy = HashSet::new();
    for relay in enabled_relays_sorted {
        if !relay.enabled || !affinity_relay_ids.contains(relay.id.as_str()) {
            continue;
        }
        let Some(compiled_name) = id_to_name.get(&relay.id) else {
            continue;
        };
        if is_preaccel_control_proxy_name(compiled_name) {
            continue;
        }
        if is_relay_degraded_in_pool(relay, enabled_relays_sorted)
            || live_faulty_proxy_names.contains(compiled_name)
        {
            continue;
        }
        healthy.insert(compiled_name.clone());
    }
    healthy
}

/// Deterministically select active Mihomo connection IDs whose `chains` still traverse one of
/// `faulty_relay_names` while strictly protecting bare `DIRECT`, control/affinity group names,
/// unrelated nodes, connections already running on `keep_relay_name`, AND any live connection
/// routed through a per-host affinity group (`PREACCEL_AFFINITY_GROUP_PREFIX`) over a currently
/// healthy affinity relay (mirroring `watchdog/preaccel_guard.rs`).
///
/// When `faulty_relay_names` explicitly contains [`PREACCEL_DEGRADED_DIRECT_TOKEN`], also selects
/// overseas exit tunnels stuck on degraded `DIRECT` fallback through `PREACCEL_SELECT_GROUP` or
/// `PREACCEL_FALLBACK_GROUP` while NEVER matching ordinary domestic `DIRECT` rules.
///
/// Includes both application connections and `Inner` dialer-proxy tunnel connections carrying
/// multiplexed HTTP/2 / AnyTLS sessions over the faulty domestic relay.
pub(crate) fn select_zombie_connection_ids_for_faulty_relays(
    connections: &[ActiveConnection],
    faulty_relay_names: &[String],
    keep_relay_name: Option<&str>,
    healthy_affinity_relays: &HashSet<String>,
) -> Vec<String> {
    let keep = keep_relay_name
        .map(str::trim)
        .filter(|s| !is_preaccel_control_proxy_name(s));
    let drain_degraded_direct = faulty_relay_names
        .iter()
        .any(|name| name.trim() == PREACCEL_DEGRADED_DIRECT_TOKEN);
    let faulty_set: HashSet<&str> = faulty_relay_names
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|name| {
            *name != PREACCEL_DEGRADED_DIRECT_TOKEN
                && !is_preaccel_control_proxy_name(name)
                && Some(*name) != keep
        })
        .collect();
    if faulty_set.is_empty() && !drain_degraded_direct {
        return Vec::new();
    }

    let mut seen_ids: HashSet<&str> = HashSet::new();
    let mut ids: Vec<String> = Vec::new();
    for conn in connections {
        let id = conn.id.trim();
        if id.is_empty() {
            continue;
        }
        if let Some(keep_name) = keep
            && conn.chains.iter().any(|c| c.trim() == keep_name)
        {
            continue;
        }
        let uses_affinity_group = conn
            .chains
            .iter()
            .any(|c| c.trim().starts_with(PREACCEL_AFFINITY_GROUP_PREFIX));
        if uses_affinity_group
            && conn
                .chains
                .iter()
                .any(|c| healthy_affinity_relays.contains(c.trim()))
        {
            continue;
        }
        let matches_faulty_relay = !faulty_set.is_empty()
            && conn
                .chains
                .iter()
                .any(|c| faulty_set.contains(c.trim()));
        let matches_degraded_direct =
            drain_degraded_direct && is_preaccel_degraded_direct_chain(&conn.chains);
        if (matches_faulty_relay || matches_degraded_direct) && seen_ids.insert(id) {
            ids.push(id.to_string());
        }
    }
    ids
}

async fn close_matching_zombie_connections_once_with_adapter(
    adapter: &MihomoAdapter,
    effective_faulty: &[String],
    keep: Option<&str>,
    healthy_affinity_relays: &HashSet<String>,
    already_closed: &mut HashSet<String>,
) -> usize {
    let snapshot = match tokio::time::timeout(Duration::from_secs(3), adapter.list_connections())
        .await
    {
        Ok(Ok(snap)) => snap,
        Ok(Err(err)) => {
            tracing::debug!("failed to list Mihomo connections for preaccel zombie drain: {err}");
            return 0;
        }
        Err(_) => {
            tracing::debug!("timed out listing Mihomo connections for preaccel zombie drain");
            return 0;
        }
    };

    let target_ids: Vec<String> = select_zombie_connection_ids_for_faulty_relays(
        &snapshot.connections,
        effective_faulty,
        keep,
        healthy_affinity_relays,
    )
    .into_iter()
    .filter(|id| !already_closed.contains(id))
    .collect();
    if target_ids.is_empty() {
        return 0;
    }

    let mut closed = 0usize;
    for chunk in target_ids.chunks(8) {
        let mut join_set = tokio::task::JoinSet::new();
        for id in chunk {
            let adapter_owned = adapter.clone();
            let conn_id = id.clone();
            join_set.spawn(async move {
                let res = adapter_owned
                    .close_connection_with_timeout(&conn_id, Duration::from_millis(2500))
                    .await;
                (conn_id, res)
            });
        }
        while let Some(joined) = join_set.join_next().await {
            match joined {
                Ok((conn_id, Ok(()))) => {
                    if already_closed.insert(conn_id) {
                        closed += 1;
                    }
                }
                Ok((conn_id, Err(CatError::NotFound(_)))) => {
                    already_closed.insert(conn_id);
                }
                Ok((conn_id, Err(err))) => {
                    tracing::debug!(
                        "failed to close zombie preaccel connection `{conn_id}`: {err}"
                    );
                }
                Err(join_err) => {
                    tracing::debug!("zombie preaccel connection close task failed: {join_err}");
                }
            }
        }
    }

    closed
}

/// Core adapter-level zombie connection drainer shared by runtime guard and control commands.
/// Performs a lightweight 80ms follow-up sweep whenever the first pass closed connections so
/// concurrent in-flight dials over the departed faulty relay cannot linger behind, strictly
/// deduplicating by connection ID so slow-closing connections are never deleted or counted twice.
/// Returns `(effective_faulty_relay_names, closed_connection_count)`.
pub(crate) async fn drain_zombie_connections_with_adapter_and_shutdown(
    adapter: &MihomoAdapter,
    faulty_relay_names: &[String],
    keep_relay_name: Option<&str>,
    healthy_affinity_relays: &HashSet<String>,
    shutting_down: Option<&std::sync::atomic::AtomicBool>,
) -> (Vec<String>, usize) {
    let keep = keep_relay_name
        .map(str::trim)
        .filter(|s| !is_preaccel_control_proxy_name(s));
    let mut seen_names: HashSet<String> = HashSet::new();
    let effective_faulty: Vec<String> = faulty_relay_names
        .iter()
        .map(|s| s.trim())
        .filter(|s| is_drainable_preaccel_faulty_target(s) && Some(*s) != keep)
        .filter(|s| seen_names.insert((*s).to_string()))
        .map(ToString::to_string)
        .collect();
    if effective_faulty.is_empty()
        || shutting_down.is_some_and(|flag| flag.load(Ordering::SeqCst))
    {
        return (Vec::new(), 0);
    }

    let mut already_closed: HashSet<String> = HashSet::new();
    let first_pass = close_matching_zombie_connections_once_with_adapter(
        adapter,
        &effective_faulty,
        keep,
        healthy_affinity_relays,
        &mut already_closed,
    )
    .await;
    let second_pass = if first_pass > 0
        && !shutting_down.is_some_and(|flag| flag.load(Ordering::SeqCst))
    {
        tokio::time::sleep(Duration::from_millis(80)).await;
        if shutting_down.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
            0
        } else {
            close_matching_zombie_connections_once_with_adapter(
                adapter,
                &effective_faulty,
                keep,
                healthy_affinity_relays,
                &mut already_closed,
            )
            .await
        }
    } else {
        0
    };

    (effective_faulty, first_pass + second_pass)
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn drain_zombie_connections_with_adapter(
    adapter: &MihomoAdapter,
    faulty_relay_names: &[String],
    keep_relay_name: Option<&str>,
    healthy_affinity_relays: &HashSet<String>,
) -> (Vec<String>, usize) {
    drain_zombie_connections_with_adapter_and_shutdown(
        adapter,
        faulty_relay_names,
        keep_relay_name,
        healthy_affinity_relays,
        None,
    )
    .await
}

/// Precisely drain lingering Mihomo connections pinned to departed faulty/degraded domestic
/// pre-acceleration relays while strictly protecting live connections carried by healthy
/// per-host affinity relays, and record a `[国内提速]` event when any zombie connections were closed.
pub(crate) async fn drain_zombie_connections_for_faulty_relays(
    state: &AppState,
    faulty_relay_names: &[String],
    keep_relay_name: Option<&str>,
    departed_global_egresses: &[&str],
    context_label: &str,
) -> usize {
    if !state.adapter.has_live_controller().await {
        return 0;
    }
    let (mut enabled_relays, affinity_relay_ids): (Vec<PreAccelRelay>, HashSet<String>) = state
        .storage
        .lock()
        .ok()
        .map(|db| {
            let relays = db.list_preaccel_relays(true).unwrap_or_default();
            let aff_ids: HashSet<String> = db
                .list_host_relay_affinities()
                .unwrap_or_default()
                .into_values()
                .flat_map(|aff| aff.relay_ids.into_iter())
                .collect();
            (relays, aff_ids)
        })
        .unwrap_or_default();
    let healthy_affinity_relays = if !enabled_relays.is_empty() && !affinity_relay_ids.is_empty() {
        enabled_relays.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
        let id_to_name = build_compiled_preaccel_relay_id_to_name(&enabled_relays);
        let aff_proxy_names: Vec<String> = enabled_relays
            .iter()
            .filter(|r| affinity_relay_ids.contains(r.id.as_str()))
            .filter_map(|r| id_to_name.get(&r.id).cloned())
            .collect();
        let live_faulty_affinity =
            query_live_faulty_relay_names_from_history(state, &aff_proxy_names).await;
        collect_healthy_affinity_relay_names_for_ctrl(
            &enabled_relays,
            &affinity_relay_ids,
            &live_faulty_affinity,
        )
    } else {
        HashSet::new()
    };
    let keep_trimmed = keep_relay_name
        .map(str::trim)
        .filter(|s| !is_preaccel_control_proxy_name(s));
    let has_effective_faulty = faulty_relay_names.iter().any(|s| {
        let trimmed = s.trim();
        is_drainable_preaccel_faulty_target(trimmed) && Some(trimmed) != keep_trimmed
    });
    if has_effective_faulty {
        let affected: HashSet<String> = faulty_relay_names
            .iter()
            .filter(|name| {
                is_drainable_preaccel_faulty_target(name.trim()) && Some(name.trim()) != keep_trimmed
            })
            .cloned()
            .collect();
        state.reset_relay_path_storms_with_departed_list(&affected, departed_global_egresses);
        state.suppress_planned_closes();
    }

    let (effective_faulty, closed) = drain_zombie_connections_with_adapter_and_shutdown(
        &state.adapter,
        faulty_relay_names,
        keep_relay_name,
        &healthy_affinity_relays,
        Some(&state.shutting_down),
    )
    .await;
    if closed > 0 {
        let eff_set: HashSet<String> = effective_faulty.iter().cloned().collect();
        state.reset_relay_path_storms_with_departed_list(&eff_set, departed_global_egresses);
        let only_degraded_direct = effective_faulty
            .iter()
            .all(|name| name == PREACCEL_DEGRADED_DIRECT_TOKEN);
        let labels: Vec<&str> = effective_faulty
            .iter()
            .map(|name| format_preaccel_drain_target_label(name))
            .collect();
        if only_degraded_direct {
            state.log_app_event(
                "info",
                "国内提速",
                &format!(
                    "{context_label}（旧通道：{}），已清理临时降级直连残留隧道 {closed} 条",
                    labels.join("、")
                ),
            );
        } else {
            state.log_app_event(
                "warning",
                "国内提速",
                &format!(
                    "{context_label}（旧故障中转：{}），已断开旧故障中转残留连接 {closed} 条",
                    labels.join("、")
                ),
            );
        }
    }
    closed
}

/// Inspect a Mihomo `/proxies/{name}` JSON payload and return `true` when its latest recorded
/// health-check history entry indicates timeout (`delay == 0`) or severe high latency (`>= 120ms`).
pub(crate) fn is_controller_proxy_history_faulty(proxy_json: &serde_json::Value) -> bool {
    let Some(last_delay) = proxy_json
        .get("history")
        .and_then(serde_json::Value::as_array)
        .and_then(|arr| arr.last())
        .and_then(|entry| entry.get("delay"))
        .and_then(serde_json::Value::as_u64)
    else {
        return false;
    };
    last_delay == 0 || last_delay >= PREACCEL_LIVE_FAULTY_DELAY_THRESHOLD_MS
}

/// Collect compiled proxy names of departed domestic relays that are confirmed faulty/degraded
/// (either via persisted pool metrics or live Mihomo controller history). Healthy departed relays
/// are intentionally excluded so smooth recovery switches never sever healthy sessions.
pub(crate) fn collect_degraded_departed_relays(
    enabled_relays_sorted: &[PreAccelRelay],
    prev_active_id: Option<&str>,
    prev_live_proxy_name: Option<&str>,
    next_active_id: Option<&str>,
    live_faulty_proxy_names: &HashSet<String>,
) -> Vec<String> {
    let id_to_name = build_compiled_preaccel_relay_id_to_name(enabled_relays_sorted);
    let name_to_relay: HashMap<&str, &PreAccelRelay> = enabled_relays_sorted
        .iter()
        .filter_map(|r| id_to_name.get(&r.id).map(|name| (name.as_str(), r)))
        .collect();

    let next_id_clean = next_active_id
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let next_proxy_name = next_id_clean.and_then(|id| id_to_name.get(id).map(String::as_str));

    let mut candidates: Vec<String> = Vec::new();
    let mut seen_candidates: HashSet<String> = HashSet::new();

    if let Some(prev_id) = prev_active_id.map(str::trim).filter(|s| !s.is_empty())
        && Some(prev_id) != next_id_clean
        && let Some(prev_name) = id_to_name.get(prev_id)
        && !is_preaccel_control_proxy_name(prev_name)
        && Some(prev_name.as_str()) != next_proxy_name
        && seen_candidates.insert(prev_name.clone())
    {
        candidates.push(prev_name.clone());
    }

    if let Some(live_name) = prev_live_proxy_name
        .map(str::trim)
        .filter(|s| !is_preaccel_control_proxy_name(s))
        && Some(live_name) != next_proxy_name
        && seen_candidates.insert(live_name.to_string())
    {
        candidates.push(live_name.to_string());
    }

    candidates
        .into_iter()
        .filter(|cand| {
            let degraded_in_db = name_to_relay
                .get(cand.as_str())
                .is_some_and(|r| is_relay_degraded_in_pool(r, enabled_relays_sorted));
            degraded_in_db || live_faulty_proxy_names.contains(cand)
        })
        .collect()
}

/// Collect degraded/faulty departed relays when reordering pre-acceleration priorities.
/// Reuses [`collect_degraded_departed_relays`] so reordering healthy relays NEVER treats a healthy
/// former primary as faulty or severs healthy long-lived connections.
pub(crate) fn collect_degraded_departed_relays_for_reorder(
    prev_enabled_relays_sorted: &[PreAccelRelay],
    prev_primary_id: Option<&str>,
    prev_live_relays: &[String],
    next_primary_id: Option<&str>,
    live_faulty_proxy_names: &HashSet<String>,
) -> Vec<String> {
    let prev_live_first = prev_live_relays.first().map(String::as_str);
    let mut faulty_departed = collect_degraded_departed_relays(
        prev_enabled_relays_sorted,
        prev_primary_id,
        prev_live_first,
        next_primary_id,
        live_faulty_proxy_names,
    );
    for extra_live in prev_live_relays.iter().skip(1) {
        for name in collect_degraded_departed_relays(
            prev_enabled_relays_sorted,
            None,
            Some(extra_live.as_str()),
            next_primary_id,
            live_faulty_proxy_names,
        ) {
            if !faulty_departed.contains(&name) {
                faulty_departed.push(name);
            }
        }
    }
    faulty_departed
}

/// Structured representation of what the live Mihomo controller currently routes through under
/// `PREACCEL_SELECT_GROUP`, preserving ownership/mode distinction between direct single-relay
/// selection, single-relay fallback, active multi-cloud LB, and unavailable/DIRECT states.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LivePreAccelSelection {
    /// Core stopped, controller unreachable, or `DIRECT`/unknown control target.
    UnavailableOrDirect,
    /// `PREACCEL_SELECT_GROUP` directly targets a concrete physical relay (e.g. guard pinned).
    DirectSelectedRelay(String),
    /// `PREACCEL_SELECT_GROUP -> PREACCEL_FALLBACK_GROUP -> concrete physical relay`.
    FallbackSingleRelay(String),
    /// `PREACCEL_SELECT_GROUP -> PREACCEL_FALLBACK_GROUP -> PREACCEL_LB_GROUP` (active LB pool).
    FallbackLoadBalance(Vec<String>),
}

impl LivePreAccelSelection {
    pub(crate) fn active_proxy_names(&self) -> Vec<String> {
        match self {
            Self::UnavailableOrDirect => Vec::new(),
            Self::DirectSelectedRelay(name) | Self::FallbackSingleRelay(name) => {
                vec![name.clone()]
            }
            Self::FallbackLoadBalance(names) => names.clone(),
        }
    }
}

async fn resolve_live_preaccel_selection(
    state: &AppState,
    enabled_relays_sorted: &[PreAccelRelay],
    id_to_proxy_name: &HashMap<String, String>,
) -> LivePreAccelSelection {
    if !state.adapter.has_live_controller().await {
        return LivePreAccelSelection::UnavailableOrDirect;
    }
    let Some(select_now) = state
        .adapter
        .get_group_selected_proxy(PREACCEL_SELECT_GROUP)
        .await
        .ok()
        .flatten()
    else {
        return LivePreAccelSelection::UnavailableOrDirect;
    };
    if select_now == PREACCEL_FALLBACK_GROUP {
        let Some(fb_now) = state
            .adapter
            .get_group_selected_proxy(PREACCEL_FALLBACK_GROUP)
            .await
            .ok()
            .flatten()
        else {
            return LivePreAccelSelection::UnavailableOrDirect;
        };
        if fb_now == PREACCEL_LB_GROUP {
            let selection = select_physical_host_relays(enabled_relays_sorted);
            let mut out = Vec::new();
            let mut seen = HashSet::new();
            for r in &selection.primary_host_relays {
                let name = id_to_proxy_name
                    .get(&r.id)
                    .cloned()
                    .unwrap_or_else(|| r.name.trim().to_string());
                if !is_preaccel_control_proxy_name(&name) && seen.insert(name.clone()) {
                    out.push(name);
                }
            }
            LivePreAccelSelection::FallbackLoadBalance(out)
        } else if !is_preaccel_control_proxy_name(&fb_now) {
            LivePreAccelSelection::FallbackSingleRelay(fb_now)
        } else {
            LivePreAccelSelection::UnavailableOrDirect
        }
    } else if !is_preaccel_control_proxy_name(&select_now) {
        LivePreAccelSelection::DirectSelectedRelay(select_now)
    } else {
        LivePreAccelSelection::UnavailableOrDirect
    }
}

async fn resolve_live_active_preaccel_relays(
    state: &AppState,
    enabled_relays_sorted: &[PreAccelRelay],
    id_to_proxy_name: &HashMap<String, String>,
) -> Vec<String> {
    resolve_live_preaccel_selection(state, enabled_relays_sorted, id_to_proxy_name)
        .await
        .active_proxy_names()
}

async fn is_live_preaccel_on_degraded_direct(state: &AppState) -> bool {
    if !state.adapter.has_live_controller().await {
        return false;
    }
    let Some(select_now) = state
        .adapter
        .get_group_selected_proxy(PREACCEL_SELECT_GROUP)
        .await
        .ok()
        .flatten()
    else {
        return false;
    };
    if select_now.trim().eq_ignore_ascii_case("DIRECT") {
        return true;
    }
    if select_now == PREACCEL_FALLBACK_GROUP {
        return state
            .adapter
            .get_group_selected_proxy(PREACCEL_FALLBACK_GROUP)
            .await
            .ok()
            .flatten()
            .is_some_and(|fb_now| fb_now.trim().eq_ignore_ascii_case("DIRECT"));
    }
    false
}

async fn resolve_live_actual_preaccel_relay(state: &AppState) -> Option<String> {
    if !state.adapter.has_live_controller().await {
        return None;
    }
    let select_now = state
        .adapter
        .get_group_selected_proxy(PREACCEL_SELECT_GROUP)
        .await
        .ok()
        .flatten()?;
    if select_now == PREACCEL_FALLBACK_GROUP {
        let fb_now = state
            .adapter
            .get_group_selected_proxy(PREACCEL_FALLBACK_GROUP)
            .await
            .ok()
            .flatten()?;
        if !is_preaccel_control_proxy_name(&fb_now) {
            Some(fb_now)
        } else {
            None
        }
    } else if !is_preaccel_control_proxy_name(&select_now) {
        Some(select_now)
    } else {
        None
    }
}

async fn query_live_faulty_relay_names_from_history(
    state: &AppState,
    candidate_proxy_names: &[String],
) -> HashSet<String> {
    let mut faulty: HashSet<String> = HashSet::new();
    let unique_candidates: Vec<String> = {
        let mut seen = HashSet::new();
        candidate_proxy_names
            .iter()
            .map(|s| s.trim())
            .filter(|s| !is_preaccel_control_proxy_name(s))
            .filter(|s| seen.insert((*s).to_string()))
            .map(ToString::to_string)
            .collect()
    };
    if unique_candidates.is_empty() || !state.adapter.has_live_controller().await {
        return faulty;
    }
    let rt = state.adapter.runtime_status().await;
    if !rt.running || rt.controller_port == 0 {
        return faulty;
    }
    let secret = state.adapter.controller_secret().await;
    let ctrl_host = match rt.controller_host.trim() {
        "" | "0.0.0.0" | "*" => "127.0.0.1".to_string(),
        "::" | "[::]" => "[::1]".to_string(),
        h if h.contains(':') && !h.starts_with('[') => format!("[{h}]"),
        h => h.to_string(),
    };
    let Ok(client) = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_millis(500))
        .timeout(Duration::from_millis(800))
        .build()
    else {
        return faulty;
    };

    for proxy_name in unique_candidates {
        let encoded = percent_encode_path_segment(&proxy_name);
        let url = format!("http://{ctrl_host}:{}/proxies/{encoded}", rt.controller_port);
        let mut req = client.get(&url);
        if !secret.trim().is_empty() {
            req = req.bearer_auth(secret.trim());
        }
        if let Ok(resp) = req.send().await
            && resp.status().is_success()
            && let Ok(body) = resp.json::<serde_json::Value>().await
            && is_controller_proxy_history_faulty(&body)
        {
            faulty.insert(proxy_name);
        }
    }
    faulty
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


/// Converge `cfg.preaccel.active_relay_id` after an atomic relay priority reorder so DB priority
/// order and `config.json` never split:
/// - `LoadBalance`: converges `active_relay_id` to `None`.
/// - `Auto` with `active_relay_id == None`: preserves `None` (keeps multi-cloud auto mode).
/// - `Fallback`, or `Auto` with `active_relay_id == Some(_)`: synchronizes `active_relay_id`
///   to the first enabled relay in `reordered` (or `None` when all relays are disabled).
pub(in crate::commands) fn converge_active_relay_after_reorder(
    cfg: &mut AppConfig,
    reordered: &[PreAccelRelay],
) -> bool {
    let first_enabled_id = reordered.iter().find(|r| r.enabled).map(|r| r.id.clone());
    let has_active_relay = cfg
        .preaccel
        .active_relay_id
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());
    let next_active = match cfg.preaccel.dispatch_strategy {
        PreAccelDispatchStrategy::LoadBalance => None,
        PreAccelDispatchStrategy::Auto => {
            if has_active_relay {
                first_enabled_id
            } else {
                None
            }
        }
        PreAccelDispatchStrategy::Fallback => first_enabled_id,
    };
    if cfg.preaccel.active_relay_id != next_active {
        cfg.preaccel.active_relay_id = next_active;
        true
    } else {
        false
    }
}


/// Switch active pre-acceleration relay while strictly preserving automatic failover fallback.
/// Caller MUST already hold outer `state.config_transition_lock`.
///
/// `promote_priority`:
/// - `true` for explicit user `select_preaccel_relay` (atomically promotes relay to `priority = 1`
///   with full rollback on L2 rejection);
/// - `false` for internal `failover` rotation so automated failover never mutates user priority
///   ordering or causes 3+ relay oscillation loops.
async fn select_preaccel_relay_locked(
    app: &AppHandle,
    state: &AppState,
    relay_id: String,
    promote_priority: bool,
) -> Result<String, String> {
    let trimmed_id = relay_id.trim();
    let restore_auto_mode = trimmed_id.is_empty()
        || trimmed_id.eq_ignore_ascii_case("auto")
        || trimmed_id.eq_ignore_ascii_case("load_balance");

    let mut enabled_relays: Vec<PreAccelRelay> = state
        .storage
        .lock()
        .ok()
        .and_then(|db| db.list_preaccel_relays(true).ok())
        .unwrap_or_default();
    enabled_relays.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
    let id_to_proxy_name = build_compiled_preaccel_relay_id_to_name(&enabled_relays);
    let prev_was_degraded_direct = is_live_preaccel_on_degraded_direct(state).await;
    let prev_live_relays =
        resolve_live_active_preaccel_relays(state, &enabled_relays, &id_to_proxy_name).await;
    let prev_live_relay = prev_live_relays.first().cloned();

    if restore_auto_mode {
        let target_strategy = if trimmed_id.eq_ignore_ascii_case("load_balance") {
            PreAccelDispatchStrategy::LoadBalance
        } else {
            PreAccelDispatchStrategy::Auto
        };
        let prev_cfg = state.snapshot_config();
        let mut history_probe_candidates: Vec<String> = Vec::new();
        if let Some(prev_id) = prev_cfg
            .preaccel
            .active_relay_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && let Some(prev_name) = id_to_proxy_name.get(prev_id)
        {
            history_probe_candidates.push(prev_name.clone());
        }
        for live_name in &prev_live_relays {
            if !history_probe_candidates.contains(live_name) {
                history_probe_candidates.push(live_name.clone());
            }
        }
        let live_faulty_names =
            query_live_faulty_relay_names_from_history(state, &history_probe_candidates).await;
        let mut faulty_departed = collect_degraded_departed_relays(
            &enabled_relays,
            prev_cfg.preaccel.active_relay_id.as_deref(),
            prev_live_relay.as_deref(),
            None,
            &live_faulty_names,
        );
        for extra_live in prev_live_relays.iter().skip(1) {
            for name in collect_degraded_departed_relays(
                &enabled_relays,
                None,
                Some(extra_live.as_str()),
                None,
                &live_faulty_names,
            ) {
                if !faulty_departed.contains(&name) {
                    faulty_departed.push(name);
                }
            }
        }

        let mut cfg = (*prev_cfg).clone();
        apply_preaccel_relay_selection_to_config(&mut cfg, None, Some(target_strategy));
        config::save(&state.paths, &cfg).map_err(|e| e.to_string())?;
        if let Ok(mut guard) = state.config.write() {
            *guard = Arc::new(cfg.clone());
        }
        if state.adapter.has_live_controller().await {
            let mut departed_egresses: Vec<&str> =
                prev_live_relays.iter().map(String::as_str).collect();
            if prev_was_degraded_direct && !departed_egresses.contains(&"DIRECT") {
                departed_egresses.push("DIRECT");
            }
            if !faulty_departed.is_empty() || prev_was_degraded_direct {
                let mut pre_affected: HashSet<String> =
                    faulty_departed.iter().cloned().collect();
                if prev_was_degraded_direct {
                    pre_affected.insert(PREACCEL_DEGRADED_DIRECT_TOKEN.to_string());
                }
                state.reset_relay_path_storms_with_departed_list(
                    &pre_affected,
                    &departed_egresses,
                );
                state.suppress_planned_closes();
            }
            if let Some(outcome) =
                trigger_reload_if_running_with_options(app, state, true, false).await
            {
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
            if state
                .adapter
                .select_group_proxy(
                    catcloud_core::core_adapter::PREACCEL_SELECT_GROUP_NAME,
                    catcloud_core::core_adapter::PREACCEL_FALLBACK_GROUP_NAME,
                )
                .await.is_ok() {
                state.bump_route_selection();
            }
            // Smooth recovery from a healthy relay to auto-fallback MUST NOT tear down healthy
            // connections; drain zombies when departing a confirmed faulty/degraded relay OR
            // recovering out of temporary degraded `DIRECT` onto a live healthy relay.
            let post_live_relay = resolve_live_actual_preaccel_relay(state).await;
            if prev_was_degraded_direct
                && post_live_relay.is_some()
                && !faulty_departed
                    .iter()
                    .any(|n| n == PREACCEL_DEGRADED_DIRECT_TOKEN)
            {
                faulty_departed.push(PREACCEL_DEGRADED_DIRECT_TOKEN.to_string());
            }
            if !faulty_departed.is_empty() {
                drain_zombie_connections_for_faulty_relays(
                    state,
                    &faulty_departed,
                    post_live_relay.as_deref(),
                    &departed_egresses,
                    "恢复国内提速自动多云调度并切离故障中转",
                )
                .await;
            }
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
    if !relay.enabled {
        return Err(format!(
            "国内中转「{}」已禁用，请先启用后再设为首选",
            relay.name
        ));
    }
    let prev_cfg = state.snapshot_config();
    let new_proxy_name = id_to_proxy_name
        .get(&relay.id)
        .cloned()
        .unwrap_or_else(|| relay.name.trim().to_string());
    let mut history_probe_candidates: Vec<String> = Vec::new();
    if let Some(prev_id) = prev_cfg
        .preaccel
        .active_relay_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != relay.id)
        && let Some(prev_name) = id_to_proxy_name.get(prev_id)
    {
        history_probe_candidates.push(prev_name.clone());
    }
    for live_name in &prev_live_relays {
        if live_name != &new_proxy_name && !history_probe_candidates.contains(live_name) {
            history_probe_candidates.push(live_name.clone());
        }
    }
    let live_faulty_names =
        query_live_faulty_relay_names_from_history(state, &history_probe_candidates).await;
    let mut faulty_departed = collect_degraded_departed_relays(
        &enabled_relays,
        prev_cfg.preaccel.active_relay_id.as_deref(),
        prev_live_relay.as_deref(),
        Some(&relay.id),
        &live_faulty_names,
    );
    for extra_live in prev_live_relays.iter().skip(1) {
        for name in collect_degraded_departed_relays(
            &enabled_relays,
            None,
            Some(extra_live.as_str()),
            Some(&relay.id),
            &live_faulty_names,
        ) {
            if !faulty_departed.contains(&name) {
                faulty_departed.push(name);
            }
        }
    }

    let prev_priorities: Option<Vec<(String, i32)>> = if promote_priority {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        let snap = db
            .list_preaccel_relay_priorities()
            .map_err(|e| e.to_string())?;
        db.promote_preaccel_relay_to_top_atomic(&relay.id)
            .map_err(|e| e.to_string())?;
        Some(snap)
    } else {
        None
    };

    let mut cfg = (*prev_cfg).clone();
    let switched_from_lb = apply_preaccel_relay_selection_to_config(&mut cfg, Some(&relay), None);
    if let Err(err) = config::save(&state.paths, &cfg) {
        if let Some(ref snap) = prev_priorities {
            if let Ok(db) = state.storage.lock() {
                let _ = db.restore_preaccel_relay_priorities_atomic(snap);
            }
        }
        return Err(err.to_string());
    }
    if let Ok(mut guard) = state.config.write() {
        *guard = Arc::new(cfg.clone());
    }
    if state.adapter.has_live_controller().await {
        // Trigger L2 hot reload (`allow_l3_restart = false`) so `PREACCEL_FALLBACK_GROUP` promotes
        // this relay to index 0 while `PREACCEL_SELECT_GROUP` continues pointing to
        // `PREACCEL_FALLBACK_GROUP` for automatic failover + DIRECT safety net.
        let mut departed_egresses: Vec<&str> =
            prev_live_relays.iter().map(String::as_str).collect();
        if prev_was_degraded_direct && !departed_egresses.contains(&"DIRECT") {
            departed_egresses.push("DIRECT");
        }
        if !faulty_departed.is_empty() || prev_was_degraded_direct {
            let mut pre_affected: HashSet<String> = faulty_departed.iter().cloned().collect();
            if prev_was_degraded_direct {
                pre_affected.insert(PREACCEL_DEGRADED_DIRECT_TOKEN.to_string());
            }
            state.reset_relay_path_storms_with_departed_list(&pre_affected, &departed_egresses);
            state.suppress_planned_closes();
        }
        if let Some(outcome) =
            trigger_reload_if_running_with_options(app, state, true, false).await
        {
            if outcome.rejected {
                if let Some(ref snap) = prev_priorities {
                    if let Ok(db) = state.storage.lock() {
                        let _ = db.restore_preaccel_relay_priorities_atomic(snap);
                    }
                }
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
        if state
            .adapter
            .select_group_proxy(
                catcloud_core::core_adapter::PREACCEL_SELECT_GROUP_NAME,
                catcloud_core::core_adapter::PREACCEL_FALLBACK_GROUP_NAME,
            )
            .await.is_ok() {
            state.bump_route_selection();
        }
        if prev_was_degraded_direct
            && !faulty_departed
                .iter()
                .any(|n| n == PREACCEL_DEGRADED_DIRECT_TOKEN)
        {
            faulty_departed.push(PREACCEL_DEGRADED_DIRECT_TOKEN.to_string());
        }
        if !faulty_departed.is_empty() {
            drain_zombie_connections_for_faulty_relays(
                state,
                &faulty_departed,
                Some(&new_proxy_name),
                &departed_egresses,
                &format!("切换国内提速优先中转至「{}」", relay.name),
            )
            .await;
        }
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


#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PreAccelFailoverResult {
    pub departed_relay_id: String,
    #[allow(dead_code)]
    pub selected_relay_id: String,
}

/// Optional same-batch throughput context forwarded from `pool_maintenance` so failover decisions
/// distinguish true single-relay collapse from batch-wide sub-threshold throttling (covering both
/// shared directional ceilings AND cross-directional sub-3M pairs).
#[derive(Debug, Clone, Default)]
pub(crate) struct RelayBatchFailoverContext {
    /// Relay IDs verified bidirectionally healthy (`up >= 3.0 Mbps && down >= 3.0 Mbps`) in THIS
    /// benchmark batch.
    pub fresh_healthy_relay_ids: HashSet<String>,
    /// Relay IDs measured in THIS batch that remained non-collapsed (`chain_ok && up >= 1.0 Mbps
    /// && down >= 1.0 Mbps`).
    pub moderate_non_collapsed_relay_ids: HashSet<String>,
    /// True when `>= 2` comparable two-hop (`chain_ok`) relays were measured in THIS batch and
    /// NONE achieved bidirectional health (`up >= 3.0 && down >= 3.0`).
    pub batch_no_fresh_bidirectional_healthy: bool,
}

/// Resolve the effective primary domestic relay for automatic failover:
/// - Returns `(effective_primary, configured_primary, using_live_single_override)`.
/// - Uses the structured [`LivePreAccelSelection`] path rather than raw list length:
///   - `DirectSelectedRelay(name)` or `FallbackSingleRelay(name)`: when `name` matches an enabled
///     compiled relay, evaluate THAT live relay as `effective_primary` (preventing stale
///     `cfg.preaccel.active_relay_id` degradation from tearing down a healthy live relay, and
///     preventing LB member-demotion reloads while guard has pinned a single backup).
///   - `FallbackLoadBalance(_)`: ALWAYS preserves configured LB semantics even if only one LB
///     host representative is currently listed.
///   - `UnavailableOrDirect` (or unrecognized/deleted proxy name): falls back to `configured_primary`.
pub(crate) fn resolve_effective_primary_relay<'a>(
    enabled_relays: &'a [PreAccelRelay],
    id_to_proxy_name: &HashMap<String, String>,
    explicit_active_id: Option<&str>,
    in_two_layer_lb: bool,
    host_selection: &PhysicalRelaySelection,
    live_selection: &LivePreAccelSelection,
) -> (Option<&'a PreAccelRelay>, Option<&'a PreAccelRelay>, bool) {
    let configured_primary = if let Some(aid) = explicit_active_id {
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

    match live_selection {
        LivePreAccelSelection::DirectSelectedRelay(live_name)
        | LivePreAccelSelection::FallbackSingleRelay(live_name) => {
            let trimmed = live_name.trim();
            if let Some(live_relay) = enabled_relays.iter().find(|r| {
                let compiled = id_to_proxy_name
                    .get(&r.id)
                    .map(String::as_str)
                    .unwrap_or(r.name.trim());
                compiled == trimmed
            }) {
                let override_active = in_two_layer_lb
                    || configured_primary.is_none_or(|cfg_p| cfg_p.id != live_relay.id);
                return (Some(live_relay), configured_primary, override_active);
            }
        }
        LivePreAccelSelection::FallbackLoadBalance(_)
        | LivePreAccelSelection::UnavailableOrDirect => {}
    }

    (configured_primary, configured_primary, false)
}

/// Select the best healthy backup relay ID for automatic failover while enforcing two safeguards:
/// 1. Never promote a relay currently held under first-round moderate download-only debounce
///    (`low_down_debouncing_ids`), preventing stale pre-dip DB baselines from preempting an active
///    relay.
/// 2. When `batch_ctx.batch_no_fresh_bidirectional_healthy` is true (`>= 2` comparable `chain_ok`
///    relays in this batch and NONE reached bidirectional `>= 3.0 Mbps`) and `current_primary` is
///    NOT collapsed (`>= 1.0 Mbps` both ways) and NOT high-latency degraded, require any
///    replacement backup to have been freshly verified bidirectionally healthy (`>= 3.0 Mbps`) in
///    THIS same batch (preventing stale unprobed DB caches from preempting a usable active relay).
pub(crate) fn select_failover_backup_relay_id(
    enabled_relays: &[PreAccelRelay],
    current_primary: &PreAccelRelay,
    low_down_debouncing_ids: &HashSet<String>,
    batch_ctx: Option<&RelayBatchFailoverContext>,
) -> Option<String> {
    let require_fresh_batch_healthy = batch_ctx.is_some_and(|ctx| {
        ctx.batch_no_fresh_bidirectional_healthy
            && ctx.moderate_non_collapsed_relay_ids.contains(&current_primary.id)
            && !is_relay_high_latency_degraded(current_primary, enabled_relays)
    });

    let mut healthy_candidates: Vec<&PreAccelRelay> = enabled_relays
        .iter()
        .filter(|r| {
            r.enabled
                && r.id != current_primary.id
                && !low_down_debouncing_ids.contains(&r.id)
                && !is_relay_degraded_in_pool(r, enabled_relays)
                && (!require_fresh_batch_healthy
                    || batch_ctx.is_some_and(|ctx| ctx.fresh_healthy_relay_ids.contains(&r.id)))
        })
        .collect();
    if healthy_candidates.is_empty() {
        return None;
    }
    healthy_candidates.sort_by(|a, b| cmp_healthy_relays(a, b));
    Some(healthy_candidates[0].id.clone())
}

/// Decide whether a successful automatic failover should schedule a 90s post-failover focused
/// throughput audit on `selected_relay_id`:
/// - Requires at least 2 enabled relays.
/// - Always schedules after emergency controller pinning, when failing over onto a non-top-priority
///   backup relay, or when `selected_relay_id` was NOT freshly proven bidirectionally healthy in
///   the triggering benchmark batch.
/// - Skips redundant 90s re-auditing only when cleanly returning via L2 reload to the top-priority
///   relay (`enabled_relays[0]`) that was just measured bidirectionally healthy in this batch.
pub(crate) fn should_schedule_post_failover_relay_audit(
    enabled_relays: &[PreAccelRelay],
    selected_relay_id: &str,
    batch_ctx: Option<&RelayBatchFailoverContext>,
    emergency_pinned: bool,
) -> bool {
    if enabled_relays.len() < 2 {
        return false;
    }
    if emergency_pinned {
        return true;
    }
    let is_top_priority = enabled_relays
        .first()
        .is_some_and(|top| top.id == selected_relay_id);
    let freshly_verified_healthy = batch_ctx
        .is_some_and(|ctx| ctx.fresh_healthy_relay_ids.contains(selected_relay_id));
    !(is_top_priority && freshly_verified_healthy)
}

/// After relay latency or throughput benchmarks persist fresh metrics, check whether the active
/// domestic pre-acceleration relay is degraded while a healthy enabled backup exists.
///
/// When `cfg.preaccel.enabled && cfg.preaccel.auto_failover`, automatically switches
/// `active_relay_id` to the best healthy backup, hot-reloads the running core & standalone
/// tunnel, records a clear `[国内提速]` event, and refreshes UI / tray state.
pub(crate) async fn maybe_auto_failover_degraded_preaccel_relay(
    app: &AppHandle,
    state: &AppState,
    trigger_source: &str,
) -> Option<PreAccelFailoverResult> {
    maybe_auto_failover_degraded_preaccel_relay_with_batch(app, state, trigger_source, None).await
}

pub(crate) async fn maybe_auto_failover_degraded_preaccel_relay_with_batch(
    app: &AppHandle,
    state: &AppState,
    trigger_source: &str,
    batch_ctx: Option<&RelayBatchFailoverContext>,
) -> Option<PreAccelFailoverResult> {
    let quick_cfg = state.snapshot_config();
    if !quick_cfg.preaccel.enabled || !quick_cfg.preaccel.auto_failover {
        return None;
    }

    let _cfg_guard = state.config_transition_lock.lock().await;
    let prev_cfg = state.snapshot_config();
    if !prev_cfg.preaccel.enabled || !prev_cfg.preaccel.auto_failover {
        return None;
    }

    // Strictly snapshot debounce flags & batch soft-hold BEFORE locking SQLite (`R1 -> R2: DB`)
    // to pair with writers (`W1: DB -> W2: reset`), eliminating phantom healthy interleavings and
    // preventing latency-only failover triggers (`batch_ctx == None`) from bypassing active
    // cross-module soft-hold onto stale unprobed DB caches.
    let debouncing_relay_ids = state.snapshot_active_low_down_debounce_relay_ids();
    let soft_hold_relay_ids =
        state.snapshot_relay_batch_soft_hold_ids(crate::commands::state::RELAY_BATCH_SOFT_HOLD_TTL);
    let inherited_soft_hold_ctx = if batch_ctx.is_none() && !soft_hold_relay_ids.is_empty() {
        Some(RelayBatchFailoverContext {
            fresh_healthy_relay_ids: HashSet::new(),
            moderate_non_collapsed_relay_ids: soft_hold_relay_ids,
            batch_no_fresh_bidirectional_healthy: true,
        })
    } else {
        None
    };
    let effective_batch_ctx = batch_ctx.or(inherited_soft_hold_ctx.as_ref());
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

    let id_to_proxy_name = build_compiled_preaccel_relay_id_to_name(&enabled_relays);
    let live_selection =
        resolve_live_preaccel_selection(state, &enabled_relays, &id_to_proxy_name).await;
    let live_active_relays = live_selection.active_proxy_names();
    let (current_primary_opt, configured_primary, using_live_single_override) =
        resolve_effective_primary_relay(
            &enabled_relays,
            &id_to_proxy_name,
            explicit_active_id,
            in_two_layer_lb,
            &host_selection,
            &live_selection,
        );

    let current_primary = current_primary_opt?;

    if !is_relay_degraded_in_pool(current_primary, &enabled_relays) {
        // In auto multi-cloud LB mode (when actually running on the LB pool, NOT while runtime
        // guard has pinned traffic onto a single healthy backup), silently hot-reload so
        // `build_preaccel_proxy_groups` demotes degraded LB members out of the inner LB group.
        if in_two_layer_lb && !using_live_single_override {
            let mut degraded_lb_members: Vec<String> = Vec::new();
            let mut degraded_lb_proxy_names: Vec<String> = Vec::new();
            let mut degraded_lb_relay_ids: Vec<String> = Vec::new();
            for r in &host_selection.primary_host_relays {
                if is_relay_degraded_in_pool(r, &enabled_relays) {
                    let reason = describe_relay_degradation_reason(r, &enabled_relays)
                        .unwrap_or_else(|| "性能劣化".to_string());
                    degraded_lb_members.push(format!("「{}」({reason})", r.name));
                    let compiled_name = id_to_proxy_name
                        .get(&r.id)
                        .cloned()
                        .unwrap_or_else(|| r.name.trim().to_string());
                    degraded_lb_proxy_names.push(compiled_name);
                    degraded_lb_relay_ids.push(r.id.clone());
                }
            }
            if !degraded_lb_members.is_empty() {
                let lb_affected: HashSet<String> =
                    degraded_lb_proxy_names.iter().cloned().collect();
                let lb_departed: Vec<&str> = degraded_lb_proxy_names
                    .iter()
                    .filter(|name| live_active_relays.iter().any(|live| live == *name))
                    .map(String::as_str)
                    .collect();
                if !lb_departed.is_empty() {
                    state.reset_relay_path_storms_with_departed_list(&lb_affected, &lb_departed);
                }
                state.suppress_planned_closes();
                let _ = trigger_reload_if_running(app, state, false).await;
                drain_zombie_connections_for_faulty_relays(
                    state,
                    &degraded_lb_proxy_names,
                    None,
                    &lb_departed,
                    &format!("{trigger_source}将劣化中转移出多云均衡主池"),
                )
                .await;
                for rid in &degraded_lb_relay_ids {
                    state.reset_relay_low_down_streak(rid);
                }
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

    let best_id = select_failover_backup_relay_id(
        &enabled_relays,
        current_primary,
        &debouncing_relay_ids,
        effective_batch_ctx,
    )?;
    if best_id == current_primary.id {
        return None;
    }
    let best_relay = enabled_relays.iter().find(|r| r.id == best_id)?;

    let old_proxy_name = id_to_proxy_name
        .get(&current_primary.id)
        .cloned()
        .unwrap_or_else(|| current_primary.name.trim().to_string());
    let new_proxy_name = id_to_proxy_name
        .get(&best_relay.id)
        .cloned()
        .unwrap_or_else(|| best_relay.name.trim().to_string());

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

    let prev_was_degraded_direct = is_live_preaccel_on_degraded_direct(state).await;
    let prev_live_selected = if state.adapter.has_live_controller().await {
        state
            .adapter
            .get_group_selected_proxy(catcloud_core::core_adapter::PREACCEL_SELECT_GROUP_NAME)
            .await
            .ok()
            .flatten()
    } else {
        None
    };
    let mut extra_degraded_live_relay_ids: Vec<String> = Vec::new();
    let mut extra_degraded_live_proxy_names: Vec<String> = Vec::new();
    let mut post_l2_actual_proxy: Option<String> = None;
    if state.adapter.has_live_controller().await {
        let mut faulty_to_drain: Vec<String> = vec![old_proxy_name.clone()];
        if prev_was_degraded_direct {
            faulty_to_drain.push(PREACCEL_DEGRADED_DIRECT_TOKEN.to_string());
        }
        // If `configured_primary` differs from the live `current_primary` (e.g. guard pinned a
        // backup while configured primary remained degraded) and is not the target backup, include
        // it in drain & streak reset so no lingering sockets stay behind on either faulty relay.
        if let Some(cfg_p) = configured_primary
            && cfg_p.id != current_primary.id
            && cfg_p.id != best_relay.id
            && is_relay_degraded_in_pool(cfg_p, &enabled_relays)
        {
            let cfg_p_name = id_to_proxy_name
                .get(&cfg_p.id)
                .cloned()
                .unwrap_or_else(|| cfg_p.name.trim().to_string());
            if cfg_p_name != new_proxy_name && !faulty_to_drain.iter().any(|n| n == &cfg_p_name) {
                faulty_to_drain.push(cfg_p_name.clone());
            }
            if cfg_p_name != new_proxy_name
                && !extra_degraded_live_proxy_names.iter().any(|n| n == &cfg_p_name)
            {
                extra_degraded_live_proxy_names.push(cfg_p_name);
            }
            if !extra_degraded_live_relay_ids.iter().any(|id| id == &cfg_p.id) {
                extra_degraded_live_relay_ids.push(cfg_p.id.clone());
            }
        }
        // Unwrap the live controller selection (including `PREACCEL_FALLBACK_GROUP` and
        // `PREACCEL_LB_GROUP`) so any concrete physical relay currently carrying traffic that has
        // also been measured degraded (e.g. a guard-pinned or fallback backup) is drained and
        // included in storm reset, while deferring `reset_relay_low_down_streak` until switch
        // confirmation succeeds.
        for live_name in &live_active_relays {
            if live_name == &old_proxy_name || live_name == &new_proxy_name {
                continue;
            }
            if let Some(live_relay) = enabled_relays.iter().find(|r| {
                let cname = id_to_proxy_name
                    .get(&r.id)
                    .map(String::as_str)
                    .unwrap_or(r.name.trim());
                cname == live_name && is_relay_degraded_in_pool(r, &enabled_relays)
            }) {
                if !faulty_to_drain.iter().any(|n| n == live_name) {
                    faulty_to_drain.push(live_name.clone());
                }
                if !extra_degraded_live_proxy_names.iter().any(|n| n == live_name) {
                    extra_degraded_live_proxy_names.push(live_name.clone());
                }
                if !extra_degraded_live_relay_ids.iter().any(|id| id == &live_relay.id) {
                    extra_degraded_live_relay_ids.push(live_relay.id.clone());
                }
            }
        }
        if in_two_layer_lb {
            for r in &host_selection.primary_host_relays {
                if is_relay_degraded_in_pool(r, &enabled_relays) {
                    let compiled_name = id_to_proxy_name
                        .get(&r.id)
                        .cloned()
                        .unwrap_or_else(|| r.name.trim().to_string());
                    if compiled_name != new_proxy_name
                        && !faulty_to_drain.contains(&compiled_name)
                    {
                        faulty_to_drain.push(compiled_name);
                    }
                }
            }
        }
        let pre_failover_affected: HashSet<String> = faulty_to_drain.iter().cloned().collect();
        let mut departed_egresses: Vec<&str> = vec![old_proxy_name.as_str()];
        if prev_was_degraded_direct {
            departed_egresses.push("DIRECT");
        }
        for name in &faulty_to_drain {
            if name != PREACCEL_DEGRADED_DIRECT_TOKEN && !departed_egresses.contains(&name.as_str())
            {
                departed_egresses.push(name.as_str());
            }
        }
        state.suppress_planned_closes();
        if let Some(outcome) =
            trigger_reload_if_running_with_options(app, state, true, false).await
        {
            if outcome.rejected {
                let _ = config::save(&state.paths, &prev_cfg);
                if let Ok(mut guard) = state.config.write() {
                    *guard = Arc::clone(&prev_cfg);
                }
                sync_tray_and_window_side_effects(app, state, &prev_cfg);
                // If an earlier tick already emergency-pinned the live controller onto this exact
                // healthy backup relay, stay quiet and idempotent instead of bumping route
                // generations or spamming duplicate warning logs every maintenance cycle.
                if prev_live_selected.as_deref() == Some(new_proxy_name.as_str()) {
                    return None;
                }
                let detail = outcome
                    .error
                    .as_deref()
                    .map(format_mihomo_error_for_user)
                    .unwrap_or_else(|| "未知原因".to_string());
                // Last-resort emergency protection: if L2 hot reload was rejected (e.g. an
                // unexpected L3 TUN gate) while the live controller is still reachable and already
                // carries the healthy backup relay, switch `PREACCEL_SELECT_GROUP_NAME` directly
                // via the controller and verify readback so traffic never remains deadlocked on a
                // 0.00 Mbps stalled relay.
                let emergency_switched = if !new_proxy_name.is_empty()
                    && state.adapter.has_live_controller().await
                    && state
                        .adapter
                        .select_group_proxy(
                            catcloud_core::core_adapter::PREACCEL_SELECT_GROUP_NAME,
                            &new_proxy_name,
                        )
                        .await
                        .is_ok()
                {
                    state
                        .adapter
                        .get_group_selected_proxy(
                            catcloud_core::core_adapter::PREACCEL_SELECT_GROUP_NAME,
                        )
                        .await
                        .ok()
                        .flatten()
                        .as_deref()
                        == Some(new_proxy_name.as_str())
                } else {
                    false
                };
                if emergency_switched {
                    state.bump_route_selection();
                    let session_id = state.routing_snapshot().0.core_session_id;
                    state.chain_runtime.record_emergency_pinned_backup(
                        session_id,
                        new_proxy_name.clone(),
                        old_proxy_name.clone(),
                    );
                    let mut emergency_blackholed: Vec<String> = vec![old_proxy_name.clone()];
                    for name in &extra_degraded_live_proxy_names {
                        if !emergency_blackholed.iter().any(|n| n == name) {
                            emergency_blackholed.push(name.clone());
                        }
                    }
                    state.chain_runtime.update_relay_selection(
                        Some(new_proxy_name.clone()),
                        false,
                        true,
                        &emergency_blackholed,
                        Duration::from_secs(300),
                    );
                    if state.has_applied_routing() {
                        state.reset_relay_path_storms_with_departed_list(
                            &pre_failover_affected,
                            &departed_egresses,
                        );
                    } else {
                        state.reset_all_session_storms_after_relay_failover();
                    }
                    drain_zombie_connections_for_faulty_relays(
                        state,
                        &faulty_to_drain,
                        Some(&new_proxy_name),
                        &departed_egresses,
                        &format!("{trigger_source}应急控制器切备至「{}」", best_relay.name),
                    )
                    .await;
                    state.reset_relay_low_down_streak(&current_primary.id);
                    for rid in &extra_degraded_live_relay_ids {
                        state.reset_relay_low_down_streak(rid);
                    }
                    if in_two_layer_lb {
                        for r in &host_selection.primary_host_relays {
                            if is_relay_degraded_in_pool(r, &enabled_relays) {
                                state.reset_relay_low_down_streak(&r.id);
                            }
                        }
                    }
                    if should_schedule_post_failover_relay_audit(
                        &enabled_relays,
                        &best_relay.id,
                        batch_ctx,
                        true,
                    ) {
                        state.request_active_relay_throughput_audit(
                            Some(new_proxy_name.clone()),
                            true,
                        );
                    }
                    sync_running_global_preaccel_if_active(state, &prev_cfg).await;
                    state.log_app_event(
                        "warning",
                        "国内提速",
                        &format!(
                            "{trigger_source}检测到主力中转「{}」劣化（{degradation_reason}），热重载受限已保留原配置（{detail}），已通过运行时控制器应急锁定备线「{}」（{backup_brief}）止血并移交看门狗自动回切跟踪（按需重启核心可固化主配置）",
                            current_primary.name, best_relay.name
                        ),
                    );
                    emit_runtime_snapshot(app, state);
                    return Some(PreAccelFailoverResult {
                        departed_relay_id: current_primary.id.clone(),
                        selected_relay_id: best_relay.id.clone(),
                    });
                }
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
        if state.has_applied_routing() {
            state.reset_relay_path_storms_with_departed_list(
                &pre_failover_affected,
                &departed_egresses,
            );
        } else {
            state.reset_all_session_storms_after_relay_failover();
        }
        if state
            .adapter
            .select_group_proxy(
                catcloud_core::core_adapter::PREACCEL_SELECT_GROUP_NAME,
                catcloud_core::core_adapter::PREACCEL_FALLBACK_GROUP_NAME,
            )
            .await
            .is_ok()
        {
            state.bump_route_selection();
        }
        // Read back the actual structured selection after L2 reload + fallback reset:
        // - Preserves true `pinned_single_relay` ownership if `select_group_proxy` failed and left
        //   the selector pinned on a concrete relay;
        // - Never drains `PREACCEL_DEGRADED_DIRECT_TOKEN` when the controller is still on `DIRECT`
        //   (`post_l2_actual_proxy.is_none()`), matching `select_preaccel_relay_locked`;
        // - Protects the actual live landing relay via `keep_after_l2`.
        let post_l2_selection =
            resolve_live_preaccel_selection(state, &enabled_relays, &id_to_proxy_name).await;
        let post_l2_on_relay = match &post_l2_selection {
            LivePreAccelSelection::DirectSelectedRelay(actual_name) => {
                post_l2_actual_proxy = Some(actual_name.clone());
                state
                    .chain_runtime
                    .sync_active_relay_selection_only(actual_name.clone(), true);
                true
            }
            LivePreAccelSelection::FallbackSingleRelay(actual_name) => {
                post_l2_actual_proxy = Some(actual_name.clone());
                state
                    .chain_runtime
                    .sync_active_relay_selection_only(actual_name.clone(), false);
                true
            }
            LivePreAccelSelection::FallbackLoadBalance(lb_names) => {
                post_l2_actual_proxy = None;
                !lb_names.is_empty()
            }
            LivePreAccelSelection::UnavailableOrDirect => {
                post_l2_actual_proxy = None;
                false
            }
        };
        let post_l2_faulty_to_drain: Vec<String> = if post_l2_on_relay {
            faulty_to_drain.clone()
        } else {
            faulty_to_drain
                .iter()
                .filter(|name| name.as_str() != PREACCEL_DEGRADED_DIRECT_TOKEN)
                .cloned()
                .collect()
        };
        let post_l2_departed_egresses: Vec<&str> = if post_l2_on_relay {
            departed_egresses.clone()
        } else {
            departed_egresses
                .iter()
                .copied()
                .filter(|name| *name != "DIRECT")
                .collect()
        };
        let keep_after_l2 = post_l2_actual_proxy
            .as_deref()
            .or(Some(new_proxy_name.as_str()));
        drain_zombie_connections_for_faulty_relays(
            state,
            &post_l2_faulty_to_drain,
            keep_after_l2,
            &post_l2_departed_egresses,
            &format!("{trigger_source}自动熔断切备至「{}」", best_relay.name),
        )
        .await;
    }

    state.reset_relay_low_down_streak(&current_primary.id);
    for rid in &extra_degraded_live_relay_ids {
        state.reset_relay_low_down_streak(rid);
    }
    if in_two_layer_lb {
        for r in &host_selection.primary_host_relays {
            if is_relay_degraded_in_pool(r, &enabled_relays) {
                state.reset_relay_low_down_streak(&r.id);
            }
        }
    }
    let (audit_target_id, audit_target_proxy_name, landed_on_different_relay) =
        match post_l2_actual_proxy.as_deref() {
            Some(actual_name) if actual_name != new_proxy_name => {
                let matched_id = enabled_relays
                    .iter()
                    .find(|r| {
                        id_to_proxy_name
                            .get(&r.id)
                            .map(String::as_str)
                            .unwrap_or(r.name.trim())
                            == actual_name
                    })
                    .map(|r| r.id.clone())
                    .unwrap_or_else(|| actual_name.to_string());
                (matched_id, actual_name.to_string(), true)
            }
            _ => (best_relay.id.clone(), new_proxy_name.clone(), false),
        };
    if landed_on_different_relay
        || should_schedule_post_failover_relay_audit(
            &enabled_relays,
            &audit_target_id,
            batch_ctx,
            false,
        )
    {
        state.request_active_relay_throughput_audit(Some(audit_target_proxy_name), true);
    }
    sync_running_global_preaccel_if_active(state, &cfg).await;
    let landing_note = if landed_on_different_relay {
        format!(
            "（实际运行态回读落点：「{}」）",
            post_l2_actual_proxy.as_deref().unwrap_or(&new_proxy_name)
        )
    } else {
        String::new()
    };
    state.log_app_event(
        "warning",
        "国内提速",
        &format!(
            "{trigger_source}触发国内提速自动熔断切备：原主力「{}」劣化（{degradation_reason}）→ 已切换至健康备线「{}」（{backup_brief}）{landing_note}",
            current_primary.name, best_relay.name
        ),
    );
    sync_tray_and_window_side_effects(app, state, &cfg);
    emit_config_updated(app, &cfg);
    emit_relays_updated(app);
    emit_runtime_snapshot(app, state);
    Some(PreAccelFailoverResult {
        departed_relay_id: current_primary.id.clone(),
        selected_relay_id: best_relay.id.clone(),
    })
}


#[tauri::command]
pub async fn select_preaccel_relay(
    app: AppHandle,
    state: State<'_, AppState>,
    relay_id: String,
) -> Result<String, String> {
    let _cfg_guard = state.config_transition_lock.lock().await;
    let prev_active_id = state.snapshot_config().preaccel.active_relay_id.clone();
    let res = select_preaccel_relay_locked(&app, &state, relay_id, true).await;
    if let Ok(ref selected) = res {
        if let Some(prev_id) = prev_active_id.as_deref() {
            state.reset_relay_low_down_streak(prev_id);
        }
        if !selected.eq_ignore_ascii_case("auto")
            && !selected.eq_ignore_ascii_case("load_balance")
        {
            state.reset_relay_low_down_streak(selected);
        }
    }
    res
}


#[tauri::command]
pub async fn reorder_preaccel_relays(
    app: AppHandle,
    state: State<'_, AppState>,
    ordered_ids: Vec<String>,
) -> Result<Vec<PreAccelRelay>, String> {
    let _cfg_guard = state.config_transition_lock.lock().await;
    let prev_cfg = state.snapshot_config();

    let mut prev_enabled_relays: Vec<PreAccelRelay> = state
        .storage
        .lock()
        .ok()
        .and_then(|db| db.list_preaccel_relays(true).ok())
        .unwrap_or_default();
    prev_enabled_relays.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
    let prev_id_to_proxy_name = build_compiled_preaccel_relay_id_to_name(&prev_enabled_relays);
    let prev_was_degraded_direct = is_live_preaccel_on_degraded_direct(&state).await;
    let prev_live_relays =
        resolve_live_active_preaccel_relays(&state, &prev_enabled_relays, &prev_id_to_proxy_name)
            .await;
    let prev_host_selection = select_physical_host_relays(&prev_enabled_relays);
    let prev_was_lb = crate::commands::tray_runtime::is_preaccel_pool_lb_effective(
        prev_cfg.preaccel.dispatch_strategy,
        prev_cfg.preaccel.active_relay_id.as_deref(),
        &prev_enabled_relays,
        prev_host_selection.distinct_host_count,
    );
    let prev_primary_id: Option<String> = prev_cfg
        .preaccel
        .active_relay_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && prev_enabled_relays.iter().any(|r| r.id == *s))
        .map(ToString::to_string)
        .or_else(|| prev_enabled_relays.first().map(|r| r.id.clone()));

    let mut prev_history_probe_candidates: Vec<String> = Vec::new();
    if let Some(prev_id) = prev_primary_id.as_deref()
        && let Some(prev_name) = prev_id_to_proxy_name.get(prev_id)
    {
        prev_history_probe_candidates.push(prev_name.clone());
    }
    for live_name in &prev_live_relays {
        if !prev_history_probe_candidates.contains(live_name) {
            prev_history_probe_candidates.push(live_name.clone());
        }
    }
    let prev_live_faulty_names =
        query_live_faulty_relay_names_from_history(&state, &prev_history_probe_candidates).await;

    let (prev_priorities, reordered) = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        let snap = db
            .list_preaccel_relay_priorities()
            .map_err(|e| e.to_string())?;
        let next_list = db
            .reorder_preaccel_relays_atomic(&ordered_ids)
            .map_err(|e| e.to_string())?;
        (snap, next_list)
    };

    let mut next_cfg = (*prev_cfg).clone();
    let cfg_changed = converge_active_relay_after_reorder(&mut next_cfg, &reordered);
    if cfg_changed {
        if let Err(err) = config::save(&state.paths, &next_cfg) {
            if let Ok(db) = state.storage.lock() {
                let _ = db.restore_preaccel_relay_priorities_atomic(&prev_priorities);
            }
            return Err(err.to_string());
        }
        if let Ok(mut guard) = state.config.write() {
            *guard = Arc::new(next_cfg.clone());
        }
    }

    if let Some(outcome) =
        trigger_reload_if_running_with_options(&app, &state, true, false).await
    {
        if outcome.rejected {
            if let Ok(db) = state.storage.lock() {
                let _ = db.restore_preaccel_relay_priorities_atomic(&prev_priorities);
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
                "调整国内中转顺位失败，核心配置重载未通过：{detail}"
            ));
        }
    }

    let next_enabled_relays: Vec<PreAccelRelay> =
        reordered.iter().filter(|r| r.enabled).cloned().collect();
    let next_id_to_proxy_name = build_compiled_preaccel_relay_id_to_name(&next_enabled_relays);
    let next_host_selection = select_physical_host_relays(&next_enabled_relays);
    let next_is_lb = crate::commands::tray_runtime::is_preaccel_pool_lb_effective(
        next_cfg.preaccel.dispatch_strategy,
        next_cfg.preaccel.active_relay_id.as_deref(),
        &next_enabled_relays,
        next_host_selection.distinct_host_count,
    );
    let next_primary_id: Option<String> = next_cfg
        .preaccel
        .active_relay_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && next_enabled_relays.iter().any(|r| r.id == *s))
        .map(ToString::to_string)
        .or_else(|| next_enabled_relays.first().map(|r| r.id.clone()));

    if state.adapter.has_live_controller().await {
        if next_cfg.preaccel.auto_failover || next_cfg.preaccel.active_relay_id.is_none() {
            if state
                .adapter
                .select_group_proxy(
                    catcloud_core::core_adapter::PREACCEL_SELECT_GROUP_NAME,
                    catcloud_core::core_adapter::PREACCEL_FALLBACK_GROUP_NAME,
                )
                .await.is_ok() {
                state.bump_route_selection();
            }
        }
        let primary_changed = !prev_was_lb && !next_is_lb && prev_primary_id != next_primary_id;
        let next_primary_proxy_name = next_primary_id
            .as_deref()
            .and_then(|id| next_id_to_proxy_name.get(id))
            .cloned();
        let mut faulty_departed = if primary_changed {
            // Reordering healthy relays MUST NOT sever healthy long-lived connections (or healthy
            // affinity-group connections); only drain departed primaries confirmed degraded/faulty.
            collect_degraded_departed_relays_for_reorder(
                &prev_enabled_relays,
                prev_primary_id.as_deref(),
                &prev_live_relays,
                next_primary_id.as_deref(),
                &prev_live_faulty_names,
            )
        } else {
            Vec::new()
        };
        if prev_was_degraded_direct && next_primary_proxy_name.is_some() {
            faulty_departed.push(PREACCEL_DEGRADED_DIRECT_TOKEN.to_string());
        }
        if !faulty_departed.is_empty() {
            let mut departed_egresses: Vec<&str> =
                prev_live_relays.iter().map(String::as_str).collect();
            if prev_was_degraded_direct && !departed_egresses.contains(&"DIRECT") {
                departed_egresses.push("DIRECT");
            }
            drain_zombie_connections_for_faulty_relays(
                &state,
                &faulty_departed,
                next_primary_proxy_name.as_deref(),
                &departed_egresses,
                "调整国内中转顺位并切离故障中转",
            )
            .await;
        }
    }

    let latest_cfg = state.snapshot_config();
    sync_running_global_preaccel_if_active(&state, &latest_cfg).await;
    sync_tray_and_window_side_effects(&app, &state, &latest_cfg);
    emit_config_updated(&app, &latest_cfg);
    emit_relays_updated(&app);

    let top_name = next_enabled_relays
        .first()
        .map(|r| r.name.as_str())
        .unwrap_or("无启用中转");
    state.log_app_event(
        "info",
        "国内提速",
        &format!(
            "已原子更新国内中转顺位（共 {} 条，当前首位启用中转：{}）",
            reordered.len(),
            top_name
        ),
    );
    Ok(reordered)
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
    let selected = select_preaccel_relay_locked(&app, &state, next.id.clone(), false).await?;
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

#[cfg(test)]
mod zombie_drain_tests {
    use super::*;
    use catcloud_core::core_adapter::mihomo::generate_controller_secret;
    use catcloud_core::process_guard::JobGuard;
    use std::sync::Mutex as StdMutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn mk_conn(id: &str, conn_type: &str, chains: &[&str]) -> ActiveConnection {
        ActiveConnection {
            id: id.to_string(),
            conn_type: conn_type.to_string(),
            chains: chains.iter().map(|s| (*s).to_string()).collect(),
            ..Default::default()
        }
    }

    fn mk_relay(id: &str, name: &str, server: &str, priority: i32) -> PreAccelRelay {
        PreAccelRelay {
            id: id.to_string(),
            name: name.to_string(),
            provider: "aliyun".to_string(),
            region: "CN-HZ".to_string(),
            server: server.to_string(),
            port: 443,
            protocol: "anytls".to_string(),
            password: "relay-password".to_string(),
            priority,
            enabled: true,
            ..Default::default()
        }
    }

    #[test]
    fn zombie_connection_selector_matches_only_faulty_relays_and_never_kills_direct_or_new_relay() {
        let conns = vec![
            mk_conn(
                "c-app-hz",
                "TUN",
                &[
                    "Ali-HZ-AnyTLS",
                    PREACCEL_FALLBACK_GROUP,
                    PREACCEL_SELECT_GROUP,
                    "JP-01",
                    "AI-Group",
                ],
            ),
            mk_conn(
                "c-inner-hz",
                "Inner",
                &[
                    "Ali-HZ-AnyTLS",
                    PREACCEL_FALLBACK_GROUP,
                    PREACCEL_SELECT_GROUP,
                ],
            ),
            mk_conn(
                "c-new-sh",
                "TUN",
                &[
                    "Ali-SH-AnyTLS",
                    PREACCEL_FALLBACK_GROUP,
                    PREACCEL_SELECT_GROUP,
                    "JP-01",
                    "AI-Group",
                ],
            ),
            mk_conn("c-direct", "TUN", &["DIRECT"]),
            mk_conn("c-overseas-native", "TUN", &["US-443-Native", "AI-Group"]),
        ];

        // Even if control entries (`DIRECT` / fallback group) are accidentally passed alongside the
        // faulty relay name, ONLY connections traversing `Ali-HZ-AnyTLS` may be selected.
        let no_healthy_affinity = HashSet::new();
        let selected = select_zombie_connection_ids_for_faulty_relays(
            &conns,
            &[
                "Ali-HZ-AnyTLS".to_string(),
                "DIRECT".to_string(),
                PREACCEL_FALLBACK_GROUP.to_string(),
                PREACCEL_SELECT_GROUP.to_string(),
            ],
            Some("Ali-SH-AnyTLS"),
            &no_healthy_affinity,
        );
        assert_eq!(selected, vec!["c-app-hz", "c-inner-hz"]);

        // Passing only control entries or the keep relay must select zero connections.
        let empty = select_zombie_connection_ids_for_faulty_relays(
            &conns,
            &[
                "DIRECT".to_string(),
                PREACCEL_FALLBACK_GROUP.to_string(),
                "Ali-SH-AnyTLS".to_string(),
            ],
            Some("Ali-SH-AnyTLS"),
            &no_healthy_affinity,
        );
        assert!(empty.is_empty());

        // Passing `PREACCEL_DEGRADED_DIRECT_TOKEN` drains ONLY overseas tunnels trapped on
        // degraded `DIRECT` inside `PREACCEL_SELECT_GROUP`/`PREACCEL_FALLBACK_GROUP`, while
        // strictly leaving ordinary domestic `DIRECT` rules and healthy relay flows untouched.
        let mixed_direct_conns = vec![
            mk_conn("c-trapped-select", "Inner", &["DIRECT", PREACCEL_SELECT_GROUP]),
            mk_conn(
                "c-trapped-fallback",
                "Inner",
                &["DIRECT", PREACCEL_FALLBACK_GROUP, PREACCEL_SELECT_GROUP],
            ),
            mk_conn("c-plain-direct", "TUN", &["DIRECT"]),
            mk_conn("c-domestic-match", "TUN", &["DIRECT", "Match"]),
            mk_conn(
                "c-healthy-sh",
                "Inner",
                &["Ali-SH-AnyTLS", PREACCEL_FALLBACK_GROUP, PREACCEL_SELECT_GROUP],
            ),
        ];
        let degraded_selected = select_zombie_connection_ids_for_faulty_relays(
            &mixed_direct_conns,
            &[PREACCEL_DEGRADED_DIRECT_TOKEN.to_string()],
            Some("Ali-SH-AnyTLS"),
            &no_healthy_affinity,
        );
        assert_eq!(degraded_selected, vec!["c-trapped-select", "c-trapped-fallback"]);
    }

    #[test]
    fn departed_relay_collector_skips_healthy_switch_and_catches_db_or_live_degraded_relays() {
        let mut hz = mk_relay("r-hz", "Ali-HZ-AnyTLS", "203.0.113.10", 10);
        hz.last_probe_ms = Some(19.0);
        hz.last_up_mbps = Some(35.0);
        hz.last_down_mbps = Some(60.0);

        let mut sh = mk_relay("r-sh", "Ali-SH-AnyTLS", "198.51.100.20", 20);
        sh.last_probe_ms = Some(22.0);
        sh.last_up_mbps = Some(32.0);
        sh.last_down_mbps = Some(55.0);

        let healthy_pool = vec![hz.clone(), sh.clone()];
        let no_live_faults = HashSet::new();

        // Smooth healthy switch or recovery back to auto-fallback -> must NOT drain connections.
        assert!(
            collect_degraded_departed_relays(
                &healthy_pool,
                Some("r-sh"),
                Some("Ali-SH-AnyTLS"),
                None,
                &no_live_faults,
            )
            .is_empty()
        );
        assert!(
            collect_degraded_departed_relays(
                &healthy_pool,
                Some("r-hz"),
                Some("Ali-HZ-AnyTLS"),
                Some("r-sh"),
                &no_live_faults,
            )
            .is_empty()
        );

        // DB-degraded relay (throughput collapsed / failed sentinel) departed -> MUST be drained.
        let mut hz_bad = hz.clone();
        hz_bad.last_up_mbps = Some(catcloud_core::storage::RELAY_FAILED_SPEED_SENTINEL_MBPS);
        hz_bad.last_down_mbps = Some(catcloud_core::storage::RELAY_FAILED_SPEED_SENTINEL_MBPS);
        let degraded_pool = vec![hz_bad, sh.clone()];
        assert_eq!(
            collect_degraded_departed_relays(
                &degraded_pool,
                Some("r-hz"),
                Some("Ali-HZ-AnyTLS"),
                Some("r-sh"),
                &no_live_faults,
            ),
            vec!["Ali-HZ-AnyTLS".to_string()]
        );

        // Live controller history shows timeout (0ms) or severe high latency (1030ms) even before DB update.
        assert!(is_controller_proxy_history_faulty(&serde_json::json!({
            "history": [{ "delay": 20 }, { "delay": 0 }]
        })));
        assert!(is_controller_proxy_history_faulty(&serde_json::json!({
            "history": [{ "delay": 1030 }]
        })));
        assert!(!is_controller_proxy_history_faulty(&serde_json::json!({
            "history": [{ "delay": 22 }]
        })));
        assert!(!is_controller_proxy_history_faulty(&serde_json::json!({
            "history": []
        })));

        let live_faults: HashSet<String> = ["Ali-HZ-AnyTLS".to_string()].into_iter().collect();
        assert_eq!(
            collect_degraded_departed_relays(
                &healthy_pool,
                Some("r-hz"),
                Some("Ali-HZ-AnyTLS"),
                Some("r-sh"),
                &live_faults,
            ),
            vec!["Ali-HZ-AnyTLS".to_string()]
        );
    }

    #[tokio::test]
    async fn drain_zombie_connections_with_adapter_deletes_only_old_faulty_relay_connections() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let secret = generate_controller_secret();
        let expected_auth = format!("Bearer {secret}");
        let deleted_paths: Arc<StdMutex<Vec<String>>> = Arc::new(StdMutex::new(Vec::new()));
        let deleted_clone = Arc::clone(&deleted_paths);
        let deleted_ids: Arc<StdMutex<HashSet<String>>> = Arc::new(StdMutex::new(HashSet::new()));
        let deleted_ids_clone = Arc::clone(&deleted_ids);

        let initial_connections = vec![
            serde_json::json!({
                "id": "c-ls-hz-1",
                "upload": 748000000,
                "download": 1024,
                "start": "",
                "chains": ["Ali-HZ-AnyTLS", PREACCEL_FALLBACK_GROUP, PREACCEL_SELECT_GROUP, "JP-01", "AI"],
                "rule": "DOMAIN-SUFFIX",
                "rulePayload": "googleapis.com",
                "metadata": {"network":"tcp","type":"TUN","sourceIP":"198.18.0.1","sourcePort":"51000","destinationIP":"198.51.100.1","destinationPort":"443","host":"daily-cloudcode-pa.googleapis.com","process":"language_server.exe","processPath":""}
            }),
            serde_json::json!({
                "id": "c-inner-hz-2",
                "upload": 512000,
                "download": 4096,
                "start": "",
                "chains": ["Ali-HZ-AnyTLS", PREACCEL_FALLBACK_GROUP, PREACCEL_SELECT_GROUP],
                "rule": "",
                "rulePayload": "",
                "metadata": {"network":"tcp","type":"Inner","sourceIP":"127.0.0.1","sourcePort":"51001","destinationIP":"203.0.113.9","destinationPort":"20443","host":"jp01.example.invalid","process":"","processPath":""}
            }),
            serde_json::json!({
                "id": "c-new-sh-3",
                "upload": 2048,
                "download": 8192,
                "start": "",
                "chains": ["Ali-SH-AnyTLS", PREACCEL_FALLBACK_GROUP, PREACCEL_SELECT_GROUP, "JP-01", "AI"],
                "rule": "DOMAIN-SUFFIX",
                "rulePayload": "googleapis.com",
                "metadata": {"network":"tcp","type":"TUN","sourceIP":"198.18.0.1","sourcePort":"51002","destinationIP":"198.51.100.1","destinationPort":"443","host":"daily-cloudcode-pa.googleapis.com","process":"language_server.exe","processPath":""}
            }),
            serde_json::json!({
                "id": "c-direct-4",
                "upload": 100,
                "download": 200,
                "start": "",
                "chains": ["DIRECT"],
                "rule": "GEOIP",
                "rulePayload": "CN",
                "metadata": {"network":"tcp","type":"TUN","sourceIP":"198.18.0.1","sourcePort":"51003","destinationIP":"119.29.29.29","destinationPort":"443","host":"qq.com","process":"QQ.exe","processPath":""}
            }),
        ];

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let auth_check = expected_auth.clone();
                let deleted_ref = Arc::clone(&deleted_clone);
                let deleted_ids_ref = Arc::clone(&deleted_ids_clone);
                let conns_template = initial_connections.clone();
                tokio::spawn(async move {
                    let mut raw_bytes = Vec::with_capacity(1024);
                    let mut chunk = [0u8; 1024];
                    loop {
                        let n = socket.read(&mut chunk).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        raw_bytes.extend_from_slice(&chunk[..n]);
                        if raw_bytes.windows(4).any(|w| w == b"\r\n\r\n") || raw_bytes.len() >= 8192
                        {
                            break;
                        }
                    }
                    let raw = String::from_utf8_lossy(&raw_bytes);
                    let first_line = raw.lines().next().unwrap_or_default().to_string();
                    if !raw.contains(&auth_check) {
                        let _ = socket
                            .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        return;
                    }
                    let (status_line, body) = if first_line.starts_with("GET /connections") {
                        let gone = deleted_ids_ref.lock().unwrap().clone();
                        let remaining: Vec<_> = conns_template
                            .into_iter()
                            .filter(|c| {
                                c.get("id")
                                    .and_then(|v| v.as_str())
                                    .is_none_or(|id| !gone.contains(id))
                            })
                            .collect();
                        let snap = serde_json::json!({
                            "downloadTotal": 1024,
                            "uploadTotal": 2048,
                            "memory": 4096,
                            "connections": remaining,
                        })
                        .to_string();
                        ("HTTP/1.1 200 OK", snap)
                    } else if first_line.starts_with("DELETE /connections/") {
                        let req_path = first_line
                            .split_whitespace()
                            .nth(1)
                            .unwrap_or_default()
                            .to_string();
                        if let Some(id) = req_path.strip_prefix("/connections/") {
                            deleted_ids_ref.lock().unwrap().insert(id.to_string());
                        }
                        deleted_ref.lock().unwrap().push(req_path);
                        ("HTTP/1.1 204 No Content", String::new())
                    } else {
                        ("HTTP/1.1 404 Not Found", String::new())
                    };
                    let resp = format!(
                        "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(resp.as_bytes()).await;
                });
            }
        });

        let job_guard = Arc::new(JobGuard::new().unwrap());
        let adapter =
            MihomoAdapter::with_controller_endpoint(job_guard, "127.0.0.1", port, secret).unwrap();

        let no_healthy_affinity = HashSet::new();
        let (effective, closed) = drain_zombie_connections_with_adapter(
            &adapter,
            &["Ali-HZ-AnyTLS".to_string(), "DIRECT".to_string()],
            Some("Ali-SH-AnyTLS"),
            &no_healthy_affinity,
        )
        .await;
        server.abort();

        assert_eq!(effective, vec!["Ali-HZ-AnyTLS".to_string()]);
        assert_eq!(closed, 2);
        let mut paths = deleted_paths.lock().unwrap().clone();
        paths.sort();
        assert_eq!(
            paths,
            vec![
                "/connections/c-inner-hz-2".to_string(),
                "/connections/c-ls-hz-1".to_string(),
            ]
        );
    }

    #[tokio::test]
    async fn drain_zombie_connections_with_adapter_second_pass_catches_late_inflight_and_deduplicates_slow_close()
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let secret = generate_controller_secret();
        let expected_auth = format!("Bearer {secret}");
        let deleted_paths: Arc<StdMutex<Vec<String>>> = Arc::new(StdMutex::new(Vec::new()));
        let deleted_clone = Arc::clone(&deleted_paths);
        let get_count: Arc<std::sync::atomic::AtomicUsize> =
            Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let get_count_clone = Arc::clone(&get_count);
        let aff_group_cmcc = format!("{PREACCEL_AFFINITY_GROUP_PREFIX}CMCC-443");

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let auth_check = expected_auth.clone();
                let deleted_ref = Arc::clone(&deleted_clone);
                let count_ref = Arc::clone(&get_count_clone);
                let aff_group = aff_group_cmcc.clone();
                tokio::spawn(async move {
                    let mut raw_bytes = Vec::with_capacity(1024);
                    let mut chunk = [0u8; 1024];
                    loop {
                        let n = socket.read(&mut chunk).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        raw_bytes.extend_from_slice(&chunk[..n]);
                        if raw_bytes.windows(4).any(|w| w == b"\r\n\r\n") || raw_bytes.len() >= 8192
                        {
                            break;
                        }
                    }
                    let raw = String::from_utf8_lossy(&raw_bytes);
                    let first_line = raw.lines().next().unwrap_or_default().to_string();
                    if !raw.contains(&auth_check) {
                        let _ = socket
                            .write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        return;
                    }
                    let (status_line, body) = if first_line.starts_with("GET /connections") {
                        let pass = count_ref.fetch_add(1, Ordering::SeqCst);
                        // Pass 1 returns `c-hz-slow-1` (still present in pass 2 to simulate a
                        // slow-closing socket); pass 2 adds a late in-flight faulty socket
                        // `c-hz-late-2` plus a healthy affinity socket `c-aff-healthy-3`.
                        let mut conns = vec![serde_json::json!({
                            "id": "c-hz-slow-1",
                            "upload": 1024,
                            "download": 1024,
                            "start": "",
                            "chains": ["Ali-HZ-AnyTLS", PREACCEL_FALLBACK_GROUP, PREACCEL_SELECT_GROUP, "TW-06"],
                            "rule": "MATCH",
                            "rulePayload": "",
                            "metadata": {"network":"tcp","type":"TUN","sourceIP":"198.19.0.1","sourcePort":"52001","destinationIP":"198.51.100.1","destinationPort":"443","host":"daily-cloudcode-pa.googleapis.com","process":"language_server.exe","processPath":""}
                        })];
                        if pass >= 1 {
                            conns.push(serde_json::json!({
                                "id": "c-hz-late-2",
                                "upload": 512,
                                "download": 512,
                                "start": "",
                                "chains": ["Ali-HZ-AnyTLS", PREACCEL_FALLBACK_GROUP, PREACCEL_SELECT_GROUP, "TW-06"],
                                "rule": "MATCH",
                                "rulePayload": "",
                                "metadata": {"network":"tcp","type":"TUN","sourceIP":"198.19.0.1","sourcePort":"52002","destinationIP":"198.51.100.1","destinationPort":"443","host":"chatgpt.com","process":"codex.exe","processPath":""}
                            }));
                            conns.push(serde_json::json!({
                                "id": "c-aff-healthy-3",
                                "upload": 512,
                                "download": 512,
                                "start": "",
                                "chains": ["Ali-HZ-AnyTLS", "CMCC-443", &aff_group, "TAG-TW-01"],
                                "rule": "MATCH",
                                "rulePayload": "",
                                "metadata": {"network":"tcp","type":"TUN","sourceIP":"198.19.0.1","sourcePort":"52003","destinationIP":"198.51.100.2","destinationPort":"443","host":"example.com","process":"app.exe","processPath":""}
                            }));
                        }
                        let snap = serde_json::json!({
                            "downloadTotal": 1024,
                            "uploadTotal": 2048,
                            "memory": 4096,
                            "connections": conns,
                        })
                        .to_string();
                        ("HTTP/1.1 200 OK", snap)
                    } else if first_line.starts_with("DELETE /connections/") {
                        let req_path = first_line
                            .split_whitespace()
                            .nth(1)
                            .unwrap_or_default()
                            .to_string();
                        deleted_ref.lock().unwrap().push(req_path);
                        ("HTTP/1.1 204 No Content", String::new())
                    } else {
                        ("HTTP/1.1 404 Not Found", String::new())
                    };
                    let resp = format!(
                        "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(resp.as_bytes()).await;
                });
            }
        });

        let job_guard = Arc::new(JobGuard::new().unwrap());
        let adapter =
            MihomoAdapter::with_controller_endpoint(job_guard, "127.0.0.1", port, secret).unwrap();

        let healthy_affinity: HashSet<String> = ["CMCC-443".to_string()].into_iter().collect();
        let (_, closed) = drain_zombie_connections_with_adapter(
            &adapter,
            &["Ali-HZ-AnyTLS".to_string()],
            Some("Ali-SH-AnyTLS"),
            &healthy_affinity,
        )
        .await;
        server.abort();

        // Pass 1 closed `c-hz-slow-1`; pass 2 deduplicated `c-hz-slow-1`, caught `c-hz-late-2`,
        // and protected `c-aff-healthy-3`.
        assert_eq!(get_count.load(Ordering::SeqCst), 2);
        assert_eq!(closed, 2);
        let mut paths = deleted_paths.lock().unwrap().clone();
        paths.sort();
        assert_eq!(
            paths,
            vec![
                "/connections/c-hz-late-2".to_string(),
                "/connections/c-hz-slow-1".to_string(),
            ]
        );
    }

    fn mk_test_relay(
        id: &str,
        name: &str,
        server: &str,
        priority: i32,
        probe_ms: Option<f64>,
        up_mbps: Option<f64>,
        down_mbps: Option<f64>,
    ) -> PreAccelRelay {
        PreAccelRelay {
            id: id.to_string(),
            name: name.to_string(),
            protocol: "anytls".to_string(),
            server: server.to_string(),
            port: 443,
            enabled: true,
            priority,
            last_probe_ms: probe_ms,
            last_up_mbps: up_mbps,
            last_down_mbps: down_mbps,
            ..Default::default()
        }
    }

    #[test]
    fn resolve_effective_primary_relay_tracks_live_single_override_and_preserves_lb_and_duplicate_names()
    {
        // Scenario 1: P3 configured (0/0 dead) while guard pinned healthy P1 -> effective primary MUST be P1.
        let relays = vec![
            mk_test_relay("r1", "Ali-SH-Self", "198.51.100.1", 1, Some(18.0), Some(20.0), Some(15.0)),
            mk_test_relay("r2", "Ali-HZ-Self", "198.51.100.2", 2, Some(19.0), Some(9.0), Some(2.2)),
            mk_test_relay("r3", "Ali-HZ-Main", "198.51.100.3", 3, Some(55.0), Some(0.0), Some(0.0)),
            mk_test_relay("r4", "Tx-SH-Backup", "198.51.100.4", 4, Some(15.0), Some(22.8), Some(5.8)),
        ];
        let id_to_name = build_compiled_preaccel_relay_id_to_name(&relays);
        let host_sel = select_physical_host_relays(&relays);

        let (eff, cfg_p, is_override) = resolve_effective_primary_relay(
            &relays,
            &id_to_name,
            Some("r3"),
            false,
            &host_sel,
            &LivePreAccelSelection::DirectSelectedRelay("Ali-SH-Self".to_string()),
        );
        assert_eq!(eff.map(|r| r.id.as_str()), Some("r1"));
        assert_eq!(cfg_p.map(|r| r.id.as_str()), Some("r3"));
        assert!(is_override);
        assert!(
            !is_relay_degraded_in_pool(eff.unwrap(), &relays),
            "healthy live P1 must NOT be torn down because departed configured P3 is 0/0"
        );

        // Scenario 2: in_two_layer_lb=true, guard collapsed onto single relay P2 -> override=true.
        let (eff_lb_pin, _, is_ov_lb_pin) = resolve_effective_primary_relay(
            &relays,
            &id_to_name,
            None,
            true,
            &host_sel,
            &LivePreAccelSelection::DirectSelectedRelay("Ali-HZ-Self".to_string()),
        );
        assert_eq!(eff_lb_pin.map(|r| r.id.as_str()), Some("r2"));
        assert!(is_ov_lb_pin);

        // Scenario 3: in_two_layer_lb=true, active FallbackLoadBalance even with 1 member -> stay in LB mode.
        let (eff_lb, _, is_ov_lb) = resolve_effective_primary_relay(
            &relays,
            &id_to_name,
            None,
            true,
            &host_sel,
            &LivePreAccelSelection::FallbackLoadBalance(vec!["Ali-HZ-Self".to_string()]),
        );
        assert_eq!(eff_lb.map(|r| r.id.as_str()), Some("r1"));
        assert!(!is_ov_lb);

        // Scenario 4: DIRECT / controller unavailable or deleted ghost relay -> fall back to configured primary.
        let (eff_direct, _, is_ov_direct) = resolve_effective_primary_relay(
            &relays,
            &id_to_name,
            Some("r3"),
            false,
            &host_sel,
            &LivePreAccelSelection::UnavailableOrDirect,
        );
        assert_eq!(eff_direct.map(|r| r.id.as_str()), Some("r3"));
        assert!(!is_ov_direct);

        let (eff_ghost, _, is_ov_ghost) = resolve_effective_primary_relay(
            &relays,
            &id_to_name,
            Some("r3"),
            false,
            &host_sel,
            &LivePreAccelSelection::DirectSelectedRelay("Deleted-Old-Relay".to_string()),
        );
        assert_eq!(eff_ghost.map(|r| r.id.as_str()), Some("r3"));
        assert!(!is_ov_ghost);

        // Scenario 5: Duplicate display names ("沪港专线" vs "沪港专线 (2)") match strictly by compiled name.
        let dup_relays = vec![
            mk_test_relay("d1", "沪港专线", "198.51.100.10", 1, Some(20.0), Some(0.0), Some(0.0)),
            mk_test_relay("d2", "沪港专线", "198.51.100.11", 2, Some(21.0), Some(15.0), Some(12.0)),
        ];
        let dup_names = build_compiled_preaccel_relay_id_to_name(&dup_relays);
        let dup_host = select_physical_host_relays(&dup_relays);
        let d2_compiled = dup_names.get("d2").cloned().unwrap();
        assert_ne!(d2_compiled, dup_names.get("d1").cloned().unwrap());
        let (eff_dup, _, _) = resolve_effective_primary_relay(
            &dup_relays,
            &dup_names,
            Some("d1"),
            false,
            &dup_host,
            &LivePreAccelSelection::FallbackSingleRelay(d2_compiled),
        );
        assert_eq!(eff_dup.map(|r| r.id.as_str()), Some("d2"));
    }

    #[test]
    fn select_failover_backup_blocks_debounced_usurper_and_cross_directional_blind_switch() {
        // Exact replay of 22:01:47 incident:
        // P1=23/2.3M (degraded), P2=8.9/2.2M (degraded), P3=0/0 (degraded), P4 DB=22.8/5.8M (debouncing!).
        let relays = vec![
            mk_test_relay("r1", "Ali-SH-Self", "198.51.100.1", 1, Some(18.0), Some(23.0), Some(2.3)),
            mk_test_relay("r2", "Ali-HZ-Self", "198.51.100.2", 2, Some(19.0), Some(8.9), Some(2.2)),
            mk_test_relay("r3", "Ali-HZ-Main", "198.51.100.3", 3, Some(55.0), Some(0.0), Some(0.0)),
            mk_test_relay("r4", "Tx-SH-Backup", "198.51.100.4", 4, Some(14.8), Some(22.8), Some(5.8)),
        ];
        let debouncing: HashSet<String> = ["r4".to_string()].into_iter().collect();
        assert_eq!(
            select_failover_backup_relay_id(&relays, &relays[0], &debouncing, None),
            None,
            "debounced P4 holding stale 5.8M baseline MUST NOT usurp running P1"
        );
        // Once P4 exits debounce (healthy fresh test cleared streak), it becomes eligible again.
        let empty_debouncing = HashSet::new();
        assert_eq!(
            select_failover_backup_relay_id(&relays, &relays[0], &empty_debouncing, None).as_deref(),
            Some("r4")
        );

        // Cross-directional sub-3M batch (P1=23/2.3, P2=2.2/8.0, P4=20/2.2) with unprobed stale-healthy P3:
        // No relay in the batch achieved bidirectional >= 3.0M while P1 is non-collapsed (>= 1.0M).
        let relays_with_stale_p3 = vec![
            mk_test_relay("r1", "Ali-SH-Self", "198.51.100.1", 1, Some(18.0), Some(23.0), Some(2.3)),
            mk_test_relay("r2", "Ali-HZ-Self", "198.51.100.2", 2, Some(19.0), Some(2.2), Some(8.0)),
            mk_test_relay("r3", "Ali-HZ-Main", "198.51.100.3", 3, Some(22.0), Some(9.0), Some(6.7)),
            mk_test_relay("r4", "Tx-SH-Backup", "198.51.100.4", 4, Some(14.8), Some(20.0), Some(2.2)),
        ];
        let cross_low_ctx = RelayBatchFailoverContext {
            fresh_healthy_relay_ids: HashSet::new(),
            moderate_non_collapsed_relay_ids: ["r1", "r2", "r4"]
                .into_iter()
                .map(str::to_string)
                .collect(),
            batch_no_fresh_bidirectional_healthy: true,
        };
        assert_eq!(
            select_failover_backup_relay_id(
                &relays_with_stale_p3,
                &relays_with_stale_p3[0],
                &empty_debouncing,
                Some(&cross_low_ctx),
            ),
            None,
            "cross-directional all-sub-3M batch must not blindly switch usable P1 onto unprobed stale P3"
        );

        // True collapse on P1 (0/0M -> NOT in moderate_non_collapsed) MUST still rescue onto healthy P3!
        let mut collapsed_p1_relays = relays_with_stale_p3.clone();
        collapsed_p1_relays[0].last_up_mbps = Some(0.0);
        collapsed_p1_relays[0].last_down_mbps = Some(0.0);
        let collapsed_ctx = RelayBatchFailoverContext {
            fresh_healthy_relay_ids: HashSet::new(),
            moderate_non_collapsed_relay_ids: ["r2", "r4"]
                .into_iter()
                .map(str::to_string)
                .collect(),
            batch_no_fresh_bidirectional_healthy: true,
        };
        assert_eq!(
            select_failover_backup_relay_id(
                &collapsed_p1_relays,
                &collapsed_p1_relays[0],
                &empty_debouncing,
                Some(&collapsed_ctx),
            )
            .as_deref(),
            Some("r3")
        );

        // When at least one relay WAS freshly verified bidirectionally healthy (e.g. 22:06 P1 4.52/5.71M),
        // failover from degraded P4 back to top-priority P1 proceeds immediately.
        let mut p1_recovered_relays = relays_with_stale_p3.clone();
        p1_recovered_relays[0].last_up_mbps = Some(4.52);
        p1_recovered_relays[0].last_down_mbps = Some(5.71);
        p1_recovered_relays[3].last_up_mbps = Some(1.06);
        p1_recovered_relays[3].last_down_mbps = Some(1.46);
        let healthy_batch_ctx = RelayBatchFailoverContext {
            fresh_healthy_relay_ids: ["r1".to_string()].into_iter().collect(),
            moderate_non_collapsed_relay_ids: ["r1", "r2", "r4"]
                .into_iter()
                .map(str::to_string)
                .collect(),
            batch_no_fresh_bidirectional_healthy: false,
        };
        assert_eq!(
            select_failover_backup_relay_id(
                &p1_recovered_relays,
                &p1_recovered_relays[3],
                &empty_debouncing,
                Some(&healthy_batch_ctx),
            )
            .as_deref(),
            Some("r1"),
            "degraded P4 must switch directly back to freshly recovered priority-1 P1"
        );

        // High-latency degraded primary (>= 100ms) MUST bypass moderate soft-hold and rescue onto healthy P3.
        let mut high_lat_p1_relays = relays_with_stale_p3.clone();
        high_lat_p1_relays[0].last_probe_ms = Some(100.0);
        assert_eq!(
            select_failover_backup_relay_id(
                &high_lat_p1_relays,
                &high_lat_p1_relays[0],
                &empty_debouncing,
                Some(&cross_low_ctx),
            )
            .as_deref(),
            Some("r3"),
            "high-latency degraded primary (>= 100.0ms) must not be trapped by soft-hold"
        );
    }

    #[test]
    fn should_schedule_post_failover_relay_audit_covers_backups_stale_targets_and_skips_fresh_top() {
        let relays = vec![
            mk_test_relay("r1", "Ali-SH-Self", "198.51.100.1", 1, Some(18.0), Some(20.0), Some(15.0)),
            mk_test_relay("r4", "Tx-SH-Backup", "198.51.100.4", 4, Some(15.0), Some(10.0), Some(8.0)),
        ];
        let fresh_r1 = RelayBatchFailoverContext {
            fresh_healthy_relay_ids: ["r1".to_string()].into_iter().collect(),
            ..Default::default()
        };
        let fresh_r4 = RelayBatchFailoverContext {
            fresh_healthy_relay_ids: ["r4".to_string()].into_iter().collect(),
            ..Default::default()
        };
        // Single-relay pool -> never schedules.
        assert!(!should_schedule_post_failover_relay_audit(&relays[..1], "r1", None, true));
        // Emergency pin -> ALWAYS schedules (even on top priority).
        assert!(should_schedule_post_failover_relay_audit(&relays, "r1", Some(&fresh_r1), true));
        // Failing over to non-top backup P4 -> ALWAYS schedules 90s audit.
        assert!(should_schedule_post_failover_relay_audit(&relays, "r4", Some(&fresh_r4), false));
        // L2 failover triggered without fresh speed evidence (e.g. latency bench) -> schedules.
        assert!(should_schedule_post_failover_relay_audit(&relays, "r1", None, false));
        // Clean L2 return to top-priority P1 freshly proven bidirectionally healthy -> skips redundant 90s re-audit.
        assert!(!should_schedule_post_failover_relay_audit(&relays, "r1", Some(&fresh_r1), false));
    }
}

