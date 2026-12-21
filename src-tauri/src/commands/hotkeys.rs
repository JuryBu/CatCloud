use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use catcloud_core::config;
use catcloud_core::core_adapter::ReloadLevel;
use catcloud_core::core_adapter::SINGLE_NODE_GROUP_NAME;
use catcloud_core::models::AppConfig;
use catcloud_core::models::RouteTargetMode;
use catcloud_core::process_guard::ConfigReloadAck;
use catcloud_core::process_guard::clear_config_reload_request_if_matching;
use catcloud_core::process_guard::read_config_reload_request;
use catcloud_core::process_guard::write_config_reload_ack;
use tauri::AppHandle;
use tauri::Manager;
use crate::lifecycle;
use crate::shortcuts;
use crate::shortcuts::ShortcutAction;
use crate::shortcuts::ShortcutBindings;

use crate::commands::core_lifecycle::apply_system_proxy_internal;
use crate::commands::core_lifecycle::check_third_party_tun_conflict_for_cfg;
use crate::commands::core_lifecycle::format_third_party_tun_conflict_message;
use crate::commands::core_lifecycle::set_tun_enabled_internal;
use crate::commands::core_lifecycle::prewarm_domestic_im_bypass_cache_if_needed;
use crate::commands::core_lifecycle::start_core_internal;
use crate::commands::core_lifecycle::stop_core_locked;
use crate::commands::core_lifecycle::trigger_reload_if_running_with_relay_route_refresh;
use crate::commands::groups_strategy::{
    PrevMainRouteSnapshot, resolve_prev_main_route_close_spec, snapshot_prev_main_route,
    switch_next_best_internal,
};
use crate::commands::state::AppState;
use crate::commands::state::current_unix_ms;
use crate::commands::state::prune_node_health_pool_from_db;
use crate::commands::state::sync_autostart_if_changed;
use crate::commands::system_proxy::apply_system_proxy_if_still_enabled;
use crate::commands::system_proxy::can_auto_start_standalone_windivert_for_state;
use crate::commands::system_proxy::clear_system_proxy_if_owned_with_hint;
use crate::commands::system_proxy::coordinate_global_preaccel_on_tun_transition;
use crate::commands::system_proxy::load_enabled_preaccel_relays;
use crate::commands::system_proxy::start_global_preaccel_engine;
use crate::commands::system_proxy::sync_running_global_preaccel_if_active;
use crate::commands::tray_runtime::effective_tun_enabled;
use crate::commands::tray_runtime::emit_config_updated;
use crate::commands::tray_runtime::emit_groups_updated;
use crate::commands::tray_runtime::emit_nodes_updated;
use crate::commands::tray_runtime::emit_relays_updated;
use crate::commands::tray_runtime::format_mihomo_error_for_user;
use crate::commands::tray_runtime::handle_tun_toggle_error;
use crate::commands::tray_runtime::has_enabled_nodes;
use crate::commands::tray_runtime::is_live_tun_active;
use crate::commands::tray_runtime::is_tun_privilege_ready;
use crate::commands::tray_runtime::sync_tray_and_window_side_effects;
use crate::commands::updater::handle_cross_process_portable_self_update;

fn shortcut_bindings_from_config(cfg: &AppConfig) -> ShortcutBindings {
    if !cfg.behavior.hotkeys.enabled {
        return ShortcutBindings {
            switch_next_best: None,
            toggle_capsule: None,
            toggle_main_window: None,
            toggle_system_proxy: None,
            toggle_tun: None,
        };
    }
    ShortcutBindings {
        switch_next_best: cfg.behavior.hotkeys.switch_next_best.clone(),
        toggle_capsule: cfg.behavior.hotkeys.toggle_capsule.clone(),
        toggle_main_window: cfg.behavior.hotkeys.show_main_window.clone(),
        toggle_system_proxy: cfg.behavior.hotkeys.toggle_system_proxy.clone(),
        toggle_tun: cfg.behavior.hotkeys.toggle_tun.clone(),
    }
}


pub fn apply_configured_shortcuts(
    app: &AppHandle,
    state: &AppState,
    cfg: &AppConfig,
    force: bool,
) {
    let bindings = shortcut_bindings_from_config(cfg);
    if !force {
        if let Ok(guard) = state.last_hotkey_bindings.lock() {
            if guard.as_ref() == Some(&bindings) {
                return;
            }
        }
    }
    let _ = shortcuts::register_shortcuts(app, &bindings, |app_h, action| {
        let app_async = app_h.clone();
        match action {
            ShortcutAction::ToggleCapsule => lifecycle::toggle_capsule_window(app_h),
            ShortcutAction::ToggleMainWindow => {
                if lifecycle::is_main_window_visible(app_h) {
                    lifecycle::hide_or_enter_windowless_main_window(app_h);
                } else {
                    lifecycle::show_or_rebuild_main_window(app_h);
                }
            }
            ShortcutAction::ToggleSystemProxy => {
                tauri::async_runtime::spawn(async move {
                    if let Some(st) = app_async.try_state::<AppState>() {
                        let next = !st.snapshot_config().system_proxy.enabled;
                        let _ = apply_system_proxy_internal(&app_async, &st, next).await;
                    }
                });
            }
            ShortcutAction::ToggleTun => {
                tauri::async_runtime::spawn(async move {
                    if let Some(st) = app_async.try_state::<AppState>() {
                        let cfg = st.snapshot_config();
                        let rt = st.snapshot_runtime();
                        let currently_active = if rt.running {
                            is_live_tun_active(&st, &cfg, &rt, true)
                        } else {
                            effective_tun_enabled(&st, &cfg)
                        };
                        let next = !currently_active;
                        if let Err(err) = set_tun_enabled_internal(&app_async, &st, next).await {
                            handle_tun_toggle_error(&app_async, &err);
                        }
                    }
                });
            }
            ShortcutAction::SwitchNextBestNode => {
                tauri::async_runtime::spawn(async move {
                    if let Some(st) = app_async.try_state::<AppState>() {
                        let cfg = st.snapshot_config();
                        let target_group = if cfg.route_mode == RouteTargetMode::Single {
                            String::new()
                        } else {
                            cfg.active_group_id.clone().unwrap_or_else(|| "default".to_string())
                        };
                        let _ = switch_next_best_internal(&app_async, &st, target_group).await;
                    }
                });
            }
        }
    });
    if let Ok(mut guard) = state.last_hotkey_bindings.lock() {
        *guard = Some(bindings);
    }
}


pub fn sync_app_side_effects(app: &AppHandle, state: &AppState, cfg: &AppConfig) {
    apply_configured_shortcuts(app, state, cfg, false);
    sync_tray_and_window_side_effects(app, state, cfg);
}


/// Pure in-memory reconciliation applied to disk configs during live hot-reload (without writing
/// back to disk): normalizes unified preaccel flags, clears dangling `active_relay_id`, and forces
/// `preaccel.enabled = false` whenever zero enabled domestic relays exist.
pub(in crate::commands) fn reconcile_disk_hot_reload_config(
    cfg: &mut AppConfig,
    enabled_relay_ids: &HashSet<String>,
) -> bool {
    let before_enabled = cfg.preaccel.enabled;
    let before_global = cfg.preaccel.global_bypass_enabled;
    cfg.preaccel.reconcile_unified_enabled();
    let mut changed =
        cfg.preaccel.enabled != before_enabled || cfg.preaccel.global_bypass_enabled != before_global;
    if config::reconcile_dangling_active_relay(cfg, enabled_relay_ids) {
        changed = true;
    }
    if enabled_relay_ids.is_empty()
        && (cfg.preaccel.enabled || cfg.preaccel.global_bypass_enabled)
    {
        cfg.preaccel.sync_unified_enabled(false);
        changed = true;
    }
    changed
}


const CONFIG_RELOAD_REQ_TTL_MS: u64 = 15_000;


pub(in crate::commands) fn is_config_reload_request_expired(created_at_ms: u64, now_ms: u64) -> bool {
    now_ms.saturating_sub(created_at_ms) > CONFIG_RELOAD_REQ_TTL_MS
}


/// Cross-process zero-disruption live hot-reload entry point triggered by `SingleInstanceGuard`
/// whenever CLI, share import, or sync updates disk config / SQLite state while desktop is running.
pub async fn apply_disk_config_hot_reload_internal(
    app: &AppHandle,
    state: &AppState,
) -> Result<ConfigReloadAck, String> {
    let cfg_guard = state.config_transition_lock.lock().await;

    let now_ms = current_unix_ms();
    let req_opt = read_config_reload_request(&state.paths.root_data_dir);
    let (
        req_id,
        force_reload,
        allow_l3_restart,
        apply_staged_update,
        silent_relaunch,
        reset_preaccel_selector,
    ) = match req_opt {
        Some(req) => {
            let trimmed_id = req.req_id.trim().to_string();
            if is_config_reload_request_expired(req.created_at_ms, now_ms) {
                if !trimmed_id.is_empty() {
                    let _ = clear_config_reload_request_if_matching(
                        &state.paths.root_data_dir,
                        &trimmed_id,
                    );
                }
                tracing::warn!(
                    req_id = %trimmed_id,
                    created_at_ms = req.created_at_ms,
                    now_ms,
                    "忽略过期的跨进程热重载请求（超过 15000ms TTL），已清理残留请求并强制 allow_l3_restart=false"
                );
                (String::new(), false, false, false, false, false)
            } else {
                (
                    trimmed_id,
                    req.force,
                    req.allow_l3_restart,
                    req.apply_staged_update,
                    req.silent_relaunch,
                    req.reset_preaccel_selector,
                )
            }
        }
        None => (String::new(), false, false, false, false, false),
    };

    let persist_ack = |ack: &ConfigReloadAck| {
        if !ack.req_id.is_empty() {
            if let Err(err) = write_config_reload_ack(&state.paths.root_data_dir, ack) {
                tracing::warn!("写入跨进程热重载回执失败：{err}");
            }
        }
    };

    if state.shutting_down.load(Ordering::SeqCst) {
        let ack = ConfigReloadAck {
            req_id,
            applied: false,
            rejected: true,
            level: None,
            error: Some("shutting_down".to_string()),
            completed_at_ms: current_unix_ms(),
            preaccel_selector_synced: None,
            preaccel_live_relay: None,
        };
        persist_ack(&ack);
        return Ok(ack);
    }

    if apply_staged_update {
        drop(cfg_guard);
        return handle_cross_process_portable_self_update(app, state, req_id, silent_relaunch)
            .await;
    }

    let mut next_cfg = match config::load_or_default(&state.paths) {
        Ok(cfg) => cfg,
        Err(err) => {
            let msg = format!("读取或校验磁盘配置文件失败，已保留原运行配置：{err}");
            state.log_app_event("error", "热重载", &msg);
            let ack = ConfigReloadAck {
                req_id,
                applied: false,
                rejected: true,
                level: None,
                error: Some(msg),
                completed_at_ms: current_unix_ms(),
                preaccel_selector_synced: None,
                preaccel_live_relay: None,
            };
            persist_ack(&ack);
            return Ok(ack);
        }
    };

    let old_cfg = state.snapshot_config();
    let (_, old_topology) = state.routing_snapshot();
    let prev_main_route = state
        .storage
        .lock()
        .ok()
        .and_then(|db| snapshot_prev_main_route(&old_cfg, &db, &old_topology));
    let enabled_relay_ids: HashSet<String> = state
        .storage
        .lock()
        .ok()
        .and_then(|db| db.list_preaccel_relays(true).ok())
        .unwrap_or_default()
        .into_iter()
        .map(|r| r.id)
        .collect();
    let _ = reconcile_disk_hot_reload_config(&mut next_cfg, &enabled_relay_ids);

    let mut tun_ready = is_tun_privilege_ready(state);
    if next_cfg.tun.enabled && !tun_ready {
        let _ = state.refresh_tun_service_snapshot_async(true).await;
        tun_ready = is_tun_privilege_ready(state);
    }
    let old_rt = state.snapshot_runtime();
    let was_core_running = old_rt.running || state.adapter.has_live_controller().await;
    let live_tun_preserved = was_core_running && old_rt.tun_active_in_core;
    let was_tun_active = is_live_tun_active(state, &old_cfg, &old_rt, was_core_running);
    let next_eff_tun = next_cfg.tun.enabled && (tun_ready || live_tun_preserved);
    let wants_core_running = next_cfg.system_proxy.enabled || next_eff_tun;
    let has_nodes = has_enabled_nodes(state).unwrap_or(false);

    let ack_applied: bool;
    let ack_level: Option<String>;

    if was_core_running {
        if !wants_core_running {
            if was_tun_active && state.adapter.has_live_controller().await {
                let _ = state.adapter.disable_tun_gracefully().await;
            }
            if old_cfg.system_proxy.enabled {
                let _ = clear_system_proxy_if_owned_with_hint(state, true);
            }
            if let Ok(mut guard) = state.config.write() {
                *guard = Arc::new(next_cfg.clone());
            }
            let stop_res = {
                let _lifecycle_guard = state.core_lifecycle_lock.lock().await;
                stop_core_locked(app, state, !next_cfg.tun.enabled, true).await
            };
            if let Err(err) = stop_res {
                if let Ok(mut guard) = state.config.write() {
                    *guard = Arc::clone(&old_cfg);
                }
                let msg = format!("外部配置关闭代理但停止核心失败：{err}");
                state.log_app_event("error", "热重载", &msg);
                let ack = ConfigReloadAck {
                    req_id,
                    applied: false,
                    rejected: true,
                    level: Some("core_stop".to_string()),
                    error: Some(msg),
                    completed_at_ms: current_unix_ms(),
                    preaccel_selector_synced: None,
                    preaccel_live_relay: None,
                };
                persist_ack(&ack);
                return Ok(ack);
            }
            state.bump_config_generation();
            ack_applied = true;
            ack_level = Some("core_stopped".to_string());
        } else {
            let mut pre_suspended_global_preaccel = false;
            if allow_l3_restart {
                if !was_tun_active && next_eff_tun {
                    if let Some(conflict) = check_third_party_tun_conflict_for_cfg(state, &next_cfg)
                    {
                        let msg = format_third_party_tun_conflict_message(&conflict);
                        state.set_third_party_tun_conflict(Some(msg.clone()));
                        state.log_app_event("warning", "热重载", &msg);
                        crate::commands::emit_runtime_snapshot(app, state);
                        let ack = ConfigReloadAck {
                            req_id,
                            applied: false,
                            rejected: true,
                            level: Some("l3_core_restart".to_string()),
                            error: Some(msg),
                            completed_at_ms: current_unix_ms(),
                            preaccel_selector_synced: None,
                            preaccel_live_relay: None,
                        };
                        persist_ack(&ack);
                        return Ok(ack);
                    }
                    // Suspend standalone WinDivert 443 tunnel BEFORE L3 core restart brings up TUN
                    // so WinDivert and Wintun never run concurrently for even a transient window.
                    if state.global_preaccel.status().running {
                        let active_relays: Vec<String> = load_enabled_preaccel_relays(state)
                            .unwrap_or_default()
                            .into_iter()
                            .map(|r| r.name)
                            .collect();
                        let _ = state.global_preaccel.suspend_for_tun(active_relays).await;
                        pre_suspended_global_preaccel = true;
                    }
                } else if was_tun_active
                    && !next_eff_tun
                    && state.adapter.has_live_controller().await
                {
                    // Gracefully release Wintun virtual NIC & OS routes BEFORE L3 restart disables TUN.
                    let _ = state.adapter.disable_tun_gracefully().await;
                }
            }

            let old_eff_im =
                catcloud_core::core_adapter::is_effective_domestic_im_tun_bypass_enabled(&old_cfg);
            let next_eff_im =
                catcloud_core::core_adapter::is_effective_domestic_im_tun_bypass_enabled(&next_cfg);
            let should_refresh_im_snapshot = allow_l3_restart
                && ((!was_tun_active && next_eff_tun)
                    || (old_eff_im != next_eff_im)
                    || (old_cfg.dns.fake_ip_range.trim() != next_cfg.dns.fake_ip_range.trim()));
            if should_refresh_im_snapshot && next_eff_tun && next_eff_im {
                prewarm_domestic_im_bypass_cache_if_needed(state, &next_cfg).await;
            }

            let reload_outcome = trigger_reload_if_running_with_relay_route_refresh(
                app,
                state,
                force_reload,
                allow_l3_restart,
                true,
                should_refresh_im_snapshot,
                allow_l3_restart,
                Some(&next_cfg),
            )
            .await;
            match reload_outcome {
                Some(outcome) if outcome.rejected => {
                    if pre_suspended_global_preaccel && !state.shutting_down.load(Ordering::SeqCst)
                    {
                        if can_auto_start_standalone_windivert_for_state(state, &old_cfg)
                            && !enabled_relay_ids.is_empty()
                        {
                            if let Err(err) = start_global_preaccel_engine(state, &old_cfg).await {
                                state.log_app_event(
                                    "warning",
                                    "国内提速",
                                    &format!(
                                        "磁盘热重载开启虚拟网卡被拒绝后恢复独立底层国内提速失败：{err}"
                                    ),
                                );
                            }
                        } else if state.global_preaccel.status().mode == "suspended_for_tun" {
                            let _ = state.global_preaccel.stop().await;
                        }
                    }
                    let detail = if outcome.level == ReloadLevel::L3CoreRestart && !allow_l3_restart {
                        "检测到端口、虚拟网卡或内核等需重启项变更；为保护现役长连接已默认拒绝外部 L3 重启，原运行配置未受影响".to_string()
                    } else {
                        outcome
                            .error
                            .as_deref()
                            .map(format_mihomo_error_for_user)
                            .unwrap_or_else(|| "磁盘配置预检未通过，已保留原运行配置".to_string())
                    };
                    state.log_app_event("warning", "热重载", &detail);
                    let ack = ConfigReloadAck {
                        req_id,
                        applied: false,
                        rejected: true,
                        level: Some(outcome.level.as_str().to_string()),
                        error: Some(detail),
                        completed_at_ms: current_unix_ms(),
                        preaccel_selector_synced: None,
                        preaccel_live_relay: None,
                    };
                    persist_ack(&ack);
                    return Ok(ack);
                }
                other => {
                    if let Ok(mut guard) = state.config.write() {
                        *guard = Arc::new(next_cfg.clone());
                    }
                    state.bump_config_generation();
                    if old_cfg.log_level != next_cfg.log_level {
                        let cur_rt = state.snapshot_runtime();
                        if cur_rt.running {
                            let cur_secret = state.adapter.controller_secret().await;
                            state.attach_streams(
                                &cur_rt.controller_host,
                                cur_rt.controller_port,
                                &cur_secret,
                                next_cfg.log_level.clone(),
                            );
                        }
                    }
                    let sys_proxy_changed = old_cfg.system_proxy.enabled
                        != next_cfg.system_proxy.enabled
                        || (next_cfg.system_proxy.enabled
                            && (old_cfg.system_proxy != next_cfg.system_proxy
                                || old_cfg.mixed_port != next_cfg.mixed_port));
                    if sys_proxy_changed {
                        if next_cfg.system_proxy.enabled {
                            let effective_port = {
                                let rt = state.snapshot_runtime();
                                if rt.running {
                                    rt.mixed_port
                                } else {
                                    next_cfg.mixed_port
                                }
                            };
                            if let Err(err) =
                                apply_system_proxy_if_still_enabled(state, effective_port)
                            {
                                state.log_app_event(
                                    "warning",
                                    "热重载",
                                    &format!("外部热重载同步操作系统代理失败：{err}"),
                                );
                            }
                        } else if let Err(err) = clear_system_proxy_if_owned_with_hint(
                            state,
                            old_cfg.system_proxy.enabled,
                        ) {
                            state.log_app_event(
                                "warning",
                                "热重载",
                                &format!("外部热重载清除操作系统代理失败：{err}"),
                            );
                        }
                    }

                    let rt_now = state.snapshot_runtime();
                    let now_core_running =
                        rt_now.running || state.adapter.has_live_controller().await;
                    let now_tun_active =
                        is_live_tun_active(state, &next_cfg, &rt_now, now_core_running);
                    if pre_suspended_global_preaccel && now_tun_active && next_cfg.preaccel.enabled
                    {
                        state.log_app_event(
                            "info",
                            "国内提速",
                            "磁盘热重载已启用虚拟网卡接管全机流量，重启前已暂挂独立底层 443 隧道以避免双跑 443，改由主核心统一提供国内提速",
                        );
                    }
                    coordinate_global_preaccel_on_tun_transition(
                        app,
                        state,
                        &next_cfg,
                        was_tun_active,
                        now_tun_active,
                        "磁盘热重载",
                    )
                    .await;

                    ack_applied = true;
                    ack_level = Some(match other {
                        Some(o) if o.skipped_unchanged => "unchanged".to_string(),
                        Some(o) => o.level.as_str().to_string(),
                        None => "state_synced".to_string(),
                    });
                }
            }
        }
    } else {
        if let Ok(mut guard) = state.config.write() {
            *guard = Arc::new(next_cfg.clone());
        }
        if wants_core_running && has_nodes {
            if let Err(err) = start_core_internal(app, state).await {
                if let Ok(mut guard) = state.config.write() {
                    *guard = Arc::clone(&old_cfg);
                }
                sync_app_side_effects(app, state, &old_cfg);
                let msg = format!("外部配置开启代理但启动核心失败：{err}");
                state.log_app_event("error", "热重载", &msg);
                let ack = ConfigReloadAck {
                    req_id,
                    applied: false,
                    rejected: true,
                    level: Some("core_start".to_string()),
                    error: Some(msg),
                    completed_at_ms: current_unix_ms(),
                    preaccel_selector_synced: None,
                    preaccel_live_relay: None,
                };
                persist_ack(&ack);
                return Ok(ack);
            }
            state.bump_config_generation();
            ack_applied = true;
            ack_level = Some("core_started".to_string());
        } else {
            if old_cfg.system_proxy.enabled && !next_cfg.system_proxy.enabled {
                let _ = clear_system_proxy_if_owned_with_hint(state, true);
            }
            state.bump_config_generation();
            ack_applied = true;
            ack_level = Some("state_synced".to_string());
        }
    }

    // Clear power-off takeover memory ONLY after a committed hot-reload explicitly disables TUN.
    if ack_applied && old_cfg.tun.enabled && !next_cfg.tun.enabled {
        state.clear_power_off_takeover_memory();
    }

    // Synchronize standalone domestic pre-acceleration 443 tunnel (never spawning WinDivert at 0 relays).
    let final_cfg = state.snapshot_config();
    let final_rt = state.snapshot_runtime();
    let now_core_running = final_rt.running || state.adapter.has_live_controller().await;
    let mut preaccel_selector_synced: Option<bool> = None;
    let mut preaccel_live_relay: Option<String> = None;
    let mut preaccel_selector_error: Option<String> = None;
    // When an external CLI/config reload changes domestic pre-acceleration routing intent OR
    // carries an explicit `reset_preaccel_selector` intent (e.g. `catcloud preaccel select A`
    // even when A was already top-priority and `runtime.yaml` SHA-256 was unchanged), clear any
    // lingering runtime `preaccel_guard` single-relay pin and align `PREACCEL_SELECT_GROUP_NAME`
    // to match the committed configuration, syncing `chain_runtime` and honoring manual intent
    // without triggering an immediate anti-user DB recheck back to the old backup.
    if ack_applied
        && should_reconcile_preaccel_selector_after_external_reload(
            &old_cfg,
            &final_cfg,
            reset_preaccel_selector,
        )
    {
        if let Some(prev_id) = old_cfg.preaccel.active_relay_id.as_deref() {
            state.reset_relay_low_down_streak(prev_id);
            state.reset_preaccel_high_priority_healthy_streak(prev_id);
        }
        if let Some(next_id) = final_cfg.preaccel.active_relay_id.as_deref() {
            state.reset_relay_low_down_streak(next_id);
            state.reset_preaccel_high_priority_healthy_streak(next_id);
        }
        state.set_preaccel_active_relay_is_auto_failover(false);
        state.clear_preaccel_smooth_return_grace();
        state.record_preaccel_auto_switch_at();
        state.request_preaccel_guard_clear_pin();
        if reset_preaccel_selector {
            // Bump manual selection epoch so both queued and in-flight pre-selection DB health
            // rechecks can never bounce explicit user selection back to an old backup.
            state.bump_preaccel_manual_selection_epoch();
        }

        if now_core_running {
            let mut enabled_relays = load_enabled_preaccel_relays(state).unwrap_or_default();
            enabled_relays.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
            let id_to_proxy_name =
                crate::commands::build_compiled_preaccel_relay_id_to_name(&enabled_relays);
            if let Some(next_id) = final_cfg.preaccel.active_relay_id.as_deref()
                && let Some(next_proxy_name) = id_to_proxy_name.get(next_id)
            {
                // Clear stale cached blackhole sample for the newly selected target relay only
                // (preserving valid fault samples for all other relays).
                state
                    .chain_runtime
                    .clear_relay_blackhole_sample(next_proxy_name);
            }
            let expected_target = resolve_expected_preaccel_select_target(
                &final_cfg,
                &id_to_proxy_name,
            );
            match state
                .adapter
                .select_group_proxy(
                    catcloud_core::core_adapter::PREACCEL_SELECT_GROUP_NAME,
                    &expected_target,
                )
                .await
            {
                Ok(()) => {
                    state.bump_route_selection();
                    match state
                        .adapter
                        .get_group_selected_proxy(
                            catcloud_core::core_adapter::PREACCEL_SELECT_GROUP_NAME,
                        )
                        .await
                    {
                        Ok(Some(raw_outer)) => {
                            let outer_actual = raw_outer.trim().to_string();
                            let select_matched = outer_actual == expected_target;
                            preaccel_selector_synced = Some(select_matched);
                            if !select_matched {
                                let detail = format!(
                                    "外部热重载写入外层预加速选择器「{expected_target}」后回读不一致（实际：{outer_actual}）"
                                );
                                state.log_app_event("warning", "国内提速", &detail);
                                preaccel_selector_error = Some(detail);
                            }
                            // Strictly follow the ACTUAL outer readback (never trust expected_target
                            // to read inner Fallback when outer actually points elsewhere).
                            if outer_actual == catcloud_core::core_adapter::PREACCEL_FALLBACK_GROUP_NAME {
                                match state
                                    .adapter
                                    .get_group_selected_proxy(
                                        catcloud_core::core_adapter::PREACCEL_FALLBACK_GROUP_NAME,
                                    )
                                    .await
                                {
                                    Ok(Some(fb_now)) => {
                                        let fb_trim = fb_now.trim().to_string();
                                        if fb_trim.is_empty() {
                                            preaccel_selector_synced = Some(false);
                                            preaccel_selector_error = Some(
                                                "外层已切回预加速自动双活，但内层 Fallback 当前承载为空".to_string(),
                                            );
                                        } else if fb_trim == catcloud_core::preaccel::PREACCEL_LB_GROUP_NAME {
                                            state.chain_runtime.sync_non_relay_selection(false);
                                            preaccel_live_relay = Some(fb_trim);
                                        } else if fb_trim.eq_ignore_ascii_case("DIRECT") {
                                            state.chain_runtime.sync_non_relay_selection(true);
                                            preaccel_live_relay = Some(fb_trim);
                                        } else if fb_trim.eq_ignore_ascii_case("REJECT") {
                                            state.chain_runtime.sync_non_relay_selection(false);
                                            preaccel_live_relay = Some(fb_trim);
                                        } else {
                                            state
                                                .chain_runtime
                                                .sync_active_relay_selection_only(fb_trim.clone(), false);
                                            preaccel_live_relay = Some(fb_trim);
                                        }
                                    }
                                    Ok(None) => {
                                        preaccel_selector_synced = Some(false);
                                        let detail = "外层已指向预加速自动双活，但未能读回内层 Fallback 当前承载".to_string();
                                        state.log_app_event("warning", "国内提速", &detail);
                                        preaccel_selector_error.get_or_insert(detail);
                                    }
                                    Err(err) => {
                                        preaccel_selector_synced = Some(false);
                                        let detail = format!(
                                            "外层已指向预加速自动双活，但读取内层 Fallback 承载失败：{err}"
                                        );
                                        state.log_app_event("warning", "国内提速", &detail);
                                        preaccel_selector_error.get_or_insert(detail);
                                    }
                                }
                            } else if outer_actual.eq_ignore_ascii_case("DIRECT") {
                                state.chain_runtime.sync_non_relay_selection(true);
                                preaccel_live_relay = Some("DIRECT".to_string());
                            } else if outer_actual == catcloud_core::preaccel::PREACCEL_LB_GROUP_NAME {
                                state.chain_runtime.sync_non_relay_selection(false);
                                preaccel_live_relay = Some(outer_actual);
                            } else if outer_actual.eq_ignore_ascii_case("REJECT") {
                                state.chain_runtime.sync_non_relay_selection(false);
                                preaccel_live_relay = Some(outer_actual);
                            } else if !outer_actual.is_empty() {
                                state
                                    .chain_runtime
                                    .sync_active_relay_selection_only(outer_actual.clone(), true);
                                preaccel_live_relay = Some(outer_actual);
                            }
                        }
                        Ok(None) => {
                            preaccel_selector_synced = Some(false);
                            let detail = format!(
                                "外部热重载写入外层预加速选择器「{expected_target}」后未能读回外层状态"
                            );
                            state.log_app_event("warning", "国内提速", &detail);
                            preaccel_selector_error = Some(detail);
                        }
                        Err(err) => {
                            preaccel_selector_synced = Some(false);
                            let detail = format!(
                                "外部热重载写入外层预加速选择器「{expected_target}」后回读失败：{err}"
                            );
                            state.log_app_event("warning", "国内提速", &detail);
                            preaccel_selector_error = Some(detail);
                        }
                    }
                }
                Err(err) => {
                    preaccel_selector_synced = Some(false);
                    let detail = format!(
                        "外部热重载对齐外层国内预加速选择器至「{expected_target}」失败：{err}"
                    );
                    state.log_app_event("warning", "国内提速", &detail);
                    preaccel_selector_error = Some(detail);
                }
            }
            // Only wake an immediate DB health recheck for non-explicit-select reloads (e.g.
            // enabling preaccel via config edit). Explicit `catcloud preaccel select` must NOT
            // immediately trigger `preaccel_guard` against stale `0.0/0.0` DB metrics that would
            // bounce the user's manual selection right back onto the old backup within seconds.
            if !reset_preaccel_selector {
                state.request_preaccel_health_recheck();
            }
        }
    }
    // When a same-session L2 hot-reload switches the effective primary outbound route (Single <-> Group,
    // Single A -> Single B, or Group A -> Group B), drain ONLY the departed route's lingering
    // connections (scoped to the exact previous proxy name when staying inside `单节点直选` so fresh
    // connections on the new node are NEVER disturbed), with planned-close storm suppression and a
    // bounded timeout so CLI reload ACKs never stall.
    if was_core_running
        && ack_applied
        && now_core_running
        && ack_level.as_deref() == Some("l2_hot_reload")
    {
        let (_, new_topology) = state.routing_snapshot();
        let next_main_route = state
            .storage
            .lock()
            .ok()
            .and_then(|db| snapshot_prev_main_route(&final_cfg, &db, &new_topology));
        if let Some((old_group, old_node)) = resolve_external_reload_close_spec(
            prev_main_route.as_ref(),
            next_main_route.as_ref(),
        ) {
            state.suppress_planned_closes();
            match tokio::time::timeout(
                Duration::from_millis(1800),
                state.adapter.close_connections_for_group_or_node(
                    Some(old_group.as_str()),
                    old_node.as_deref(),
                ),
            )
            .await
            {
                Ok(Ok(closed)) if closed > 0 => {
                    state.log_app_event(
                        "info",
                        "热重载",
                        &format!(
                            "外部热重载已切换主路由，已清理原路由「{old_group}」残留旧连接 {closed} 条"
                        ),
                    );
                }
                Ok(Ok(_)) => {}
                Ok(Err(err)) => {
                    state.log_app_event(
                        "warning",
                        "热重载",
                        &format!("外部热重载后清理原路由「{old_group}」旧连接失败：{err}"),
                    );
                }
                Err(_) => {
                    state.log_app_event(
                        "warning",
                        "热重载",
                        &format!(
                            "外部热重载后清理原路由「{old_group}」旧连接超时（1.8s），已先返回热切确认"
                        ),
                    );
                }
            }
        }
    }
    let now_tun_active = is_live_tun_active(state, &final_cfg, &final_rt, now_core_running);
    if !final_cfg.preaccel.wants_standalone_windivert() || enabled_relay_ids.is_empty() {
        if state.global_preaccel.status().running
            || state.global_preaccel.status().mode == "suspended_for_tun"
        {
            let _ = state.global_preaccel.stop().await;
        }
    } else if !now_tun_active {
        if state.global_preaccel.status().running {
            sync_running_global_preaccel_if_active(state, &final_cfg).await;
        } else if can_auto_start_standalone_windivert_for_state(state, &final_cfg) {
            if let Err(err) = start_global_preaccel_engine(state, &final_cfg).await {
                state.log_app_event(
                    "warning",
                    "国内提速",
                    &format!("磁盘热重载后拉起独立底层国内提速失败：{err}"),
                );
            }
        } else if state.global_preaccel.status().mode == "suspended_for_tun" {
            let _ = state.global_preaccel.clear_suspended_for_tun().await;
        }
    }

    prune_node_health_pool_from_db(state);
    let reloaded_groups = state
        .storage
        .lock()
        .ok()
        .and_then(|db| db.list_multi_groups().ok());
    if let Some(groups) = reloaded_groups {
        state.reconcile_group_selection_origins_after_external_reload(&groups);
    }
    sync_autostart_if_changed(&old_cfg, &final_cfg);
    sync_app_side_effects(app, state, &final_cfg);
    emit_config_updated(app, &final_cfg);
    emit_groups_updated(app);
    emit_relays_updated(app);
    emit_nodes_updated(app);
    if ack_level.as_deref() == Some("unchanged") {
        state.log_app_event(
            "info",
            "热重载",
            "已接收外部配置同步通知（运行配置无变化，已跳过核心重载并同步界面）",
        );
    } else {
        state.log_app_event(
            "info",
            "热重载",
            &format!(
                "已接收外部动态配置热切并同步界面（级别：{}）",
                ack_level.as_deref().unwrap_or("synced")
            ),
        );
    }

    let ack = ConfigReloadAck {
        req_id,
        applied: ack_applied,
        rejected: false,
        level: ack_level,
        error: preaccel_selector_error,
        completed_at_ms: current_unix_ms(),
        preaccel_selector_synced,
        preaccel_live_relay,
    };
    persist_ack(&ack);
    Ok(ack)
}

/// Return `true` when an external disk/CLI hot reload should reconcile `PREACCEL_SELECT_GROUP_NAME`
/// (either because preaccel config intent changed or because the caller passed an explicit
/// `reset_preaccel_selector` flag such as `catcloud preaccel select <already-top-relay>`).
pub(in crate::commands) fn should_reconcile_preaccel_selector_after_external_reload(
    old_cfg: &AppConfig,
    next_cfg: &AppConfig,
    explicit_reset_request: bool,
) -> bool {
    next_cfg.preaccel.enabled
        && (explicit_reset_request
            || should_reset_preaccel_selector_after_external_reload(old_cfg, next_cfg))
}

/// Compute the expected outer `PREACCEL_SELECT_GROUP_NAME` target matching `generator.rs`:
/// - When `!auto_failover` and `active_relay_id` resolves to an enabled relay proxy name, pin that
///   concrete proxy name on the outer selector;
/// - Otherwise (auto-failover Fallback or LoadBalance), target `PREACCEL_FALLBACK_GROUP_NAME`.
pub(in crate::commands) fn resolve_expected_preaccel_select_target(
    cfg: &AppConfig,
    id_to_proxy_name: &std::collections::HashMap<String, String>,
) -> String {
    if !cfg.preaccel.auto_failover {
        if let Some(name) = cfg
            .preaccel
            .active_relay_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|id| id_to_proxy_name.get(id))
        {
            return name.clone();
        }
    }
    catcloud_core::core_adapter::PREACCEL_FALLBACK_GROUP_NAME.to_string()
}

/// Return `true` when an external disk/CLI hot reload changed domestic pre-acceleration routing
/// intent (`active_relay_id`, `dispatch_strategy`, `auto_failover`, or newly enabled preaccel)
/// while pre-acceleration is enabled, so the outer selector resets from any stale guard pin back
/// to `PREACCEL_FALLBACK_GROUP_NAME`.
pub(in crate::commands) fn should_reset_preaccel_selector_after_external_reload(
    old_cfg: &AppConfig,
    next_cfg: &AppConfig,
) -> bool {
    if !next_cfg.preaccel.enabled {
        return false;
    }
    let old_active = old_cfg
        .preaccel
        .active_relay_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let next_active = next_cfg
        .preaccel
        .active_relay_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    !old_cfg.preaccel.enabled
        || old_active != next_active
        || old_cfg.preaccel.dispatch_strategy != next_cfg.preaccel.dispatch_strategy
        || old_cfg.preaccel.auto_failover != next_cfg.preaccel.auto_failover
}

pub(in crate::commands) fn resolve_external_reload_close_spec(
    prev: Option<&PrevMainRouteSnapshot>,
    next: Option<&PrevMainRouteSnapshot>,
) -> Option<(String, Option<String>)> {
    let prev = prev?;
    let next = next?;
    let spec = resolve_prev_main_route_close_spec(
        prev,
        next.route_mode,
        &next.group_name,
        next.active_node_id.as_deref(),
    )?;
    // Safety guard: when staying on `SINGLE_NODE_GROUP_NAME` (Single A -> Single B), NEVER sweep
    // with `node_filter = None` OR when the new node B reuses the exact same compiled proxy name as
    // A (e.g. cross-subscription duplicate display name after deleting A's subscription), which
    // could close newly established connections on B.
    if prev.route_mode == RouteTargetMode::Single
        && next.route_mode == RouteTargetMode::Single
        && spec.0 == SINGLE_NODE_GROUP_NAME
        && (spec.1.is_none()
            || (prev.active_proxy_name.is_some()
                && prev.active_proxy_name == next.active_proxy_name))
    {
        return None;
    }
    Some(spec)
}

#[cfg(test)]
mod external_reload_single_cleanup_tests {
    use super::*;

    fn mk_single(id: &str, proxy_name: Option<&str>) -> PrevMainRouteSnapshot {
        PrevMainRouteSnapshot {
            route_mode: RouteTargetMode::Single,
            group_name: SINGLE_NODE_GROUP_NAME.to_string(),
            independent_routing: false,
            active_node_id: Some(id.to_string()),
            active_proxy_name: proxy_name.map(str::to_string),
        }
    }

    fn mk_group(name: &str, active_id: &str, proxy_name: &str) -> PrevMainRouteSnapshot {
        PrevMainRouteSnapshot {
            route_mode: RouteTargetMode::Group,
            group_name: name.to_string(),
            independent_routing: false,
            active_node_id: Some(active_id.to_string()),
            active_proxy_name: Some(proxy_name.to_string()),
        }
    }

    #[test]
    fn closes_departed_route_accurately_without_sweeping_new_single_node_connections() {
        let single_a = mk_single("node-jp", Some("JP-01"));
        let single_a_no_name = mk_single("node-jp", None);
        let single_b = mk_single("node-tw", Some("TW-01"));
        let group_tw = mk_group("台湾多选组", "node-tw", "TW-01");
        let group_same_exit = mk_group("台湾多选组", "node-jp", "JP-01");
        let group_jp = mk_group("日本备用组", "node-jp2", "JP-02");

        // Single A -> Group (different exit): drains old SINGLE_NODE_GROUP_NAME.
        assert_eq!(
            resolve_external_reload_close_spec(Some(&single_a), Some(&group_tw)),
            Some((SINGLE_NODE_GROUP_NAME.to_string(), None))
        );
        // Single A -> Single B: strictly narrows close to old proxy name "JP-01" (never None).
        assert_eq!(
            resolve_external_reload_close_spec(Some(&single_a), Some(&single_b)),
            Some((SINGLE_NODE_GROUP_NAME.to_string(), Some("JP-01".to_string())))
        );
        // Single A (unknown proxy name) -> Single B: refuses wildcard sweep that could hit B.
        assert_eq!(
            resolve_external_reload_close_spec(Some(&single_a_no_name), Some(&single_b)),
            None
        );
        // Cross-subscription Single A -> Single B reusing identical compiled proxy name "JP-01":
        // refuses name-based close so newly opened connections on B are never interrupted.
        let single_b_same_name = mk_single("node-jp-other-sub", Some("JP-01"));
        assert_eq!(
            resolve_external_reload_close_spec(Some(&single_a), Some(&single_b_same_name)),
            None
        );
        // Same exit node (Single A -> Single A or Single A -> Group with same exit A): no close.
        assert_eq!(
            resolve_external_reload_close_spec(Some(&single_a), Some(&single_a)),
            None
        );
        assert_eq!(
            resolve_external_reload_close_spec(Some(&single_a), Some(&group_same_exit)),
            None
        );
        // Symmetric Group -> Single & Group A -> Group B transitions.
        assert_eq!(
            resolve_external_reload_close_spec(Some(&group_tw), Some(&single_a)),
            Some(("台湾多选组".to_string(), None))
        );
        assert_eq!(
            resolve_external_reload_close_spec(Some(&group_tw), Some(&group_jp)),
            Some(("台湾多选组".to_string(), None))
        );
    }

    #[test]
    fn external_reload_detects_preaccel_routing_intent_changes() {
        let mut old_cfg = AppConfig::default();
        old_cfg.preaccel.enabled = true;
        old_cfg.preaccel.auto_failover = true;
        old_cfg.preaccel.active_relay_id = Some("relay-hz".to_string());

        let unchanged = old_cfg.clone();
        assert!(!should_reset_preaccel_selector_after_external_reload(
            &old_cfg, &unchanged
        ));

        let mut selected_other = old_cfg.clone();
        selected_other.preaccel.active_relay_id = Some("relay-sh".to_string());
        assert!(should_reset_preaccel_selector_after_external_reload(
            &old_cfg,
            &selected_other
        ));

        let mut switched_strategy = old_cfg.clone();
        switched_strategy.preaccel.dispatch_strategy =
            catcloud_core::models::PreAccelDispatchStrategy::LoadBalance;
        assert!(should_reset_preaccel_selector_after_external_reload(
            &old_cfg,
            &switched_strategy
        ));

        let mut disabled = selected_other.clone();
        disabled.preaccel.enabled = false;
        assert!(!should_reset_preaccel_selector_after_external_reload(
            &old_cfg, &disabled
        ));

        let mut reenabled = disabled.clone();
        reenabled.preaccel.enabled = true;
        assert!(should_reset_preaccel_selector_after_external_reload(
            &disabled, &reenabled
        ));

        // Explicit CLI `preaccel select` on an already-top relay MUST reconcile even when
        // `old_cfg == unchanged`, while ordinary unrelated reloads stay untouched.
        assert!(!should_reconcile_preaccel_selector_after_external_reload(
            &old_cfg, &unchanged, false
        ));
        assert!(should_reconcile_preaccel_selector_after_external_reload(
            &old_cfg, &unchanged, true
        ));
        assert!(!should_reconcile_preaccel_selector_after_external_reload(
            &old_cfg, &disabled, true
        ));

        // Expected outer selector target respects `!auto_failover` concrete relay vs fallback.
        let mut map = std::collections::HashMap::new();
        map.insert("relay-sh".to_string(), "Relay-SH-443".to_string());
        let mut pinned_manual = old_cfg.clone();
        pinned_manual.preaccel.auto_failover = false;
        pinned_manual.preaccel.active_relay_id = Some("relay-sh".to_string());
        assert_eq!(
            resolve_expected_preaccel_select_target(&pinned_manual, &map),
            "Relay-SH-443"
        );
        assert_eq!(
            resolve_expected_preaccel_select_target(&selected_other, &map),
            catcloud_core::core_adapter::PREACCEL_FALLBACK_GROUP_NAME
        );
    }
}

