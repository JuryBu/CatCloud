use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use catcloud_core::CatError;
use catcloud_core::config;
#[cfg(test)]
use catcloud_core::core_adapter::ActiveConnection;
use catcloud_core::core_adapter::MihomoAdapter;
use catcloud_core::core_adapter::config_compiler::CompiledDialerBinding;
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
    is_affinity_group_degraded_direct_chain, is_preaccel_degraded_direct_chain,
    is_preaccel_dialer_target, is_relay_degraded_in_pool, is_relay_hard_degraded_in_pool,
    is_relay_high_latency_degraded, is_relay_throughput_collapsed,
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
                            "智能识别节点入口归属完成：更新 {updated_rows} 个节点（国内入口主机 {cn_hosts} 个［仅原生 :443 自动跳过，非 :443 高位端口保留 443 提速］、海外直连主机 {overseas_hosts} 个已纳管提速）"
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


/// Preserve persisted `last_speed_ref_node` and speed metrics ONLY when editing a relay whose full
/// 7-column dial identity (`protocol`, `server`, `port`, `password`, `sni`, `skip_cert_verify`,
/// `supports_ipv6`) did not change and whose cached speed metrics are still present.
pub(in crate::commands) fn preserve_relay_speed_ref_on_edit(
    relay: &mut PreAccelRelay,
    prev: Option<&PreAccelRelay>,
) {
    let Some(old_relay) = prev else {
        return;
    };
    let dial_identity_unchanged =
        catcloud_core::storage::PreAccelRelayDialIdentity::from_relay(old_relay)
            == catcloud_core::storage::PreAccelRelayDialIdentity::from_relay(relay);
    let has_speed_metrics = relay.last_up_mbps.is_some()
        || relay.last_down_mbps.is_some()
        || relay.last_mbps.is_some();
    let incoming_ref_empty = relay
        .last_speed_ref_node
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_none();
    if !dial_identity_unchanged {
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
    if dial_identity_unchanged {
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
    let (
        prev_relay,
        prev_compiled_name,
        written_relay,
        prev_affinities,
        written_priorities,
        pre_commit_disk_cfg,
        auto_disabled_preaccel,
        written_rev,
        written_preaccel_bytes,
    ) = {
        let _cfg_lock = catcloud_core::process_guard::acquire_config_write_lock(
            &state.paths.root_data_dir,
            Duration::from_secs(3),
        )
        .map_err(|e| e.to_string())?;
        let mut latest_disk_cfg = if state.paths.config_path.is_file() {
            config::load_or_default(&state.paths).map_err(|e| e.to_string())?
        } else {
            state.clone_config()
        };
        let pre_commit_disk_cfg = Arc::new(latest_disk_cfg.clone());
        let (
            prev_relay,
            prev_compiled_name,
            written_relay,
            prev_affinities,
            written_priorities,
            enabled_relay_ids,
        ) = {
            let db = state.storage.lock().map_err(|e| e.to_string())?;
            let prev = db
                .get_preaccel_relay(&relay.id)
                .map_err(|e| e.to_string())?;
            let prev_compiled_name = db
                .list_preaccel_relays(true)
                .ok()
                .and_then(|mut rels| {
                    rels.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
                    build_compiled_preaccel_relay_id_to_name(&rels)
                        .get(&relay.id)
                        .cloned()
                });
            let dial_identity_changed = prev.as_ref().is_some_and(|old| {
                catcloud_core::storage::PreAccelRelayDialIdentity::from_relay(old)
                    != catcloud_core::storage::PreAccelRelayDialIdentity::from_relay(&relay)
            });
            preserve_relay_speed_ref_on_edit(&mut relay, prev.as_ref());
            db.upsert_preaccel_relay(&relay).map_err(|e| e.to_string())?;
            // Linearize streak reset + row metric version + health publish epoch inside the
            // FIRST `storage.lock()` (strict lock order `storage -> relay_low_down_streaks`) so
            // no in-flight background batch can slip in between DB upsert and reload completion.
            state.reset_relay_low_down_streak(&relay.id);
            state.bump_relay_health_row_version(&relay.id, true, true);
            let written_relay = db
                .get_preaccel_relay(&relay.id)
                .map_err(|e| e.to_string())?;
            let prev_affinities: Vec<HostRelayAffinity> = if dial_identity_changed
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
            let written_priorities = db
                .list_preaccel_relay_priorities()
                .map_err(|e| e.to_string())?;
            let enabled_ids: HashSet<String> = db
                .list_preaccel_relays(true)
                .map_err(|e| e.to_string())?
                .into_iter()
                .map(|r| r.id)
                .collect();
            (
                prev,
                prev_compiled_name,
                written_relay,
                prev_affinities,
                written_priorities,
                enabled_ids,
            )
        };
        let (_cfg_changed, auto_disabled_preaccel) =
            converge_preaccel_after_relay_mutation(&mut latest_disk_cfg, &enabled_relay_ids);
        // Always bump `write_revision` and persist `config.json` even for DB-only edits so
        // reload-rejection rollback can prove cross-process ownership before touching DB rows.
        let written_rev = latest_disk_cfg.preaccel.bump_write_revision();
        let written_preaccel_bytes =
            serde_json::to_vec(&latest_disk_cfg.preaccel).map_err(|e| e.to_string())?;
        if let Err(err) = config::save(&state.paths, &latest_disk_cfg) {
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
                state.reset_relay_low_down_streak(&relay.id);
                state.bump_relay_health_row_version(&relay.id, true, true);
            }
            return Err(err.to_string());
        }
        if let Ok(mut guard) = state.config.write() {
            *guard = Arc::new(latest_disk_cfg);
        }
        (
            prev_relay,
            prev_compiled_name,
            written_relay,
            prev_affinities,
            written_priorities,
            pre_commit_disk_cfg,
            auto_disabled_preaccel,
            written_rev,
            written_preaccel_bytes,
        )
    };
    if let Some(outcome) = trigger_reload_if_running(&app, &state, false).await {
        if outcome.rejected {
            // Conditionally roll back DB row + affinities + `config.json` inside the short write
            // lock ONLY when neither `config.json` revision/bytes NOR DB priorities/row were
            // superseded by a concurrent writer (e.g. CLI `select` or speed test).
            if let Ok(_cfg_lock) = catcloud_core::process_guard::acquire_config_write_lock(
                &state.paths.root_data_dir,
                Duration::from_secs(3),
            ) && state.paths.config_path.is_file()
                && let Ok(mut disk_cfg) = config::load_or_default(&state.paths)
                && let Ok(disk_preaccel) = serde_json::to_vec(&disk_cfg.preaccel)
            {
                let owns_cfg = disk_cfg.preaccel.write_revision == written_rev
                    && disk_preaccel == written_preaccel_bytes;
                if owns_cfg {
                    let db_rolled_back = if let Ok(db) = state.storage.lock() {
                        let cur_prios = db.list_preaccel_relay_priorities().ok();
                        let cur_row = db.get_preaccel_relay(&relay.id);
                        let owns_db = cur_prios.as_deref() == Some(written_priorities.as_slice())
                            && matches!(cur_row, Ok(ref row) if row.as_ref() == written_relay.as_ref());
                        if owns_db {
                            let ok = match prev_relay {
                                Some(ref old_relay) => {
                                    let res = db.upsert_preaccel_relay(old_relay).is_ok();
                                    if res && old_relay.last_speed_ref_node.is_none() {
                                        let _ = db.update_preaccel_speed_metrics_with_ref(
                                            &old_relay.id,
                                            None,
                                            None,
                                            None,
                                            Some(None),
                                        );
                                    }
                                    res
                                }
                                None => db.delete_preaccel_relay(&relay.id).is_ok(),
                            };
                            if ok {
                                for aff in &prev_affinities {
                                    let _ = db.upsert_host_relay_affinity(
                                        &aff.host_key,
                                        &aff.relay_ids,
                                        &aff.tested_relay_hosts,
                                    );
                                }
                                state.reset_relay_low_down_streak(&relay.id);
                                state.bump_relay_health_row_version(&relay.id, true, true);
                            }
                            ok
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    if db_rolled_back {
                        let mut restored_preaccel = pre_commit_disk_cfg.preaccel.clone();
                        restored_preaccel.write_revision = written_rev.wrapping_add(1).max(1);
                        disk_cfg.preaccel = restored_preaccel;
                        if config::save(&state.paths, &disk_cfg).is_ok() {
                            if let Ok(mut guard) = state.config.write() {
                                *guard = Arc::new(disk_cfg);
                            }
                        } else if let Ok(db) = state.storage.lock() {
                            // Compensate DB back to the committed post-image if saving config.json
                            // failed so SQLite and config.json do not diverge.
                            if let Some(ref w_relay) = written_relay {
                                let _ = db.upsert_preaccel_relay(w_relay);
                            }
                            if !prev_affinities.is_empty()
                                && let Some(ref old_relay) = prev_relay
                            {
                                let _ = db.prune_relay_endpoint_from_affinities(
                                    &relay.id,
                                    Some(&old_relay.server),
                                );
                            }
                            state.reset_relay_low_down_streak(&relay.id);
                            state.bump_relay_health_row_version(&relay.id, true, true);
                        }
                    }
                } else if let Ok(mut guard) = state.config.write() {
                    *guard = Arc::new(disk_cfg);
                }
            }
            let live_cfg = state.snapshot_config();
            sync_tray_and_window_side_effects(&app, &state, &live_cfg);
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
    state.clear_preaccel_exit_relay_inhibit_for_relay_id(&relay.id);
    // Clear stale runtime fault samples ONLY for this exact `relay.id`'s previous and new compiled
    // proxy identities — NEVER by bare display name `relay.name`, which would accidentally wipe
    // fault evidence belonging to a different same-named relay!
    if let Some(ref prev_compiled) = prev_compiled_name {
        state
            .chain_runtime
            .clear_relay_blackhole_sample(prev_compiled);
    }
    if let Ok(db) = state.storage.lock() {
        // Reset streak + bump health publish epoch INSIDE `storage.lock()` (strict lock order
        // `storage -> relay_low_down_streaks`) so an in-flight background batch cannot interleave
        // a stale commit between DB upsert and streak tombstone publication.
        state.reset_relay_low_down_streak(&relay.id);
        state.bump_preaccel_health_publish_epoch();
        if let Ok(mut relays_after) = db.list_preaccel_relays(true) {
            relays_after.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
            let compiled_names = build_compiled_preaccel_relay_id_to_name(&relays_after);
            if let Some(compiled) = compiled_names.get(&relay.id) {
                state.chain_runtime.clear_relay_blackhole_sample(compiled);
            }
        }
    } else {
        state.reset_relay_low_down_streak(&relay.id);
        state.bump_preaccel_health_publish_epoch();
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
    let (
        prev_relay,
        prev_affinities,
        written_priorities,
        deleted,
        pre_commit_disk_cfg,
        auto_disabled_preaccel,
        written_rev,
        written_preaccel_bytes,
    ) = {
        let _cfg_lock = catcloud_core::process_guard::acquire_config_write_lock(
            &state.paths.root_data_dir,
            Duration::from_secs(3),
        )
        .map_err(|e| e.to_string())?;
        let mut latest_disk_cfg = if state.paths.config_path.is_file() {
            config::load_or_default(&state.paths).map_err(|e| e.to_string())?
        } else {
            state.clone_config()
        };
        let pre_commit_disk_cfg = Arc::new(latest_disk_cfg.clone());
        let (prev_relay, prev_affinities, written_priorities, deleted, enabled_relay_ids) = {
            let db = state.storage.lock().map_err(|e| e.to_string())?;
            let prev = db
                .get_preaccel_relay(&relay_id)
                .map_err(|e| e.to_string())?;
            let deleted = db
                .delete_preaccel_relay(&relay_id)
                .map_err(|e| e.to_string())?;
            if deleted {
                state.reset_relay_low_down_streak(&relay_id);
                state.bump_relay_health_row_version(&relay_id, true, true);
            }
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
            let written_priorities = db
                .list_preaccel_relay_priorities()
                .map_err(|e| e.to_string())?;
            let enabled_ids: HashSet<String> = db
                .list_preaccel_relays(true)
                .map_err(|e| e.to_string())?
                .into_iter()
                .map(|r| r.id)
                .collect();
            (
                prev,
                prev_affinities,
                written_priorities,
                deleted,
                enabled_ids,
            )
        };
        if !deleted {
            (
                prev_relay,
                prev_affinities,
                written_priorities,
                false,
                pre_commit_disk_cfg,
                false,
                0,
                Vec::new(),
            )
        } else {
            let (_cfg_changed, auto_disabled_preaccel) =
                converge_preaccel_after_relay_mutation(&mut latest_disk_cfg, &enabled_relay_ids);
            // Always bump `write_revision` and persist `config.json` even when the deleted relay
            // wasn't active so reload-rejection rollback can prove cross-process ownership.
            let written_rev = latest_disk_cfg.preaccel.bump_write_revision();
            let written_preaccel_bytes =
                serde_json::to_vec(&latest_disk_cfg.preaccel).map_err(|e| e.to_string())?;
            if let Err(err) = config::save(&state.paths, &latest_disk_cfg) {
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
                    state.reset_relay_low_down_streak(&relay_id);
                    state.bump_relay_health_row_version(&relay_id, true, true);
                }
                return Err(err.to_string());
            }
            if let Ok(mut guard) = state.config.write() {
                *guard = Arc::new(latest_disk_cfg);
            }
            (
                prev_relay,
                prev_affinities,
                written_priorities,
                true,
                pre_commit_disk_cfg,
                auto_disabled_preaccel,
                written_rev,
                written_preaccel_bytes,
            )
        }
    };
    if deleted {
        if let Some(outcome) = trigger_reload_if_running(&app, &state, false).await {
            if outcome.rejected {
                if let Ok(_cfg_lock) = catcloud_core::process_guard::acquire_config_write_lock(
                    &state.paths.root_data_dir,
                    Duration::from_secs(3),
                ) && state.paths.config_path.is_file()
                    && let Ok(mut disk_cfg) = config::load_or_default(&state.paths)
                    && let Ok(disk_preaccel) = serde_json::to_vec(&disk_cfg.preaccel)
                {
                    let owns_cfg = disk_cfg.preaccel.write_revision == written_rev
                        && disk_preaccel == written_preaccel_bytes;
                    if owns_cfg {
                        let db_rolled_back = if let Ok(db) = state.storage.lock() {
                            let cur_prios = db.list_preaccel_relay_priorities().ok();
                            // Fail closed on SQLite read errors: NEVER collapse `Err(_)` into `None`.
                            let cur_row_absent = matches!(db.get_preaccel_relay(&relay_id), Ok(None));
                            let owns_db =
                                cur_prios.as_deref() == Some(written_priorities.as_slice())
                                    && cur_row_absent;
                            if owns_db {
                                let ok = match prev_relay {
                                    Some(ref old_relay) => {
                                        db.upsert_preaccel_relay(old_relay).is_ok()
                                    }
                                    None => true,
                                };
                                if ok {
                                    for aff in &prev_affinities {
                                        let _ = db.upsert_host_relay_affinity(
                                            &aff.host_key,
                                            &aff.relay_ids,
                                            &aff.tested_relay_hosts,
                                        );
                                    }
                                    state.reset_relay_low_down_streak(&relay_id);
                                    state.bump_relay_health_row_version(&relay_id, true, true);
                                }
                                ok
                            } else {
                                false
                            }
                        } else {
                            false
                        };
                        if db_rolled_back {
                            let mut restored_preaccel = pre_commit_disk_cfg.preaccel.clone();
                            restored_preaccel.write_revision = written_rev.wrapping_add(1).max(1);
                            disk_cfg.preaccel = restored_preaccel;
                            if config::save(&state.paths, &disk_cfg).is_ok() {
                                if let Ok(mut guard) = state.config.write() {
                                    *guard = Arc::new(disk_cfg);
                                }
                            } else if let Ok(db) = state.storage.lock() {
                                let _ = db.delete_preaccel_relay(&relay_id);
                                if !prev_affinities.is_empty() {
                                    let _ = db.prune_relay_id_from_affinities(&relay_id);
                                }
                                state.reset_relay_low_down_streak(&relay_id);
                                state.bump_relay_health_row_version(&relay_id, true, true);
                            }
                        }
                    } else if let Ok(mut guard) = state.config.write() {
                        *guard = Arc::new(disk_cfg);
                    }
                }
                let live_cfg = state.snapshot_config();
                sync_tray_and_window_side_effects(&app, &state, &live_cfg);
                let detail = outcome
                    .error
                    .as_deref()
                    .map(format_mihomo_error_for_user)
                    .unwrap_or_else(|| "未知原因".to_string());
                return Err(format!("删除国内中转失败，核心配置重载未通过：{detail}"));
            }
        }
        state.reset_relay_low_down_streak(&relay_id);
        state.clear_preaccel_exit_relay_inhibit_for_relay_id(&relay_id);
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
                if let Ok(_cfg_lock) = catcloud_core::process_guard::acquire_config_write_lock(
                    &state.paths.root_data_dir,
                    Duration::from_secs(3),
                ) {
                    let disk_opt = if state.paths.config_path.is_file() {
                        config::load_or_default(&state.paths).ok()
                    } else {
                        Some(cfg.clone())
                    };
                    if let Some(mut disk_cfg) = disk_opt {
                        disk_cfg.preaccel.sync_unified_enabled(false);
                        disk_cfg.preaccel.bump_write_revision();
                        if config::save(&state.paths, &disk_cfg).is_ok() {
                            if let Ok(mut guard) = state.config.write() {
                                *guard = Arc::new(disk_cfg.clone());
                            }
                            cfg = disk_cfg;
                            sync_tray_and_window_side_effects(app, state, &cfg);
                            emit_config_updated(app, &cfg);
                        }
                    }
                }
            }
            state.log_app_event(
                "warning",
                "国内提速",
                "尝试开启国内提速但尚未添加已启用的国内提速线路，已拒绝开启",
            );
            return Err(NO_ENABLED_RELAY_ERROR.to_string());
        }

        let (pre_commit_disk_cfg, written_rev, written_preaccel_bytes) = {
            let _cfg_lock = catcloud_core::process_guard::acquire_config_write_lock(
                &state.paths.root_data_dir,
                Duration::from_secs(3),
            )
            .map_err(|e| e.to_string())?;
            let mut disk_cfg = if state.paths.config_path.is_file() {
                config::load_or_default(&state.paths).map_err(|e| e.to_string())?
            } else {
                cfg.clone()
            };
            let pre_commit = Arc::new(disk_cfg.clone());
            disk_cfg.preaccel.sync_unified_enabled(true);
            // When user turns ON domestic pre-acceleration while main proxy is OFF ("pure preaccel
            // standalone mode"), automatically re-enable standalone WinDivert so toggling the master
            // switch behaves intuitively even if the user previously turned off standalone WinDivert
            // while running CatCloud's main proxy.
            if !proxy_active && !disk_cfg.preaccel.standalone_windivert_enabled {
                disk_cfg.preaccel.standalone_windivert_enabled = true;
            }
            let rev = disk_cfg.preaccel.bump_write_revision();
            let bytes = serde_json::to_vec(&disk_cfg.preaccel).map_err(|e| e.to_string())?;
            config::save(&state.paths, &disk_cfg).map_err(|e| e.to_string())?;
            if let Ok(mut guard) = state.config.write() {
                *guard = Arc::new(disk_cfg.clone());
            }
            cfg = disk_cfg;
            (pre_commit, rev, bytes)
        };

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
                        // Roll back directly to the in-lock pre-commit disk preimage (never
                        // overwriting with stale pre-lock in-memory flags).
                        let _ = rollback_preaccel_config_if_unmodified(
                            state,
                            &pre_commit_disk_cfg,
                            written_rev,
                            &written_preaccel_bytes,
                        );
                        let rollback = state.snapshot_config();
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
        {
            let _cfg_lock = catcloud_core::process_guard::acquire_config_write_lock(
                &state.paths.root_data_dir,
                Duration::from_secs(3),
            )
            .map_err(|e| e.to_string())?;
            let mut disk_cfg = if state.paths.config_path.is_file() {
                config::load_or_default(&state.paths).map_err(|e| e.to_string())?
            } else {
                cfg.clone()
            };
            disk_cfg.preaccel.sync_unified_enabled(false);
            disk_cfg.preaccel.bump_write_revision();
            config::save(&state.paths, &disk_cfg).map_err(|e| e.to_string())?;
            if let Ok(mut guard) = state.config.write() {
                *guard = Arc::new(disk_cfg.clone());
            }
            cfg = disk_cfg;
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
    let cfg = {
        let _cfg_lock = catcloud_core::process_guard::acquire_config_write_lock(
            &state.paths.root_data_dir,
            Duration::from_secs(3),
        )
        .map_err(|e| format!("获取跨进程配置写锁失败：{e}"))?;
        let mut disk_cfg = if state.paths.config_path.is_file() {
            config::load_or_default(&state.paths).map_err(|e| format!("读取磁盘配置失败：{e}"))?
        } else {
            state.clone_config()
        };
        disk_cfg.preaccel.global_scope = parsed_scope;
        disk_cfg.preaccel.global_target_processes = normalized_processes;
        if let Some(excluded) = normalized_excluded {
            disk_cfg.preaccel.global_excluded_processes = excluded;
        }
        if let Some(standalone_flag) = standalone_windivert_enabled {
            disk_cfg.preaccel.standalone_windivert_enabled = standalone_flag;
        }
        disk_cfg.preaccel.windivert_dir = normalized_dir;
        disk_cfg.preaccel.bump_write_revision();
        config::save(&state.paths, &disk_cfg)
            .map_err(|e| format!("保存底层全局提速设置失败：{e}"))?;
        if let Ok(mut guard) = state.config.write() {
            *guard = Arc::new(disk_cfg.clone());
        }
        disk_cfg
    };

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

/// Minimum age (seconds) prior to `observed_at_utc` required for a recovered per-host affinity
/// group's `DIRECT` fallback connection to qualify for control-plane zombie teardown, preventing
/// TOCTOU/ABA kills of newly established fallback flows.
pub(crate) const CTRL_AFFINITY_DEGRADED_DIRECT_MIN_AGE_SECS: i64 = 2;

/// Fail-closed recovery evidence for a compiled per-host affinity group confirmed to be actively
/// selecting a healthy live concrete relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RecoveredAffinityGroup {
    pub(crate) expected_relay: String,
    pub(crate) observed_at_utc: chrono::DateTime<chrono::Utc>,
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
#[cfg(test)]
pub(crate) fn select_zombie_connection_ids_for_faulty_relays(
    connections: &[ActiveConnection],
    faulty_relay_names: &[String],
    keep_relay_name: Option<&str>,
    healthy_affinity_relays: &HashSet<String>,
) -> Vec<String> {
    let empty_recovered: HashMap<String, RecoveredAffinityGroup> = HashMap::new();
    select_zombie_connection_ids_for_faulty_relays_with_affinity_recovery(
        connections,
        faulty_relay_names,
        keep_relay_name,
        healthy_affinity_relays,
        &empty_recovered,
    )
}

/// Extended variant that also accepts `recovered_affinity_groups`: when `faulty_relay_names`
/// includes [`PREACCEL_DEGRADED_DIRECT_TOKEN`], drains lingering `DIRECT` fallback tunnels ONLY
/// for the exact per-host affinity groups confirmed recovered onto a live healthy relay AND whose
/// RFC3339 `conn.start` timestamp is strictly older than `observed_at_utc - 2s` (fail-closed on
/// missing/malformed timestamps; never bare domestic `DIRECT` and never another unrecovered group).
#[cfg(test)]
pub(crate) fn select_zombie_connection_ids_for_faulty_relays_with_affinity_recovery(
    connections: &[ActiveConnection],
    faulty_relay_names: &[String],
    keep_relay_name: Option<&str>,
    healthy_affinity_relays: &HashSet<String>,
    recovered_affinity_groups: &HashMap<String, RecoveredAffinityGroup>,
) -> Vec<String> {
    select_zombie_connection_ids_with_targets(
        connections,
        faulty_relay_names,
        keep_relay_name,
        healthy_affinity_relays,
        recovered_affinity_groups,
    )
    .into_iter()
    .map(|entry| entry.id)
    .collect()
}

/// Structured per-target settlement result from control-plane zombie draining so callers NEVER
/// conflate controller unavailability, DB read failures, list/close errors, or mid-drain routing
/// version changes with clean empty/settled completion.
#[derive(Debug, Clone, Default)]
pub(crate) struct CtrlDrainOutcome {
    pub(crate) closed: usize,
    pub(crate) settled_concrete_relays: Vec<String>,
    pub(crate) unsettled_concrete_relays: Vec<String>,
    pub(crate) settled_degraded_direct: bool,
    pub(crate) had_direct_error: bool,
}

struct SelectedZombieConnection {
    id: String,
    matched_targets: Vec<String>,
    /// When this connection matched degraded `DIRECT` via a specific recovered per-host affinity
    /// group `G`, carries `Some(G)` so each pass can re-verify
    /// `adapter.get_group_selected_proxy(G) == Some(expected_relay)` right before closing.
    affinity_direct_group: Option<String>,
}

fn select_zombie_connection_ids_with_targets(
    connections: &[catcloud_core::core_adapter::ActiveConnection],
    faulty_relay_names: &[String],
    keep_relay_name: Option<&str>,
    healthy_affinity_relays: &HashSet<String>,
    recovered_affinity_groups: &HashMap<String, RecoveredAffinityGroup>,
) -> Vec<SelectedZombieConnection> {
    let keep = keep_relay_name
        .map(str::trim)
        .filter(|s| !is_preaccel_control_proxy_name(s));
    let mut drain_degraded_direct = false;
    let mut faulty_set: HashSet<&str> = HashSet::new();
    for raw in faulty_relay_names {
        let trimmed = raw.trim();
        if trimmed == PREACCEL_DEGRADED_DIRECT_TOKEN {
            drain_degraded_direct = true;
        } else if !is_preaccel_control_proxy_name(trimmed) && Some(trimmed) != keep {
            faulty_set.insert(trimmed);
        }
    }
    if faulty_set.is_empty() && !drain_degraded_direct {
        return Vec::new();
    }
    let mut ordered_recovered_groups: Vec<(&str, &RecoveredAffinityGroup)> =
        recovered_affinity_groups
            .iter()
            .filter(|(group, _)| group.trim().starts_with(PREACCEL_AFFINITY_GROUP_PREFIX))
            .map(|(group, info)| (group.as_str(), info))
            .collect();
    ordered_recovered_groups.sort_by(|a, b| a.0.cmp(b.0));
    let min_age = chrono::Duration::seconds(CTRL_AFFINITY_DEGRADED_DIRECT_MIN_AGE_SECS);

    let mut seen_ids: HashSet<&str> = HashSet::new();
    let mut results: Vec<SelectedZombieConnection> = Vec::new();
    for conn in connections {
        let id = conn.id.trim();
        if id.is_empty() {
            continue;
        }
        if let Some(keep_name) = keep {
            if conn.chains.iter().any(|c| c.trim() == keep_name) {
                continue;
            }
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
        let mut matched_targets: Vec<String> = Vec::new();
        if !faulty_set.is_empty() {
            for c in &conn.chains {
                let ct = c.trim();
                if faulty_set.contains(ct) && !matched_targets.iter().any(|t| t == ct) {
                    matched_targets.push(ct.to_string());
                }
            }
        }
        let mut affinity_direct_group: Option<String> = None;
        if drain_degraded_direct {
            if is_preaccel_degraded_direct_chain(&conn.chains) {
                matched_targets.push(PREACCEL_DEGRADED_DIRECT_TOKEN.to_string());
            } else if !ordered_recovered_groups.is_empty() {
                // Fail-closed TOCTOU/ABA guard for per-host affinity degraded-DIRECT zombies:
                // require a valid RFC3339 `conn.start` strictly older than `observed_at_utc - 2s`.
                let start_raw = conn.start.trim();
                if !start_raw.is_empty()
                    && let Ok(parsed_start) = chrono::DateTime::parse_from_rfc3339(start_raw)
                {
                    let conn_start_utc = parsed_start.with_timezone(&chrono::Utc);
                    for (group_name, info) in &ordered_recovered_groups {
                        if is_affinity_group_degraded_direct_chain(&conn.chains, group_name)
                            && conn_start_utc < info.observed_at_utc - min_age
                        {
                            affinity_direct_group = Some((*group_name).to_string());
                            matched_targets.push(PREACCEL_DEGRADED_DIRECT_TOKEN.to_string());
                            break;
                        }
                    }
                }
            }
        }
        if !matched_targets.is_empty() && seen_ids.insert(id) {
            results.push(SelectedZombieConnection {
                id: id.to_string(),
                matched_targets,
                affinity_direct_group,
            });
        }
    }
    results
}

async fn close_matching_zombie_connections_once_detailed(
    adapter: &MihomoAdapter,
    effective_faulty: &[String],
    keep: Option<&str>,
    healthy_affinity_relays: &HashSet<String>,
    recovered_affinity_groups: &HashMap<String, RecoveredAffinityGroup>,
    already_closed: &mut HashSet<String>,
) -> (usize, HashSet<String>) {
    let snapshot = match tokio::time::timeout(Duration::from_secs(3), adapter.list_connections())
        .await
    {
        Ok(Ok(snap)) => snap,
        Ok(Err(err)) => {
            tracing::debug!("failed to list Mihomo connections for preaccel zombie drain: {err}");
            return (0, effective_faulty.iter().cloned().collect());
        }
        Err(_) => {
            tracing::debug!("timed out listing Mihomo connections for preaccel zombie drain");
            return (0, effective_faulty.iter().cloned().collect());
        }
    };

    let candidate_entries: Vec<SelectedZombieConnection> =
        select_zombie_connection_ids_with_targets(
            &snapshot.connections,
            effective_faulty,
            keep,
            healthy_affinity_relays,
            recovered_affinity_groups,
        )
        .into_iter()
        .filter(|entry| !already_closed.contains(&entry.id))
        .collect();
    if candidate_entries.is_empty() {
        return (0, HashSet::new());
    }

    // Re-verify every involved recovered affinity group's live selection immediately before
    // tearing down connections (in BOTH Pass 1 and Pass 2) so a group that flapped back to
    // `DIRECT` between passes is immediately skipped without killing fresh fallback connections.
    let mut involved_affinity_groups: Vec<String> = candidate_entries
        .iter()
        .filter_map(|entry| entry.affinity_direct_group.clone())
        .collect();
    involved_affinity_groups.sort();
    involved_affinity_groups.dedup();
    let mut verified_affinity_groups: HashSet<String> = HashSet::new();
    for group_name in &involved_affinity_groups {
        let Some(info) = recovered_affinity_groups.get(group_name) else {
            continue;
        };
        if let Ok(Some(live_selected)) = adapter.get_group_selected_proxy(group_name).await
            && live_selected.trim() == info.expected_relay.trim()
        {
            verified_affinity_groups.insert(group_name.clone());
        }
    }

    let target_entries: Vec<(String, Vec<String>)> = candidate_entries
        .into_iter()
        .filter_map(|entry| {
            if let Some(ref group_name) = entry.affinity_direct_group
                && !verified_affinity_groups.contains(group_name)
            {
                let remaining: Vec<String> = entry
                    .matched_targets
                    .into_iter()
                    .filter(|t| t != PREACCEL_DEGRADED_DIRECT_TOKEN)
                    .collect();
                if remaining.is_empty() {
                    return None;
                }
                return Some((entry.id, remaining));
            }
            Some((entry.id, entry.matched_targets))
        })
        .collect();
    if target_entries.is_empty() {
        return (0, HashSet::new());
    }

    let mut closed = 0usize;
    let mut failed_targets: HashSet<String> = HashSet::new();
    for chunk in target_entries.chunks(8) {
        let mut join_set = tokio::task::JoinSet::new();
        for (id, matched) in chunk {
            let adapter_owned = adapter.clone();
            let conn_id = id.clone();
            let matched_owned = matched.clone();
            join_set.spawn(async move {
                let res = adapter_owned
                    .close_connection_with_timeout(&conn_id, Duration::from_millis(2500))
                    .await;
                (conn_id, matched_owned, res)
            });
        }
        while let Some(joined) = join_set.join_next().await {
            match joined {
                Ok((conn_id, _matched, Ok(()))) => {
                    if already_closed.insert(conn_id) {
                        closed += 1;
                    }
                }
                Ok((conn_id, _matched, Err(CatError::NotFound(_)))) => {
                    already_closed.insert(conn_id);
                }
                Ok((conn_id, matched, Err(err))) => {
                    tracing::debug!(
                        "failed to close zombie preaccel connection `{conn_id}`: {err}"
                    );
                    failed_targets.extend(matched);
                }
                Err(join_err) => {
                    tracing::debug!("zombie preaccel connection close task failed: {join_err}");
                    failed_targets.extend(effective_faulty.iter().cloned());
                }
            }
        }
    }

    (closed, failed_targets)
}

fn build_all_unsettled_ctrl_outcome(effective_faulty: &[String], closed: usize) -> CtrlDrainOutcome {
    let mut unsettled_concrete_relays: Vec<String> = Vec::new();
    let mut had_direct_error = false;
    for target in effective_faulty {
        if target == PREACCEL_DEGRADED_DIRECT_TOKEN {
            had_direct_error = true;
        } else {
            unsettled_concrete_relays.push(target.clone());
        }
    }
    CtrlDrainOutcome {
        closed,
        settled_concrete_relays: Vec::new(),
        unsettled_concrete_relays,
        settled_degraded_direct: false,
        had_direct_error,
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn drain_zombie_connections_detailed_with_adapter_and_shutdown(
    adapter: &MihomoAdapter,
    faulty_relay_names: &[String],
    keep_relay_name: Option<&str>,
    healthy_affinity_relays: &HashSet<String>,
    recovered_affinity_groups: &HashMap<String, RecoveredAffinityGroup>,
    shutting_down: Option<&std::sync::atomic::AtomicBool>,
    version_check: Option<(&AppState, crate::commands::TopologyVersion)>,
) -> (Vec<String>, CtrlDrainOutcome) {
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
    if effective_faulty.is_empty() {
        return (Vec::new(), CtrlDrainOutcome::default());
    }
    let version_invalid = || {
        shutting_down.is_some_and(|flag| flag.load(Ordering::SeqCst))
            || version_check.is_some_and(|(st, ver)| !st.is_routing_version(ver))
    };
    if version_invalid() {
        let out = build_all_unsettled_ctrl_outcome(&effective_faulty, 0);
        return (effective_faulty, out);
    }

    let mut already_closed: HashSet<String> = HashSet::new();
    let (first_pass, mut failed_targets) = close_matching_zombie_connections_once_detailed(
        adapter,
        &effective_faulty,
        keep,
        healthy_affinity_relays,
        recovered_affinity_groups,
        &mut already_closed,
    )
    .await;
    let second_pass = if first_pass > 0 {
        if version_invalid() {
            failed_targets.extend(effective_faulty.iter().cloned());
            0
        } else {
            tokio::time::sleep(Duration::from_millis(80)).await;
            if version_invalid() {
                failed_targets.extend(effective_faulty.iter().cloned());
                0
            } else {
                let (pass2_closed, pass2_failed) = close_matching_zombie_connections_once_detailed(
                    adapter,
                    &effective_faulty,
                    keep,
                    healthy_affinity_relays,
                    recovered_affinity_groups,
                    &mut already_closed,
                )
                .await;
                for target in &effective_faulty {
                    if !pass2_failed.contains(target) {
                        failed_targets.remove(target);
                    }
                }
                failed_targets.extend(pass2_failed);
                pass2_closed
            }
        }
    } else {
        0
    };

    let closed = first_pass + second_pass;
    // End-of-drain version fence: if routing changed or shutdown began during the final close
    // await, NEVER mark any target settled!
    if version_invalid() {
        let out = build_all_unsettled_ctrl_outcome(&effective_faulty, closed);
        return (effective_faulty, out);
    }

    let mut settled_concrete_relays: Vec<String> = Vec::new();
    let mut unsettled_concrete_relays: Vec<String> = Vec::new();
    let mut settled_degraded_direct = false;
    let mut had_direct_error = false;
    for target in &effective_faulty {
        let is_failed = failed_targets.contains(target);
        if target == PREACCEL_DEGRADED_DIRECT_TOKEN {
            if is_failed {
                had_direct_error = true;
            } else {
                settled_degraded_direct = true;
            }
        } else if is_failed {
            unsettled_concrete_relays.push(target.clone());
        } else {
            settled_concrete_relays.push(target.clone());
        }
    }
    let outcome = CtrlDrainOutcome {
        closed,
        settled_concrete_relays,
        unsettled_concrete_relays,
        settled_degraded_direct,
        had_direct_error,
    };
    (effective_faulty, outcome)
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
    if shutting_down.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
        return (Vec::new(), 0);
    }
    let empty_recovered: HashMap<String, RecoveredAffinityGroup> = HashMap::new();
    let (effective_faulty, outcome) = drain_zombie_connections_detailed_with_adapter_and_shutdown(
        adapter,
        faulty_relay_names,
        keep_relay_name,
        healthy_affinity_relays,
        &empty_recovered,
        shutting_down,
        None,
    )
    .await;
    (effective_faulty, outcome.closed)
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

/// Detailed control-plane zombie drainer that fails closed when the controller is unreachable,
/// when either SQLite protection query fails, or when `expected_version` changes before/during
/// connection close awaits, returning exact per-target settled vs unsettled outcomes.
pub(crate) async fn drain_zombie_connections_for_faulty_relays_detailed(
    state: &AppState,
    faulty_relay_names: &[String],
    keep_relay_name: Option<&str>,
    departed_global_egresses: &[&str],
    context_label: &str,
    expected_version: Option<crate::commands::TopologyVersion>,
) -> CtrlDrainOutcome {
    let keep_trimmed = keep_relay_name
        .map(str::trim)
        .filter(|s| !is_preaccel_control_proxy_name(s));
    let mut seen_names: HashSet<String> = HashSet::new();
    let effective_targets: Vec<String> = faulty_relay_names
        .iter()
        .map(|s| s.trim())
        .filter(|s| is_drainable_preaccel_faulty_target(s) && Some(*s) != keep_trimmed)
        .filter(|s| seen_names.insert((*s).to_string()))
        .map(ToString::to_string)
        .collect();
    if effective_targets.is_empty() {
        return CtrlDrainOutcome::default();
    }
    if expected_version.is_some_and(|ver| !state.is_routing_version(ver))
        || !state.adapter.has_live_controller().await
    {
        return build_all_unsettled_ctrl_outcome(&effective_targets, 0);
    }
    // Fail closed if EITHER SQLite protection query fails so healthy per-host affinity chains
    // can NEVER be severed by an empty fallback protection set.
    let Some((mut enabled_relays, affinity_relay_ids)) = state.storage.lock().ok().and_then(|db| {
        let relays = db.list_preaccel_relays(true).ok()?;
        let aff_ids: HashSet<String> = db
            .list_host_relay_affinities()
            .ok()?
            .into_values()
            .flat_map(|aff| aff.relay_ids.into_iter())
            .collect();
        Some((relays, aff_ids))
    }) else {
        tracing::warn!(
            context_label,
            "skipping control-plane preaccel zombie drain because SQLite affinity protection query failed (fail-closed)"
        );
        return build_all_unsettled_ctrl_outcome(&effective_targets, 0);
    };
    enabled_relays.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
    let id_to_name = if !enabled_relays.is_empty() {
        build_compiled_preaccel_relay_id_to_name(&enabled_relays)
    } else {
        HashMap::new()
    };
    let mut ctrl_http_ctx_loaded = false;
    let mut ctrl_http_ctx: Option<CtrlHistoryHttpCtx> = None;
    let healthy_affinity_relays = if !enabled_relays.is_empty() && !affinity_relay_ids.is_empty() {
        let aff_proxy_names: Vec<String> = enabled_relays
            .iter()
            .filter(|r| affinity_relay_ids.contains(r.id.as_str()))
            .filter_map(|r| id_to_name.get(&r.id).cloned())
            .collect();
        let live_faulty_affinity = if aff_proxy_names.is_empty() {
            HashSet::new()
        } else {
            ctrl_http_ctx_loaded = true;
            ctrl_http_ctx = CtrlHistoryHttpCtx::from_live_adapter(&state.adapter).await;
            if let Some(ref ctx) = ctrl_http_ctx {
                query_live_faulty_relay_names_from_history_with_ctx(ctx, &aff_proxy_names).await
            } else {
                HashSet::new()
            }
        };
        collect_healthy_affinity_relay_names_for_ctrl(
            &enabled_relays,
            &affinity_relay_ids,
            &live_faulty_affinity,
        )
    } else {
        HashSet::new()
    };
    let mut recovered_affinity_groups: HashMap<String, RecoveredAffinityGroup> = HashMap::new();
    let wants_degraded_direct = effective_targets
        .iter()
        .any(|t| t == PREACCEL_DEGRADED_DIRECT_TOKEN);
    if wants_degraded_direct && !enabled_relays.is_empty() {
        let (_, topo) = state.routing_snapshot();
        let mut affinity_groups: Vec<String> = topo
            .bindings
            .values()
            .filter_map(|binding| match binding {
                CompiledDialerBinding::AffinityPreAccel(group_name) => {
                    let trimmed = group_name.trim();
                    if trimmed.starts_with(PREACCEL_AFFINITY_GROUP_PREFIX) {
                        Some(trimmed.to_string())
                    } else {
                        None
                    }
                }
                _ => None,
            })
            .collect();
        affinity_groups.sort();
        affinity_groups.dedup();
        if !affinity_groups.is_empty() {
            let relay_by_name: HashMap<&str, &PreAccelRelay> = enabled_relays
                .iter()
                .filter_map(|r| id_to_name.get(&r.id).map(|name| (name.as_str(), r)))
                .collect();
            let mut candidate_group_now: Vec<(String, String)> = Vec::new();
            for group_name in affinity_groups {
                if let Ok(Some(selected)) = state.adapter.get_group_selected_proxy(&group_name).await {
                    let sel = selected.trim();
                    if !is_preaccel_control_proxy_name(sel)
                        && let Some(&relay) = relay_by_name.get(sel)
                        && relay.enabled
                        && !is_relay_throughput_collapsed(relay)
                        && !relay
                            .last_probe_ms
                            .is_some_and(|ms| !ms.is_finite() || ms <= 0.0)
                    {
                        candidate_group_now.push((group_name, sel.to_string()));
                    }
                }
            }
            if !candidate_group_now.is_empty() {
                if !ctrl_http_ctx_loaded {
                    ctrl_http_ctx = CtrlHistoryHttpCtx::from_live_adapter(&state.adapter).await;
                }
                // Independent **fail-closed** health confirmation reusing the already-fetched
                // cached runtime endpoint & `reqwest::Client` (zero duplicate Named Pipe RPC):
                // require HTTP 200 on `/proxies/{sel}` AND fresh non-faulty non-zero history.
                if let Some(ref ctx) = ctrl_http_ctx {
                    let mut live_healthy_cache: HashMap<String, bool> = HashMap::new();
                    for (group_name, sel_relay) in candidate_group_now {
                        let is_healthy = if let Some(&cached) = live_healthy_cache.get(&sel_relay) {
                            cached
                        } else {
                            let ok = ctx
                                .fetch_proxy_json(&sel_relay, true)
                                .await
                                .is_some_and(|body| is_controller_proxy_history_healthy(&body));
                            live_healthy_cache.insert(sel_relay.clone(), ok);
                            ok
                        };
                        if is_healthy {
                            recovered_affinity_groups.insert(
                                group_name,
                                RecoveredAffinityGroup {
                                    expected_relay: sel_relay,
                                    observed_at_utc: chrono::Utc::now(),
                                },
                            );
                        }
                    }
                }
            }
        }
    }
    if expected_version.is_some_and(|ver| !state.is_routing_version(ver)) {
        return build_all_unsettled_ctrl_outcome(&effective_targets, 0);
    }
    let affected: HashSet<String> = effective_targets.iter().cloned().collect();
    state.reset_relay_path_storms_with_departed_list(&affected, departed_global_egresses);
    state.suppress_planned_closes();

    let (effective_faulty, outcome) = drain_zombie_connections_detailed_with_adapter_and_shutdown(
        &state.adapter,
        &effective_targets,
        keep_relay_name,
        &healthy_affinity_relays,
        &recovered_affinity_groups,
        Some(&state.shutting_down),
        expected_version.map(|v| (state, v)),
    )
    .await;
    if outcome.closed > 0 {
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
                    "{context_label}（旧通道：{}），已清理临时降级直连残留隧道 {} 条",
                    labels.join("、"),
                    outcome.closed
                ),
            );
        } else {
            state.log_app_event(
                "warning",
                "国内提速",
                &format!(
                    "{context_label}（旧故障中转：{}），已断开旧故障中转残留连接 {} 条",
                    labels.join("、"),
                    outcome.closed
                ),
            );
        }
    }
    outcome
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
    drain_zombie_connections_for_faulty_relays_detailed(
        state,
        faulty_relay_names,
        keep_relay_name,
        departed_global_egresses,
        context_label,
        None,
    )
    .await
    .closed
}

/// Maximum age (seconds) for a Mihomo `/proxies/{name}` history entry to count as fresh live
/// hard-fault evidence during failover classification (5 minutes).
const PREACCEL_CONTROLLER_HISTORY_MAX_AGE_SECS: i64 = 300;
/// Maximum allowed future clock skew (seconds) for a Mihomo history timestamp.
const PREACCEL_CONTROLLER_HISTORY_MAX_FUTURE_SKEW_SECS: i64 = 60;

/// Inspect a Mihomo `/proxies/{name}` JSON payload and return `true` when its latest recorded
/// health-check history entry carries a valid RFC3339 timestamp within `[-60s, +300s]` of now
/// (rejecting missing, malformed, stale, or far-future timestamps fail-closed) and indicates
/// timeout (`delay == 0`) or severe high latency (`>= 120ms`).
pub(crate) fn is_controller_proxy_history_faulty(proxy_json: &serde_json::Value) -> bool {
    let Some(last_entry) = proxy_json
        .get("history")
        .and_then(serde_json::Value::as_array)
        .and_then(|arr| arr.last())
    else {
        return false;
    };
    let Some(time_str) = last_entry.get("time").and_then(serde_json::Value::as_str) else {
        return false;
    };
    let Ok(ts) = chrono::DateTime::parse_from_rfc3339(time_str.trim()) else {
        return false;
    };
    let age_secs = chrono::Utc::now()
        .signed_duration_since(ts.with_timezone(&chrono::Utc))
        .num_seconds();
    if age_secs > PREACCEL_CONTROLLER_HISTORY_MAX_AGE_SECS
        || age_secs < -PREACCEL_CONTROLLER_HISTORY_MAX_FUTURE_SKEW_SECS
    {
        return false;
    }
    let Some(last_delay) = last_entry
        .get("delay")
        .and_then(serde_json::Value::as_u64)
    else {
        return false;
    };
    last_delay == 0 || last_delay >= PREACCEL_LIVE_FAULTY_DELAY_THRESHOLD_MS
}

/// Inspect a Mihomo `/proxies/{name}` JSON payload **fail-closed** and return `true` ONLY when:
/// - `alive` is NOT explicitly `false`,
/// - `history` has a latest entry with a valid RFC3339 timestamp within `[-60s, +300s]` of
///   `now_utc`, AND
/// - its `delay` is a positive non-faulty latency (`0 < delay < PREACCEL_LIVE_FAULTY_DELAY_THRESHOLD_MS`).
///
/// Missing/empty `history`, malformed/stale/future timestamps, `delay == 0` (dead/timeout), or
/// `delay >= 120ms` all return `false` fail-closed.
pub(crate) fn is_controller_proxy_history_healthy_at(
    proxy_json: &serde_json::Value,
    now_utc: chrono::DateTime<chrono::Utc>,
) -> bool {
    if proxy_json
        .get("alive")
        .and_then(serde_json::Value::as_bool)
        == Some(false)
    {
        return false;
    }
    let Some(last_entry) = proxy_json
        .get("history")
        .and_then(serde_json::Value::as_array)
        .and_then(|arr| arr.last())
    else {
        return false;
    };
    let Some(time_str) = last_entry.get("time").and_then(serde_json::Value::as_str) else {
        return false;
    };
    let Ok(ts) = chrono::DateTime::parse_from_rfc3339(time_str.trim()) else {
        return false;
    };
    let age_secs = now_utc
        .signed_duration_since(ts.with_timezone(&chrono::Utc))
        .num_seconds();
    if age_secs > PREACCEL_CONTROLLER_HISTORY_MAX_AGE_SECS
        || age_secs < -PREACCEL_CONTROLLER_HISTORY_MAX_FUTURE_SKEW_SECS
    {
        return false;
    }
    let Some(last_delay) = last_entry
        .get("delay")
        .and_then(serde_json::Value::as_u64)
    else {
        return false;
    };
    last_delay > 0 && last_delay < PREACCEL_LIVE_FAULTY_DELAY_THRESHOLD_MS
}

pub(crate) fn is_controller_proxy_history_healthy(proxy_json: &serde_json::Value) -> bool {
    is_controller_proxy_history_healthy_at(proxy_json, chrono::Utc::now())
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
/// selection, single-relay fallback, active multi-cloud LB, confirmed `DIRECT`, and unreachable
/// controller states.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LivePreAccelSelection {
    /// Core stopped, controller unreachable, or group readback failed.
    ControllerUnavailable,
    /// Controller explicitly confirmed routing is currently on `DIRECT` (or other control entry).
    ConfirmedDirect,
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
            Self::ControllerUnavailable | Self::ConfirmedDirect => Vec::new(),
            Self::DirectSelectedRelay(name) | Self::FallbackSingleRelay(name) => {
                vec![name.clone()]
            }
            Self::FallbackLoadBalance(names) => names.clone(),
        }
    }
}

/// Parse and semantically validate a Mihomo `/proxies/{group}` JSON response, enforcing the exact
/// same consistency contract as `preaccel_guard::group_members_semantically_consistent`:
/// - `all` must be a non-empty array of valid non-empty strings;
/// - `now` may be absent/`null` (valid headless `load-balance` group) or a string, NEVER a
///   malformed non-string JSON type;
/// - whenever a non-empty `now` head is advertised, `now` MUST appear inside `all`.
pub(crate) fn parse_live_group_members_from_body(body: &serde_json::Value) -> Option<Vec<String>> {
    let obj = body.as_object()?;
    let advertised_now = match obj.get("now") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(raw)) => {
            let trimmed = raw.trim();
            (!trimmed.is_empty()).then_some(trimmed)
        }
        Some(_) => return None,
    };
    let arr = obj.get("all").and_then(serde_json::Value::as_array)?;
    if arr.is_empty() {
        return None;
    }
    let mut raw_all = Vec::with_capacity(arr.len());
    let mut out = Vec::with_capacity(arr.len());
    let mut seen = HashSet::new();
    for item in arr {
        // Fail closed on any malformed / non-string / empty entry rather than returning a partial
        // member list that could masquerade as complete live LB membership.
        let Some(name) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
            return None;
        };
        raw_all.push(name);
        if !is_preaccel_control_proxy_name(name) && seen.insert(name.to_string()) {
            out.push(name.to_string());
        }
    }
    if let Some(head) = advertised_now
        && !raw_all.contains(&head)
    {
        return None;
    }
    (!out.is_empty()).then_some(out)
}

async fn query_live_group_members_from_controller(
    state: &AppState,
    group_name: &str,
) -> Option<Vec<String>> {
    if !state.adapter.has_live_controller().await {
        return None;
    }
    let rt = state.adapter.runtime_status().await;
    if !rt.running || rt.controller_port == 0 {
        return None;
    }
    let secret = state.adapter.controller_secret().await;
    let ctrl_host = match rt.controller_host.trim() {
        "" | "0.0.0.0" | "*" => "127.0.0.1".to_string(),
        "::" | "[::]" => "[::1]".to_string(),
        h if h.contains(':') && !h.starts_with('[') => format!("[{h}]"),
        h => h.to_string(),
    };
    let client = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_millis(500))
        .timeout(Duration::from_millis(800))
        .build()
        .ok()?;
    let encoded = percent_encode_path_segment(group_name);
    let url = format!("http://{ctrl_host}:{}/proxies/{encoded}", rt.controller_port);
    let mut req = client.get(&url);
    if !secret.trim().is_empty() {
        req = req.bearer_auth(secret.trim());
    }
    let resp = req.send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body = resp.json::<serde_json::Value>().await.ok()?;
    parse_live_group_members_from_body(&body)
}

async fn resolve_live_preaccel_selection(
    state: &AppState,
    _enabled_relays_sorted: &[PreAccelRelay],
    _id_to_proxy_name: &HashMap<String, String>,
) -> LivePreAccelSelection {
    if !state.adapter.has_live_controller().await {
        return LivePreAccelSelection::ControllerUnavailable;
    }
    let Some(select_now) = state
        .adapter
        .get_group_selected_proxy(PREACCEL_SELECT_GROUP)
        .await
        .ok()
        .flatten()
    else {
        return LivePreAccelSelection::ControllerUnavailable;
    };
    if select_now == PREACCEL_FALLBACK_GROUP {
        let Some(fb_now) = state
            .adapter
            .get_group_selected_proxy(PREACCEL_FALLBACK_GROUP)
            .await
            .ok()
            .flatten()
        else {
            return LivePreAccelSelection::ControllerUnavailable;
        };
        if fb_now == PREACCEL_LB_GROUP {
            // Never fabricate live LB membership from DB `primary_host_relays` when controller
            // readback fails: fail closed to `ControllerUnavailable` so we neither mis-drain
            // active relays nor miss promoted secondary members.
            match query_live_group_members_from_controller(state, PREACCEL_LB_GROUP).await {
                Some(live_members) => LivePreAccelSelection::FallbackLoadBalance(live_members),
                None => LivePreAccelSelection::ControllerUnavailable,
            }
        } else if !is_preaccel_control_proxy_name(&fb_now) {
            LivePreAccelSelection::FallbackSingleRelay(fb_now)
        } else {
            LivePreAccelSelection::ConfirmedDirect
        }
    } else if !is_preaccel_control_proxy_name(&select_now) {
        LivePreAccelSelection::DirectSelectedRelay(select_now)
    } else {
        LivePreAccelSelection::ConfirmedDirect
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

struct CtrlHistoryHttpCtx {
    ctrl_host: String,
    controller_port: u16,
    secret: String,
    client: reqwest::Client,
}

impl CtrlHistoryHttpCtx {
    async fn from_live_adapter(adapter: &MihomoAdapter) -> Option<Self> {
        let rt = adapter.cached_runtime_status(true).await;
        if !rt.running || rt.controller_port == 0 {
            return None;
        }
        let secret = adapter.controller_secret().await;
        let ctrl_host = match rt.controller_host.trim() {
            "" | "0.0.0.0" | "*" => "127.0.0.1".to_string(),
            "::" | "[::]" => "[::1]".to_string(),
            h if h.contains(':') && !h.starts_with('[') => format!("[{h}]"),
            h => h.to_string(),
        };
        let client = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_millis(500))
            .timeout(Duration::from_millis(800))
            .build()
            .ok()?;
        Some(Self {
            ctrl_host,
            controller_port: rt.controller_port,
            secret,
            client,
        })
    }

    async fn fetch_proxy_json(
        &self,
        proxy_name: &str,
        require_http_200: bool,
    ) -> Option<serde_json::Value> {
        let encoded = percent_encode_path_segment(proxy_name);
        let url = format!(
            "http://{}:{}/proxies/{encoded}",
            self.ctrl_host, self.controller_port
        );
        let mut req = self.client.get(&url);
        if !self.secret.trim().is_empty() {
            req = req.bearer_auth(self.secret.trim());
        }
        let resp = req.send().await.ok()?;
        if require_http_200 {
            if resp.status() != reqwest::StatusCode::OK {
                return None;
            }
        } else if !resp.status().is_success() {
            return None;
        }
        resp.json::<serde_json::Value>().await.ok()
    }
}

async fn query_live_faulty_relay_names_from_history_with_ctx(
    ctx: &CtrlHistoryHttpCtx,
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
    for proxy_name in unique_candidates {
        if let Some(body) = ctx.fetch_proxy_json(&proxy_name, false).await
            && is_controller_proxy_history_faulty(&body)
        {
            faulty.insert(proxy_name);
        }
    }
    faulty
}

async fn query_live_faulty_relay_names_from_history(
    state: &AppState,
    candidate_proxy_names: &[String],
) -> HashSet<String> {
    if candidate_proxy_names.is_empty() || !state.adapter.has_live_controller().await {
        return HashSet::new();
    }
    let Some(ctx) = CtrlHistoryHttpCtx::from_live_adapter(&state.adapter).await else {
        return HashSet::new();
    };
    query_live_faulty_relay_names_from_history_with_ctx(&ctx, candidate_proxy_names).await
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

        // Serialize read-modify-save under the short cross-process config write lock and snapshot
        // `pre_commit_disk_cfg` INSIDE the lock so any L2 rollback restores the exact post-CLI
        // pre-commit preaccel state rather than a stale pre-await in-memory snapshot.
        let (pre_commit_disk_cfg, written_rev, written_preaccel_bytes, cfg) = {
            let _cfg_lock = catcloud_core::process_guard::acquire_config_write_lock(
                &state.paths.root_data_dir,
                Duration::from_secs(3),
            )
            .map_err(|e| e.to_string())?;
            let mut latest_disk_cfg = if state.paths.config_path.is_file() {
                config::load_or_default(&state.paths).map_err(|e| e.to_string())?
            } else {
                state.clone_config()
            };
            let pre_commit_disk_cfg = Arc::new(latest_disk_cfg.clone());
            apply_preaccel_relay_selection_to_config(
                &mut latest_disk_cfg,
                None,
                Some(target_strategy),
            );
            let written_rev = latest_disk_cfg.preaccel.bump_write_revision();
            let written_preaccel_bytes =
                serde_json::to_vec(&latest_disk_cfg.preaccel).map_err(|e| e.to_string())?;
            config::save(&state.paths, &latest_disk_cfg).map_err(|e| e.to_string())?;
            if let Ok(mut guard) = state.config.write() {
                *guard = Arc::new(latest_disk_cfg.clone());
            }
            (
                pre_commit_disk_cfg,
                written_rev,
                written_preaccel_bytes,
                latest_disk_cfg,
            )
        };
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
                    let _ = rollback_preaccel_config_if_unmodified(
                        state,
                        &pre_commit_disk_cfg,
                        written_rev,
                        &written_preaccel_bytes,
                    );
                    let live_cfg_after_rb = state.snapshot_config();
                    sync_tray_and_window_side_effects(app, state, &live_cfg_after_rb);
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
        state.set_preaccel_active_relay_is_auto_failover(false);
        state.clear_preaccel_smooth_return_grace();
        state.record_preaccel_auto_switch_at();
        state.request_preaccel_guard_clear_pin();
        state.bump_preaccel_manual_selection_epoch();
        if let Some(prev_id) = prev_cfg.preaccel.active_relay_id.as_deref() {
            state.reset_relay_low_down_streak(prev_id);
            state.reset_preaccel_high_priority_healthy_streak(prev_id);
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

    // Hold the short cross-process config write lock ONLY across the DB priority promotion +
    // `config.json` revision commit (released strictly before awaiting controller reload), and
    // snapshot `pre_commit_disk_cfg` INSIDE the lock so rollback never reverts a newer CLI commit.
    let (
        pre_commit_disk_cfg,
        prev_priorities,
        written_priorities,
        written_rev,
        written_preaccel_bytes,
        cfg,
        switched_from_lb,
    ) = {
        let _cfg_lock = catcloud_core::process_guard::acquire_config_write_lock(
            &state.paths.root_data_dir,
            Duration::from_secs(3),
        )
        .map_err(|e| e.to_string())?;
        let mut latest_disk_cfg = if state.paths.config_path.is_file() {
            config::load_or_default(&state.paths).map_err(|e| e.to_string())?
        } else {
            state.clone_config()
        };
        let pre_commit_disk_cfg = Arc::new(latest_disk_cfg.clone());
        let (prev_priorities, written_priorities) = {
            let db = state.storage.lock().map_err(|e| e.to_string())?;
            // Re-validate existence & enabled state INSIDE the write-locked DB critical section so
            // a concurrent edit/disable/delete while awaiting controller probes cannot leave a
            // stale `active_relay_id` in `config.json`.
            let live_target = db
                .get_preaccel_relay(&relay.id)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("未找到指定国内中转（{}）", relay.id))?;
            if !live_target.enabled {
                return Err(format!(
                    "国内中转「{}」已禁用，请先启用后再设为首选",
                    live_target.name
                ));
            }
            if promote_priority {
                let snap = db
                    .list_preaccel_relay_priorities()
                    .map_err(|e| e.to_string())?;
                let updated = db
                    .promote_preaccel_relay_to_top_atomic(&relay.id)
                    .map_err(|e| e.to_string())?;
                let next_priorities: Vec<(String, i32)> =
                    updated.into_iter().map(|r| (r.id, r.priority)).collect();
                (Some(snap), Some(next_priorities))
            } else {
                (None, None)
            }
        };
        let switched_from_lb =
            apply_preaccel_relay_selection_to_config(&mut latest_disk_cfg, Some(&relay), None);
        let written_rev = latest_disk_cfg.preaccel.bump_write_revision();
        let written_preaccel_bytes =
            serde_json::to_vec(&latest_disk_cfg.preaccel).map_err(|e| e.to_string())?;
        if let Err(err) = config::save(&state.paths, &latest_disk_cfg) {
            if let Some(ref snap) = prev_priorities {
                if let Ok(db) = state.storage.lock() {
                    let _ = db.restore_preaccel_relay_priorities_atomic(snap);
                }
            }
            return Err(err.to_string());
        }
        if let Ok(mut guard) = state.config.write() {
            *guard = Arc::new(latest_disk_cfg.clone());
        }
        (
            pre_commit_disk_cfg,
            prev_priorities,
            written_priorities,
            written_rev,
            written_preaccel_bytes,
            latest_disk_cfg,
            switched_from_lb,
        )
    };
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
                let _ = rollback_preaccel_manual_selection_if_unmodified(
                    state,
                    &pre_commit_disk_cfg,
                    written_rev,
                    &written_preaccel_bytes,
                    prev_priorities.as_deref(),
                    written_priorities.as_deref(),
                );
                let live_cfg_after_rb = state.snapshot_config();
                sync_tray_and_window_side_effects(app, state, &live_cfg_after_rb);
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
            .await
            .is_ok()
        {
            state.bump_route_selection();
        }
        let post_sel =
            resolve_live_preaccel_selection(state, &enabled_relays, &id_to_proxy_name).await;
        match post_sel {
            LivePreAccelSelection::FallbackSingleRelay(actual_name) => {
                state
                    .chain_runtime
                    .sync_active_relay_selection_only(actual_name, false);
            }
            LivePreAccelSelection::DirectSelectedRelay(actual_name) => {
                state
                    .chain_runtime
                    .sync_active_relay_selection_only(actual_name, true);
            }
            _ => {}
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
    state.set_preaccel_active_relay_is_auto_failover(false);
    state.clear_preaccel_smooth_return_grace();
    state.record_preaccel_auto_switch_at();
    state.request_preaccel_guard_clear_pin();
    state.bump_preaccel_manual_selection_epoch();
    state
        .chain_runtime
        .clear_relay_blackhole_sample(&new_proxy_name);
    if let Some(prev_id) = prev_cfg.preaccel.active_relay_id.as_deref() {
        state.reset_preaccel_high_priority_healthy_streak(prev_id);
    }
    state.reset_preaccel_high_priority_healthy_streak(&relay.id);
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
    /// Confirmed single concrete departed relay ID (`None` when pre-switch live carrier was not
    /// proven to be a specific single relay, e.g. `ConfirmedDirect` / LB / `ControllerUnavailable`).
    pub departed_relay_id: Option<String>,
    #[allow(dead_code)]
    pub selected_relay_id: String,
}

/// Optional same-batch throughput context forwarded from `pool_maintenance` so failover decisions
/// distinguish true single-relay collapse from batch-wide sub-threshold throttling (covering both
/// shared directional ceilings AND cross-directional sub-3M pairs), and allow smooth return to a
/// clearly faster or consistently full-health higher-priority relay without severing live streams.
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
    /// Fresh same-batch two-hop `(up_mbps, down_mbps)` readings for comparable relays (`chain_ok`
    /// with positive finite bidirectional speeds).
    pub fresh_e2e_speeds: HashMap<String, (f64, f64)>,
    /// Fresh same-batch direct domestic RTT (ms) readings keyed by relay ID.
    pub fresh_direct_rtt_ms: HashMap<String, f64>,
    /// Relay IDs held under first-round moderate download-only debounce in THIS batch
    /// (`HoldBaselineForDebounce`), preventing Channel A from using unconfirmed raw dips as the
    /// active relay baseline.
    pub debounced_this_batch_relay_ids: HashSet<String>,
    /// Relay IDs whose `UpdateE2e` DB write actually succeeded in THIS batch.
    pub committed_e2e_relay_ids: HashSet<String>,
    /// Secret-free dial identity fingerprints (`preaccel_relay_endpoint_fingerprint`) for relays
    /// whose measurements were committed in THIS batch, allowing consumers (`ctrl.rs`) to reject
    /// stale batch evidence if credentials/TLS/endpoint changed right after SQL commit.
    pub committed_relay_dial_fps: HashMap<String, String>,
    /// Relay IDs whose non-debouncing bidirectional full-health (`>= 6.0 Mbps` both ways) DB write
    /// actually succeeded in THIS batch.
    pub committed_full_blood_relay_ids: HashSet<String>,
    /// When `true` (set by `pool_maintenance`), smooth-return selection requires candidates to
    /// belong to `committed_e2e_relay_ids` (and Channel B to `committed_full_blood_relay_ids`).
    pub enforce_committed_e2e_set: bool,
}

/// Minimum anti-ping-pong cooldown (15 minutes) between automatic domestic pre-acceleration relay
/// switches and smooth higher-priority return.
pub(crate) const PREACCEL_SMOOTH_RETURN_COOLDOWN: Duration = Duration::from_secs(900);

/// Channel A ("clearly faster"): higher-priority candidate must reach at least 8.0 Mbps both ways.
pub(crate) const PREACCEL_SMOOTH_RETURN_STRONG_MIN_MBPS: f64 = 8.0;

/// Channel A ("clearly faster"): current active relay's weaker direction must be below 6.0 Mbps.
pub(crate) const PREACCEL_SMOOTH_RETURN_CURRENT_WEAK_MAX_MBPS: f64 = 6.0;

/// Channel A ("clearly faster"): candidate's weaker direction must be at least 2.0x current's.
pub(crate) const PREACCEL_SMOOTH_RETURN_RATIO_MULTIPLIER: f64 = 2.0;

/// Channel B ("sustained full health"): higher-priority candidate must reach >= 6.0 Mbps both ways
/// for `PREACCEL_SMOOTH_RETURN_STREAK_REQUIRED` consecutive non-debouncing background batches.
pub(crate) const PREACCEL_SMOOTH_RETURN_FULL_BLOOD_MIN_MBPS: f64 = 6.0;
pub(crate) const PREACCEL_SMOOTH_RETURN_STREAK_REQUIRED: u32 = 2;

/// Maximum domestic direct RTT (ms) allowed for a smooth higher-priority return candidate.
pub(crate) const PREACCEL_SMOOTH_RETURN_MAX_RTT_MS: f64 = 60.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PreAccelSmoothReturnReason {
    HigherPriorityClearlyFaster,
    HigherPrioritySustainedHealthy,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct PreAccelSmoothReturnCandidate {
    pub relay_id: String,
    pub reason: PreAccelSmoothReturnReason,
    pub cand_up_mbps: f64,
    pub cand_down_mbps: f64,
    pub cur_up_mbps: Option<f64>,
    pub cur_down_mbps: Option<f64>,
    pub healthy_streak: u32,
}

/// Pure selector deciding whether a strictly higher-priority (`cand.priority < current.priority`)
/// enabled domestic relay should smoothly reclaim `cfg.preaccel.active_relay_id` without draining
/// existing connections:
/// - Strictly respects `cooldown_elapsed` (15m), excludes `debouncing_relay_ids`, degraded relays,
///   and `blackholed_relay_names`, and requires fresh direct RTT `< 60 ms`.
/// - Never overrides explicit user manual `select`/`reorder` because those atomically promote the
///   chosen relay to `priority == 1` (lowest numeric value, so no strictly higher priority exists).
/// - Channel A (`HigherPriorityClearlyFaster`): candidate measured `>= 8/8 Mbps` in THIS batch
///   while current active relay was ALSO measured in THIS batch with `min(up, down) < 6.0 Mbps`
///   and `cand_min >= 2.0 * cur_min`.
/// - Channel B (`HigherPrioritySustainedHealthy`): candidate measured `>= 6/6 Mbps` in THIS batch
///   with `healthy_streak >= 2` consecutive non-debouncing healthy rounds.
#[allow(clippy::too_many_arguments)]
pub(crate) fn select_smooth_higher_priority_return_relay(
    enabled_relays: &[PreAccelRelay],
    id_to_proxy_name: &HashMap<String, String>,
    current_primary: &PreAccelRelay,
    debouncing_relay_ids: &HashSet<String>,
    blackholed_relay_names: &HashSet<String>,
    healthy_streaks: &HashMap<String, u32>,
    batch_ctx: &RelayBatchFailoverContext,
    cooldown_elapsed: bool,
) -> Option<PreAccelSmoothReturnCandidate> {
    if !cooldown_elapsed || batch_ctx.batch_no_fresh_bidirectional_healthy {
        return None;
    }

    let cur_dial_matches = batch_ctx
        .committed_relay_dial_fps
        .get(&current_primary.id)
        .is_none_or(|fp| fp == &crate::commands::preaccel_relay_endpoint_fingerprint(current_primary));
    let cur_fresh_pair = if cur_dial_matches {
        batch_ctx
            .fresh_e2e_speeds
            .get(&current_primary.id)
            .copied()
            .filter(|(u, d)| u.is_finite() && d.is_finite() && *u > 0.0 && *d > 0.0)
    } else {
        None
    };
    let current_is_debouncing = debouncing_relay_ids.contains(&current_primary.id)
        || batch_ctx
            .debounced_this_batch_relay_ids
            .contains(&current_primary.id);
    // While the active lower-priority relay is under first-round low-down debounce observation,
    // suspend BOTH Channel A and Channel B until the next round confirms whether the active relay
    // actually degraded (prevents Channel B from comparing against an unconfirmed single-round dip
    // and regressing off a fast active relay).
    if current_is_debouncing {
        return None;
    }
    let cur_ref_pair = cur_fresh_pair.or_else(|| {
        let u = current_primary
            .last_up_mbps
            .or(current_primary.last_mbps)
            .filter(|v| v.is_finite() && *v > 0.0)?;
        let d = current_primary
            .last_down_mbps
            .filter(|v| v.is_finite() && *v > 0.0)?;
        Some((u, d))
    });

    let mut higher_candidates: Vec<&PreAccelRelay> = enabled_relays
        .iter()
        .filter(|r| r.enabled && r.id != current_primary.id && r.priority < current_primary.priority)
        .collect();
    higher_candidates.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));

    for cand in higher_candidates {
        if debouncing_relay_ids.contains(&cand.id)
            || batch_ctx.debounced_this_batch_relay_ids.contains(&cand.id)
            || is_relay_degraded_in_pool(cand, enabled_relays)
        {
            continue;
        }
        if batch_ctx.enforce_committed_e2e_set
            && !batch_ctx.committed_e2e_relay_ids.contains(&cand.id)
        {
            continue;
        }
        if let Some(committed_fp) = batch_ctx.committed_relay_dial_fps.get(&cand.id)
            && committed_fp != &crate::commands::preaccel_relay_endpoint_fingerprint(cand)
        {
            continue;
        }
        let compiled_name = id_to_proxy_name
            .get(&cand.id)
            .map(String::as_str)
            .unwrap_or(cand.name.trim());
        if blackholed_relay_names.contains(compiled_name) {
            continue;
        }
        if !batch_ctx.fresh_healthy_relay_ids.contains(&cand.id) {
            continue;
        }
        let Some(&(cand_up, cand_down)) = batch_ctx.fresh_e2e_speeds.get(&cand.id) else {
            continue;
        };
        if !cand_up.is_finite() || !cand_down.is_finite() {
            continue;
        }
        // Strictly require a fresh same-batch domestic direct RTT (never fall back to stale DB
        // `last_probe_ms` which could mask a relay that failed direct probing in this batch).
        let direct_rtt = batch_ctx
            .fresh_direct_rtt_ms
            .get(&cand.id)
            .copied()
            .filter(|v| v.is_finite() && *v > 0.0);
        if !direct_rtt.is_some_and(|ms| ms < PREACCEL_SMOOTH_RETURN_MAX_RTT_MS) {
            continue;
        }

        let cand_min = cand_up.min(cand_down);
        let streak = healthy_streaks.get(&cand.id).copied().unwrap_or(0);

        // Channel A: clearly faster than currently active lower-priority relay in this same batch.
        // Disabled while the active relay is under first-round low-down debounce so a single dip
        // held for confirmation can never be bypassed via Channel A.
        if !current_is_debouncing
            && cand_up >= PREACCEL_SMOOTH_RETURN_STRONG_MIN_MBPS
            && cand_down >= PREACCEL_SMOOTH_RETURN_STRONG_MIN_MBPS
            && let Some((cur_up, cur_down)) = cur_fresh_pair
        {
            let cur_min = cur_up.min(cur_down);
            if cur_min < PREACCEL_SMOOTH_RETURN_CURRENT_WEAK_MAX_MBPS
                && cand_min >= cur_min * PREACCEL_SMOOTH_RETURN_RATIO_MULTIPLIER
            {
                return Some(PreAccelSmoothReturnCandidate {
                    relay_id: cand.id.clone(),
                    reason: PreAccelSmoothReturnReason::HigherPriorityClearlyFaster,
                    cand_up_mbps: cand_up,
                    cand_down_mbps: cand_down,
                    cur_up_mbps: Some(cur_up),
                    cur_down_mbps: Some(cur_down),
                    healthy_streak: streak,
                });
            }
        }

        // Channel B: sustained bidirectional full health across >= 2 consecutive background
        // batches (must have committed full-health in THIS batch AND have a valid active-relay
        // reference speed proving no material speed regression: `cand_min + 1.0 >= cur_min * 0.85`).
        let committed_full_blood_ok = !batch_ctx.enforce_committed_e2e_set
            || batch_ctx.committed_full_blood_relay_ids.contains(&cand.id);
        let no_material_regression = cur_ref_pair.is_some_and(|(cur_up, cur_down)| {
            let cur_min = cur_up.min(cur_down);
            cand_min + 1.0 >= cur_min * 0.85
        });
        if committed_full_blood_ok
            && no_material_regression
            && cand_up >= PREACCEL_SMOOTH_RETURN_FULL_BLOOD_MIN_MBPS
            && cand_down >= PREACCEL_SMOOTH_RETURN_FULL_BLOOD_MIN_MBPS
            && streak >= PREACCEL_SMOOTH_RETURN_STREAK_REQUIRED
        {
            return Some(PreAccelSmoothReturnCandidate {
                relay_id: cand.id.clone(),
                reason: PreAccelSmoothReturnReason::HigherPrioritySustainedHealthy,
                cand_up_mbps: cand_up,
                cand_down_mbps: cand_down,
                cur_up_mbps: cur_ref_pair.map(|(u, _)| u),
                cur_down_mbps: cur_ref_pair.map(|(_, d)| d),
                healthy_streak: streak,
            });
        }
    }

    None
}

fn snapshot_enabled_relay_order_and_fps(relays: &[PreAccelRelay]) -> Vec<(String, i32, String)> {
    relays
        .iter()
        .map(|r| {
            (
                r.id.clone(),
                r.priority,
                crate::commands::state::preaccel_relay_endpoint_fingerprint(r),
            )
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PreAccelRollbackOutcome {
    RolledBack,
    SupersededByExternalWrite,
    Failed,
}

/// Enqueue unsettled control-plane hard-drain targets into the bounded session-scoped retry debt
/// slot (with exact 7-column dial fingerprints and `was_active_before` provenance) and wake the
/// watchdog so failed/interrupted control-plane drains are never silently dropped.
fn enqueue_unsettled_ctrl_hard_debt(
    state: &AppState,
    session_id: u64,
    unsettled_names: &[String],
    live_active_relays: &[String],
    enabled_relays: &[PreAccelRelay],
    id_to_proxy_name: &HashMap<String, String>,
    observed_at: std::time::Instant,
) {
    if unsettled_names.is_empty() {
        return;
    }
    let entries: Vec<crate::watchdog::chain_runtime::PendingHardDrainEntry> = unsettled_names
        .iter()
        .filter(|n| n.as_str() != PREACCEL_DEGRADED_DIRECT_TOKEN)
        .map(|n| {
            let fp = enabled_relays
                .iter()
                .find(|r| {
                    id_to_proxy_name
                        .get(&r.id)
                        .map(String::as_str)
                        .unwrap_or(r.name.trim())
                        == n.as_str()
                })
                .map(crate::commands::preaccel_relay_endpoint_fingerprint);
            crate::watchdog::chain_runtime::PendingHardDrainEntry {
                relay_name: n.clone(),
                was_active_before: live_active_relays.iter().any(|live| live == n),
                observed_at,
                dial_fingerprint: fp,
            }
        })
        .collect();
    if !entries.is_empty() {
        state
            .chain_runtime
            .enqueue_deferred_hard_drain_debt(session_id, entries, 0);
        state.watchdog_wake_notify.notify_one();
    }
}

/// Compare two `LivePreAccelSelection` snapshots by their normalized active carrier set
/// (ignoring irrelevant LB member permutation order).
fn live_preaccel_selection_same_carriers(
    a: &LivePreAccelSelection,
    b: &LivePreAccelSelection,
) -> bool {
    match (a, b) {
        (LivePreAccelSelection::DirectSelectedRelay(x), LivePreAccelSelection::DirectSelectedRelay(y))
        | (LivePreAccelSelection::FallbackSingleRelay(x), LivePreAccelSelection::FallbackSingleRelay(y)) => {
            x == y
        }
        (
            LivePreAccelSelection::FallbackLoadBalance(xs),
            LivePreAccelSelection::FallbackLoadBalance(ys),
        ) => {
            let mut sx: Vec<&str> = xs.iter().map(String::as_str).collect();
            let mut sy: Vec<&str> = ys.iter().map(String::as_str).collect();
            sx.sort_unstable();
            sx.dedup();
            sy.sort_unstable();
            sy.dedup();
            !sx.is_empty() && sx == sy
        }
        (LivePreAccelSelection::ConfirmedDirect, LivePreAccelSelection::ConfirmedDirect)
        | (
            LivePreAccelSelection::ControllerUnavailable,
            LivePreAccelSelection::ControllerUnavailable,
        ) => true,
        _ => false,
    }
}

/// Verify that EVERY relay in `target_relay_ids` (non-empty) is simultaneously present, enabled,
/// non-degraded, non-collapsed, non-debouncing, and free of live runtime hard faults under ONE
/// single `storage.lock()` snapshot AND ONE single `chain_runtime` guidance snapshot framed by the
/// SAME `preaccel_health_publish_epoch` (`ep_before == ep_after`).
///
/// Eliminates cross-epoch piecing across LB member sets where member A was checked under epoch N
/// and member B under epoch N+1 even though no single epoch ever saw `{A, B}` simultaneously clean.
fn verify_preaccel_carrier_set_still_clean_same_epoch(
    state: &AppState,
    target_relay_ids: &[&str],
) -> Option<u64> {
    if target_relay_ids.is_empty() {
        return None;
    }
    let db = state.storage.lock().ok()?;
    let ep_before = state.preaccel_health_publish_epoch();
    let mut relays = db.list_preaccel_relays(true).ok()?;
    relays.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
    let debouncing = state.snapshot_active_low_down_debounce_relay_ids();
    let fresh_names = build_compiled_preaccel_relay_id_to_name(&relays);
    let live_guidance = state
        .chain_runtime
        .live_preaccel_relay_guidance(Duration::from_secs(600));
    for &target_relay_id in target_relay_ids {
        if debouncing.contains(target_relay_id) {
            return None;
        }
        let fresh_target = relays.iter().find(|r| r.id == target_relay_id)?;
        if is_relay_degraded_in_pool(fresh_target, &relays)
            || is_relay_throughput_collapsed(fresh_target)
        {
            return None;
        }
        let fresh_proxy_name = fresh_names
            .get(&fresh_target.id)
            .map(String::as_str)
            .unwrap_or(fresh_target.name.trim());
        if live_guidance
            .as_ref()
            .is_some_and(|g| g.hard_unhealthy_relay_names.contains(fresh_proxy_name))
        {
            return None;
        }
    }
    if state.preaccel_health_publish_epoch() != ep_before {
        return None;
    }
    Some(ep_before)
}

/// Structured result of post-drain controller readback + single-epoch whole-set health verification.
/// Callers MUST consume this verdict rather than blindly committing prior pre-drain success state
/// when live carriers drifted, became unreadable, or failed single-epoch qualification.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PostDrainCarrierVerification {
    /// Controller readback confirmed the expected carrier set stayed stable AND every carrier
    /// passed single-epoch health qualification.
    StableClean(LivePreAccelSelection),
    /// Controller readback confirmed the expected carrier set stayed stable, but at least one
    /// carrier failed single-epoch qualification (a controlled watchdog health recheck is queued).
    StableUnhealthy(LivePreAccelSelection),
    /// Controller readback drifted to a different carrier set or became unreadable during the
    /// async drain/reload window (a controlled watchdog health recheck is queued).
    DriftedOrUnreadable(LivePreAccelSelection),
}

/// Re-verify every actual landed carrier (single relay, LB member set, DIRECT, unmapped name, or
/// unreadable controller) under ONE single consistent health publish epoch.
/// Returns `true` ONLY when all actual carriers are mapped and simultaneously clean.
fn verify_ctrl_landed_carriers_or_recheck(
    state: &AppState,
    enabled_relays: &[PreAccelRelay],
    id_to_proxy_name: &HashMap<String, String>,
    selection: &LivePreAccelSelection,
    pre_verified_single_proxy: Option<&str>,
    epoch_unchanged: bool,
) -> bool {
    if epoch_unchanged
        && let Some(expected_proxy) = pre_verified_single_proxy
        && matches!(
            selection,
            LivePreAccelSelection::DirectSelectedRelay(actual)
                | LivePreAccelSelection::FallbackSingleRelay(actual)
                if actual == expected_proxy
        )
    {
        return true;
    }
    let resolve_id = |proxy_name: &str| -> Option<&str> {
        enabled_relays.iter().find_map(|r| {
            let cname = id_to_proxy_name
                .get(&r.id)
                .map(String::as_str)
                .unwrap_or(r.name.trim());
            (cname == proxy_name).then_some(r.id.as_str())
        })
    };
    let needs_recheck = match selection {
        LivePreAccelSelection::DirectSelectedRelay(actual)
        | LivePreAccelSelection::FallbackSingleRelay(actual) => resolve_id(actual).is_none_or(
            |rid| verify_preaccel_carrier_set_still_clean_same_epoch(state, &[rid]).is_none(),
        ),
        LivePreAccelSelection::FallbackLoadBalance(members) => {
            if members.is_empty() {
                true
            } else {
                let mut member_ids: Vec<&str> = Vec::with_capacity(members.len());
                let mut all_mapped = true;
                for m in members {
                    if let Some(rid) = resolve_id(m) {
                        member_ids.push(rid);
                    } else {
                        all_mapped = false;
                        break;
                    }
                }
                !all_mapped
                    || verify_preaccel_carrier_set_still_clean_same_epoch(state, &member_ids)
                        .is_none()
            }
        }
        LivePreAccelSelection::ConfirmedDirect | LivePreAccelSelection::ControllerUnavailable => {
            true
        }
    };
    if needs_recheck {
        state.request_preaccel_health_recheck();
        false
    } else {
        true
    }
}

/// Post-drain readback & single-epoch whole-set qualification check.
///
/// Re-queries the live controller AFTER async reload / zombie draining settles so any carrier
/// drift during drain (e.g. Mihomo inner Fallback rotating from A to B while closing connections,
/// or controller becoming unreadable / falling to DIRECT) immediately triggers a controlled
/// watchdog health recheck AND reports the exact structured verdict back to the caller.
async fn reverify_live_ctrl_landed_carriers_after_drain(
    state: &AppState,
    enabled_relays: &[PreAccelRelay],
    id_to_proxy_name: &HashMap<String, String>,
    observed_before_drain: &LivePreAccelSelection,
) -> PostDrainCarrierVerification {
    let live_after_drain =
        resolve_live_preaccel_selection(state, enabled_relays, id_to_proxy_name).await;
    if matches!(
        live_after_drain,
        LivePreAccelSelection::ControllerUnavailable | LivePreAccelSelection::ConfirmedDirect
    ) || !live_preaccel_selection_same_carriers(&live_after_drain, observed_before_drain)
    {
        state.request_preaccel_health_recheck();
        return PostDrainCarrierVerification::DriftedOrUnreadable(live_after_drain);
    }
    if verify_ctrl_landed_carriers_or_recheck(
        state,
        enabled_relays,
        id_to_proxy_name,
        &live_after_drain,
        None,
        false,
    ) {
        PostDrainCarrierVerification::StableClean(live_after_drain)
    } else {
        PostDrainCarrierVerification::StableUnhealthy(live_after_drain)
    }
}

/// Sync `chain_runtime`'s observed carrier pointer to match a newly re-read controller selection.
fn sync_chain_runtime_to_live_selection(state: &AppState, selection: &LivePreAccelSelection) {
    match selection {
        LivePreAccelSelection::DirectSelectedRelay(actual) => {
            state
                .chain_runtime
                .sync_active_relay_selection_only(actual.clone(), true);
        }
        LivePreAccelSelection::FallbackSingleRelay(actual) => {
            state
                .chain_runtime
                .sync_active_relay_selection_only(actual.clone(), false);
        }
        LivePreAccelSelection::FallbackLoadBalance(_) => {
            state.chain_runtime.sync_non_relay_selection(false);
        }
        LivePreAccelSelection::ConfirmedDirect => {
            state.chain_runtime.sync_non_relay_selection(true);
        }
        LivePreAccelSelection::ControllerUnavailable => {}
    }
}

/// Finalize ONLY the caller-owned soft/smooth grace reservations against the FINAL post-drain
/// live controller selection (never globally clearing unrelated graces).
///
/// - If a newer manual selection (`last_manual_clear_pin_seq > origin_ownership_seq`) superseded
///   this operation while reload/drain was in flight, revoke every owned grace ID and NEVER
///   re-record protection or enqueue a stale `PendingSelectorPlan`.
/// - If the final selection is readable, confirm protection (with the exact final landing label)
///   ONLY for owned relays that actually departed the final active carrier set, and revoke
///   reservations for any relay that remained/returned active.
/// - If the final selection is `ControllerUnavailable`, preserve the owned reservations (never
///   dropping them!) by handing them off to `reconcile_selector` inside a `PendingSelectorPlan`
///   stamped with `origin_ownership_seq`.
#[allow(clippy::too_many_arguments)]
fn finalize_ctrl_owned_soft_graces_for_final_selection(
    state: &AppState,
    final_selection: &LivePreAccelSelection,
    session_id: u64,
    origin_ownership_seq: u64,
    enabled_relays: &[PreAccelRelay],
    id_to_proxy_name: &HashMap<String, String>,
    owned_graces: &[(String, u64)],
    is_soft_degraded_failover: bool,
    primary_departed_name: Option<&str>,
    fallback_new_label: &str,
    plan_expected_proxy: &str,
    plan_origin: crate::watchdog::chain_runtime::PendingSelectorOrigin,
) -> (usize, bool) {
    if owned_graces.is_empty() {
        return (0, false);
    }
    if state.last_manual_clear_pin_seq() > origin_ownership_seq {
        for (_, gid) in owned_graces {
            state.remove_preaccel_smooth_return_grace(*gid);
        }
        return (0, false);
    }
    if matches!(final_selection, LivePreAccelSelection::ControllerUnavailable) {
        let (_, superseded) = state.chain_runtime.mark_selector_write_with_plan(
            session_id,
            plan_expected_proxy,
            crate::watchdog::chain_runtime::PendingSelectorPlan {
                attempt_id: 0,
                origin: plan_origin,
                origin_ownership_seq,
                inhibitions: Vec::new(),
                pending_quarantines: Vec::new(),
                owned_graces: owned_graces
                    .iter()
                    .map(|(departed_relay_name, grace_id)| {
                        let fp = enabled_relays
                            .iter()
                            .find(|r| {
                                id_to_proxy_name
                                    .get(&r.id)
                                    .map(String::as_str)
                                    .unwrap_or(r.name.trim())
                                    == departed_relay_name.as_str()
                            })
                            .map(crate::commands::preaccel_relay_endpoint_fingerprint);
                        crate::watchdog::chain_runtime::OwnedPendingGrace {
                            departed_relay_name: departed_relay_name.clone(),
                            grace_id: *grace_id,
                            is_soft_degraded_failover,
                            dial_fingerprint: fp,
                        }
                    })
                    .collect(),
                hard_drain_entries: Vec::new(),
                restore_prior_direct:
                    crate::watchdog::chain_runtime::RestorePriorDirectKind::None,
                owed_direct_teardown: false,
                drain_retry_count: 0,
                created_at: Some(std::time::Instant::now()),
            },
        );
        for stale_gid in superseded {
            state.remove_preaccel_smooth_return_grace(stale_gid);
        }
        state.watchdog_wake_notify.notify_one();
        return (0, false);
    }
    let active_set: HashSet<String> = final_selection.active_proxy_names().into_iter().collect();
    let landing_label = match final_selection {
        LivePreAccelSelection::DirectSelectedRelay(a)
        | LivePreAccelSelection::FallbackSingleRelay(a) => Some(a.as_str()),
        LivePreAccelSelection::FallbackLoadBalance(lbs) if !lbs.is_empty() => {
            Some(PREACCEL_LB_GROUP)
        }
        LivePreAccelSelection::ConfirmedDirect => Some("DIRECT"),
        LivePreAccelSelection::FallbackLoadBalance(_)
        | LivePreAccelSelection::ControllerUnavailable => None,
    };
    let mut confirmed_count = 0usize;
    let mut primary_protected = false;
    for (departed_name, gid) in owned_graces {
        if !active_set.contains(departed_name) {
            let protected = state.confirm_preaccel_smooth_return_grace(*gid, landing_label)
                || if is_soft_degraded_failover {
                    state
                        .record_preaccel_soft_failover_grace(
                            session_id,
                            departed_name.clone(),
                            landing_label.unwrap_or(fallback_new_label).to_string(),
                        )
                        .is_some()
                } else {
                    state
                        .record_preaccel_smooth_return_grace(
                            session_id,
                            departed_name.clone(),
                            landing_label.unwrap_or(fallback_new_label).to_string(),
                        )
                        .is_some()
                };
            if protected {
                confirmed_count += 1;
                if primary_departed_name.is_some_and(|p| p == departed_name.as_str()) {
                    primary_protected = true;
                }
            }
        } else {
            state.remove_preaccel_smooth_return_grace(*gid);
        }
    }
    (confirmed_count, primary_protected)
}

/// Shared post-reload / post-emergency-PIN carrier settlement helper used by BOTH normal L2
/// auto-failover AND readable `EmergencyPinReadback::LandedOther` branches so runtime pointer sync,
/// departed hard-fault storm reset + structured per-target zombie draining, unsettled debt handoff,
/// persistent degraded-DIRECT debt, and post-drain version-fenced grace retirement follow one
/// single source of truth.
///
/// NOTE: Owned soft-grace reservations are intentionally kept in provisional reserved state during
/// draining and finalized ONCE against the FINAL post-drain readback via
/// `finalize_ctrl_owned_soft_graces_for_final_selection` (never prematurely destroyed or confirmed
/// on a stale pre-drain readback).
#[allow(clippy::too_many_arguments)]
async fn settle_ctrl_post_reload_carriers(
    state: &AppState,
    selection: &LivePreAccelSelection,
    observed_ver: crate::commands::TopologyVersion,
    observed_at: std::time::Instant,
    enabled_relays: &[PreAccelRelay],
    id_to_proxy_name: &HashMap<String, String>,
    hard_faulty_to_drain: &[String],
    live_active_relays: &[String],
    prev_was_degraded_direct: bool,
    drain_label: &str,
) -> Option<String> {
    let session_id = if observed_ver.core_session_id != 0 {
        observed_ver.core_session_id
    } else {
        state.last_known_core_session_id()
    };
    let active_set: HashSet<String> = selection.active_proxy_names().into_iter().collect();
    let (actual_proxy, on_relay) = match selection {
        LivePreAccelSelection::DirectSelectedRelay(a) => {
            state
                .chain_runtime
                .sync_active_relay_selection_only(a.clone(), true);
            (Some(a.clone()), true)
        }
        LivePreAccelSelection::FallbackSingleRelay(a) => {
            state
                .chain_runtime
                .sync_active_relay_selection_only(a.clone(), false);
            (Some(a.clone()), true)
        }
        LivePreAccelSelection::FallbackLoadBalance(lbs) => {
            state.chain_runtime.sync_non_relay_selection(false);
            (None, !lbs.is_empty())
        }
        LivePreAccelSelection::ConfirmedDirect => {
            state.chain_runtime.sync_non_relay_selection(true);
            (None, false)
        }
        LivePreAccelSelection::ControllerUnavailable => (None, false),
    };
    let mut hard_to_drain: Vec<String> = hard_faulty_to_drain
        .iter()
        .filter(|name| {
            if name.as_str() == PREACCEL_DEGRADED_DIRECT_TOKEN {
                on_relay
            } else {
                !active_set.contains(name.as_str())
            }
        })
        .cloned()
        .collect();
    if prev_was_degraded_direct && !on_relay {
        // Still on DIRECT (or empty LB) — NEVER drop the degraded-DIRECT teardown responsibility!
        // Mint a monotonic sequence so a delayed earlier same-session `clear_pin` can never wipe
        // this newly recorded DIRECT teardown debt!
        state
            .chain_runtime
            .mark_owed_degraded_direct_teardown_with_seq(
                session_id,
                state.next_preaccel_guard_ownership_seq(),
            );
        state.watchdog_wake_notify.notify_one();
    } else if prev_was_degraded_direct
        && on_relay
        && !hard_to_drain
            .iter()
            .any(|n| n == PREACCEL_DEGRADED_DIRECT_TOKEN)
    {
        hard_to_drain.push(PREACCEL_DEGRADED_DIRECT_TOKEN.to_string());
    }
    // Retire stale confirmed graces on the active landing carrier(s) immediately, while keeping
    // departed hard-relay grace retirement strictly AFTER structured zombie drain settles!
    let active_carriers_vec: Vec<String> = active_set.iter().cloned().collect();
    if !active_carriers_vec.is_empty() && state.is_routing_version(observed_ver) {
        state.remove_confirmed_preaccel_graces_for_relays_in_session_before(
            session_id,
            &active_carriers_vec,
            observed_at,
        );
    }
    if !hard_to_drain.is_empty() {
        let affected: HashSet<String> = hard_to_drain.iter().cloned().collect();
        let mut departed_egresses: Vec<&str> = Vec::new();
        if on_relay
            && prev_was_degraded_direct
            && hard_to_drain
                .iter()
                .any(|n| n == PREACCEL_DEGRADED_DIRECT_TOKEN)
        {
            departed_egresses.push("DIRECT");
        }
        for name in &hard_to_drain {
            if name != PREACCEL_DEGRADED_DIRECT_TOKEN
                && live_active_relays.iter().any(|live| live == name)
                && !departed_egresses.contains(&name.as_str())
            {
                departed_egresses.push(name.as_str());
            }
        }
        if state.has_applied_routing() {
            state.reset_relay_path_storms_with_departed_list(&affected, &departed_egresses);
        } else {
            state.reset_all_session_storms_after_relay_failover();
        }
        let drain_out = drain_zombie_connections_for_faulty_relays_detailed(
            state,
            &hard_to_drain,
            actual_proxy.as_deref(),
            &departed_egresses,
            drain_label,
            Some(observed_ver),
        )
        .await;
        if state.is_routing_version(observed_ver) && !drain_out.settled_concrete_relays.is_empty() {
            state.remove_confirmed_preaccel_graces_for_relays_in_session_before(
                session_id,
                &drain_out.settled_concrete_relays,
                observed_at,
            );
        }
        if !drain_out.unsettled_concrete_relays.is_empty() {
            enqueue_unsettled_ctrl_hard_debt(
                state,
                session_id,
                &drain_out.unsettled_concrete_relays,
                live_active_relays,
                enabled_relays,
                id_to_proxy_name,
                observed_at,
            );
        }
        if prev_was_degraded_direct && on_relay {
            if drain_out.settled_degraded_direct
                && !drain_out.had_direct_error
                && state.is_routing_version(observed_ver)
            {
                state
                    .chain_runtime
                    .clear_owed_degraded_direct_teardown(session_id);
            } else {
                state
                    .chain_runtime
                    .mark_owed_degraded_direct_teardown_with_seq(
                        session_id,
                        state.next_preaccel_guard_ownership_seq(),
                    );
                state.watchdog_wake_notify.notify_one();
            }
        }
    }
    actual_proxy
}

/// Verify that `target_relay_id` is still present, healthy, non-collapsed, non-debouncing, and
/// not flagged hard-unhealthy in live runtime guidance under a single linearized `storage.lock()`
/// snapshot framed by `ep_before == ep_after` so a stale judgment can NEVER be stamped with a
/// newer health publish epoch. Returns `Some(ep_before)` when clean, `None` when stale/degraded.
fn verify_preaccel_target_still_clean_with_epoch(
    state: &AppState,
    target_relay_id: &str,
    expected_relay_order: Option<&[(String, i32, String)]>,
) -> Option<u64> {
    let db = state.storage.lock().ok()?;
    let ep_before = state.preaccel_health_publish_epoch();
    let mut relays = db.list_preaccel_relays(true).ok()?;
    relays.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
    if let Some(expected_order) = expected_relay_order
        && snapshot_enabled_relay_order_and_fps(&relays) != expected_order
    {
        return None;
    }
    let debouncing = state.snapshot_active_low_down_debounce_relay_ids();
    if debouncing.contains(target_relay_id) {
        return None;
    }
    let fresh_target = relays.iter().find(|r| r.id == target_relay_id)?;
    if is_relay_degraded_in_pool(fresh_target, &relays)
        || is_relay_throughput_collapsed(fresh_target)
    {
        return None;
    }
    let fresh_names = build_compiled_preaccel_relay_id_to_name(&relays);
    let fresh_proxy_name = fresh_names
        .get(&fresh_target.id)
        .map(String::as_str)
        .unwrap_or(fresh_target.name.trim());
    if state
        .chain_runtime
        .live_preaccel_relay_guidance(Duration::from_secs(600))
        .is_some_and(|g| g.hard_unhealthy_relay_names.contains(fresh_proxy_name))
    {
        return None;
    }
    if state.preaccel_health_publish_epoch() != ep_before {
        return None;
    }
    Some(ep_before)
}

/// Atomically re-read the latest on-disk `config.json` under the short cross-process config write
/// lock, verify fail-closed INSIDE `storage.lock()` that neither `preaccel` (including
/// `write_revision`), SQLite enabled relay order/dial-identities, target health/debounce/runtime
/// guidance, nor `preaccel_health_publish_epoch` changed concurrently, apply ONLY our owned relay
/// selection fields on top of the latest disk config, bump `write_revision`, save, publish
/// `state.config`, and return `(committed_cfg, written_rev, written_preaccel_bytes, health_epoch)`.
fn commit_preaccel_auto_selection_if_unmodified_verified(
    state: &AppState,
    prev_cfg: &AppConfig,
    expected_relay_order: &[(String, i32, String)],
    target_relay: &PreAccelRelay,
    require_target_healthy_and_non_debouncing: bool,
) -> Result<Option<(AppConfig, u64, Vec<u8>, u64)>, String> {
    let _cfg_lock = catcloud_core::process_guard::acquire_config_write_lock(
        &state.paths.root_data_dir,
        Duration::from_secs(3),
    )
    .map_err(|e| e.to_string())?;
    let mut latest_disk_cfg = config::load_or_default(&state.paths).map_err(|e| e.to_string())?;
    if latest_disk_cfg.preaccel.write_revision != prev_cfg.preaccel.write_revision {
        return Ok(None);
    }
    let (Ok(disk_preaccel), Ok(prev_preaccel)) = (
        serde_json::to_vec(&latest_disk_cfg.preaccel),
        serde_json::to_vec(&prev_cfg.preaccel),
    ) else {
        return Ok(None);
    };
    if disk_preaccel != prev_preaccel {
        return Ok(None);
    }
    // Hold `storage.lock()` across BOTH the linearized DB+debounce+runtime health check AND the
    // sub-millisecond local `config.json` + `state.config` commit (strict lock order:
    // `config_write.lock -> storage.lock -> relay_low_down_streaks / chain_runtime / config.write`)
    // so no in-process `pool_maintenance` or `bench` commit can interleave between health proof
    // and config commit!
    let Ok(db) = state.storage.lock() else {
        return Ok(None);
    };
    let Ok(mut latest_relays) = db.list_preaccel_relays(true) else {
        return Ok(None);
    };
    latest_relays.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
    if snapshot_enabled_relay_order_and_fps(&latest_relays) != expected_relay_order {
        return Ok(None);
    }
    let verified_health_epoch = state.preaccel_health_publish_epoch();
    if require_target_healthy_and_non_debouncing {
        let debouncing_now = state.snapshot_active_low_down_debounce_relay_ids();
        if debouncing_now.contains(&target_relay.id) {
            return Ok(None);
        }
        let Some(fresh_target) = latest_relays.iter().find(|r| r.id == target_relay.id) else {
            return Ok(None);
        };
        if is_relay_degraded_in_pool(fresh_target, &latest_relays)
            || is_relay_throughput_collapsed(fresh_target)
        {
            return Ok(None);
        }
        let fresh_names = build_compiled_preaccel_relay_id_to_name(&latest_relays);
        let fresh_proxy_name = fresh_names
            .get(&fresh_target.id)
            .map(String::as_str)
            .unwrap_or(fresh_target.name.trim());
        if state
            .chain_runtime
            .live_preaccel_relay_guidance(Duration::from_secs(600))
            .is_some_and(|g| g.hard_unhealthy_relay_names.contains(fresh_proxy_name))
        {
            return Ok(None);
        }
        // Fail closed if an asynchronous runtime-only health publication (e.g. watchdog blackhole)
        // advanced `preaccel_health_publish_epoch` between our snapshot and disk commit.
        if state.preaccel_health_publish_epoch() != verified_health_epoch {
            return Ok(None);
        }
    }
    apply_preaccel_relay_selection_to_config(&mut latest_disk_cfg, Some(target_relay), None);
    let written_rev = latest_disk_cfg.preaccel.bump_write_revision();
    let written_preaccel_bytes =
        serde_json::to_vec(&latest_disk_cfg.preaccel).map_err(|e| e.to_string())?;
    config::save(&state.paths, &latest_disk_cfg).map_err(|e| e.to_string())?;
    if let Ok(mut guard) = state.config.write() {
        *guard = Arc::new(latest_disk_cfg.clone());
    }
    Ok(Some((
        latest_disk_cfg,
        written_rev,
        written_preaccel_bytes,
        verified_health_epoch,
    )))
}

/// Roll back disk `config.json`'s `preaccel` section to `prev_cfg.preaccel` under the short
/// cross-process config write lock ONLY when on-disk `preaccel.write_revision == written_rev` AND
/// full serialized `preaccel` bytes still equal `written_preaccel_bytes` (preserving concurrent
/// non-preaccel edits and advancing `write_revision` monotonically).
fn rollback_preaccel_config_if_unmodified(
    state: &AppState,
    prev_cfg: &Arc<AppConfig>,
    written_rev: u64,
    written_preaccel_bytes: &[u8],
) -> PreAccelRollbackOutcome {
    let Ok(_cfg_lock) = catcloud_core::process_guard::acquire_config_write_lock(
        &state.paths.root_data_dir,
        Duration::from_secs(3),
    ) else {
        return PreAccelRollbackOutcome::Failed;
    };
    if !state.paths.config_path.is_file() {
        return PreAccelRollbackOutcome::Failed;
    }
    let Ok(mut disk_cfg) = config::load_or_default(&state.paths) else {
        return PreAccelRollbackOutcome::Failed;
    };
    let Ok(disk_preaccel) = serde_json::to_vec(&disk_cfg.preaccel) else {
        return PreAccelRollbackOutcome::Failed;
    };
    if disk_cfg.preaccel.write_revision != written_rev || disk_preaccel != written_preaccel_bytes {
        if let Ok(mut guard) = state.config.write() {
            *guard = Arc::new(disk_cfg);
        }
        return PreAccelRollbackOutcome::SupersededByExternalWrite;
    }
    let mut restored_preaccel = prev_cfg.preaccel.clone();
    restored_preaccel.write_revision = written_rev.wrapping_add(1).max(1);
    disk_cfg.preaccel = restored_preaccel;
    if config::save(&state.paths, &disk_cfg).is_err() {
        return PreAccelRollbackOutcome::Failed;
    }
    if let Ok(mut guard) = state.config.write() {
        *guard = Arc::new(disk_cfg);
    }
    PreAccelRollbackOutcome::RolledBack
}

/// Conditional cross-process-locked rollback for manual desktop relay selection (including optional
/// SQLite priority promotion): rolls back SQLite priorities FIRST and aborts without writing
/// `config.json` on DB failure to avoid split-brain state, while preserving concurrent non-preaccel
/// edits and never clobbering newer external preaccel commits.
fn rollback_preaccel_manual_selection_if_unmodified(
    state: &AppState,
    prev_cfg: &Arc<AppConfig>,
    written_rev: u64,
    written_preaccel_bytes: &[u8],
    prev_priorities: Option<&[(String, i32)]>,
    written_priorities: Option<&[(String, i32)]>,
) -> PreAccelRollbackOutcome {
    let Ok(_cfg_lock) = catcloud_core::process_guard::acquire_config_write_lock(
        &state.paths.root_data_dir,
        Duration::from_secs(3),
    ) else {
        return PreAccelRollbackOutcome::Failed;
    };
    if !state.paths.config_path.is_file() {
        return PreAccelRollbackOutcome::Failed;
    }
    let Ok(mut disk_cfg) = config::load_or_default(&state.paths) else {
        return PreAccelRollbackOutcome::Failed;
    };
    let Ok(disk_preaccel) = serde_json::to_vec(&disk_cfg.preaccel) else {
        return PreAccelRollbackOutcome::Failed;
    };
    if disk_cfg.preaccel.write_revision != written_rev || disk_preaccel != written_preaccel_bytes {
        if let Ok(mut guard) = state.config.write() {
            *guard = Arc::new(disk_cfg);
        }
        return PreAccelRollbackOutcome::SupersededByExternalWrite;
    }
    if let (Some(prev_p), Some(written_p)) = (prev_priorities, written_priorities) {
        let Ok(db) = state.storage.lock() else {
            return PreAccelRollbackOutcome::Failed;
        };
        let Ok(cur_p) = db.list_preaccel_relay_priorities() else {
            return PreAccelRollbackOutcome::Failed;
        };
        if cur_p != written_p {
            if let Ok(mut guard) = state.config.write() {
                *guard = Arc::new(disk_cfg);
            }
            return PreAccelRollbackOutcome::SupersededByExternalWrite;
        }
        if db.restore_preaccel_relay_priorities_atomic(prev_p).is_err() {
            return PreAccelRollbackOutcome::Failed;
        }
    }
    let mut restored_preaccel = prev_cfg.preaccel.clone();
    restored_preaccel.write_revision = written_rev.wrapping_add(1).max(1);
    disk_cfg.preaccel = restored_preaccel;
    if config::save(&state.paths, &disk_cfg).is_err() {
        if let Some(written_p) = written_priorities {
            if let Ok(db) = state.storage.lock() {
                let _ = db.restore_preaccel_relay_priorities_atomic(written_p);
            }
        }
        return PreAccelRollbackOutcome::Failed;
    }
    if let Ok(mut guard) = state.config.write() {
        *guard = Arc::new(disk_cfg);
    }
    PreAccelRollbackOutcome::RolledBack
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
        | LivePreAccelSelection::ConfirmedDirect
        | LivePreAccelSelection::ControllerUnavailable => {}
    }

    (configured_primary, configured_primary, false)
}

/// Partition departed relays during automatic failover into:
/// - `hard_faulty_to_drain`: relays with confirmed outage, E2E blackhole, live controller history
///   timeout/high-latency, throughput collapse (`< 1.0 Mbps` / `0.0` sentinel), relative high
///   latency (`>= 100 ms`), or `PREACCEL_DEGRADED_DIRECT_TOKEN` — these MUST be immediately drained.
/// - `soft_departed_to_grace`: relays degraded ONLY by moderate, non-collapsed throughput
///   (`>= 1.0 Mbps` all measured directions, `< 3.0 Mbps` on at least one) with healthy live
///   latency and zero blackhole/outage evidence — new dials move to the healthier backup while
///   existing healthy streams drain gracefully under a smooth-return grace window.
pub(crate) fn partition_failover_departed_relays(
    candidates: &[String],
    enabled_relays: &[PreAccelRelay],
    id_to_proxy_name: &HashMap<String, String>,
    hard_unhealthy_live_names: &HashSet<String>,
    live_faulty_history_names: &HashSet<String>,
    keep_proxy_name: Option<&str>,
) -> (Vec<String>, Vec<String>) {
    let keep = keep_proxy_name
        .map(str::trim)
        .filter(|s| !is_preaccel_control_proxy_name(s));
    let name_to_relay: HashMap<&str, &PreAccelRelay> = enabled_relays
        .iter()
        .map(|r| {
            let compiled = id_to_proxy_name
                .get(&r.id)
                .map(String::as_str)
                .unwrap_or(r.name.trim());
            (compiled, r)
        })
        .collect();

    let mut hard_faulty = Vec::new();
    let mut soft_grace = Vec::new();
    let mut seen: HashSet<&str> = HashSet::new();

    for raw in candidates {
        let name = raw.trim();
        if name.is_empty() || !seen.insert(name) {
            continue;
        }
        if name == PREACCEL_DEGRADED_DIRECT_TOKEN {
            hard_faulty.push(name.to_string());
            continue;
        }
        if is_preaccel_control_proxy_name(name) || Some(name) == keep {
            continue;
        }
        // Positive hard-evidence gate (tri-state safe: HardVerified vs SoftVerified/Unknown):
        // ONLY immediately hard-drain relays with explicit hard-fault evidence (live outage /
        // blackhole / collapse in runtime guidance, fresh faulty Mihomo history, or persisted
        // throughput collapse `< 1.0 Mbps` / relative high latency `>= 100 ms`). Relays that are
        // either positively soft-degraded OR merely lacking a second-direction baseline (Unknown,
        // non-collapsed, low/unknown RTT) receive a bounded 5-minute graceful drain window where
        // new dials leave immediately while subsequent confirmed outage/collapse breaks through.
        let is_confirmed_hard = hard_unhealthy_live_names.contains(name)
            || live_faulty_history_names.contains(name)
            || name_to_relay
                .get(name)
                .is_some_and(|r| is_relay_hard_degraded_in_pool(r, enabled_relays));
        if is_confirmed_hard {
            hard_faulty.push(name.to_string());
        } else {
            soft_grace.push(name.to_string());
        }
    }

    (hard_faulty, soft_grace)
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
    let empty = HashSet::new();
    select_failover_backup_relay_id_excluding(
        enabled_relays,
        current_primary,
        low_down_debouncing_ids,
        &empty,
        batch_ctx,
    )
}

/// Same as `select_failover_backup_relay_id`, but excludes `excluded_relay_ids` ONLY from the
/// candidate list while keeping the full `enabled_relays` pool intact for relative pool latency /
/// degradation baselines (`is_relay_high_latency_degraded`, `is_relay_degraded_in_pool`).
pub(crate) fn select_failover_backup_relay_id_excluding(
    enabled_relays: &[PreAccelRelay],
    current_primary: &PreAccelRelay,
    low_down_debouncing_ids: &HashSet<String>,
    excluded_relay_ids: &HashSet<String>,
    batch_ctx: Option<&RelayBatchFailoverContext>,
) -> Option<String> {
    let require_fresh_batch_healthy = batch_ctx.is_some_and(|ctx| {
        ctx.batch_no_fresh_bidirectional_healthy
            && ctx.moderate_non_collapsed_relay_ids.contains(&current_primary.id)
            && !is_relay_throughput_collapsed(current_primary)
            && !is_relay_high_latency_degraded(current_primary, enabled_relays)
    });

    let mut healthy_candidates: Vec<&PreAccelRelay> = enabled_relays
        .iter()
        .filter(|r| {
            r.enabled
                && r.id != current_primary.id
                && !low_down_debouncing_ids.contains(&r.id)
                && !batch_ctx
                    .is_some_and(|ctx| ctx.debounced_this_batch_relay_ids.contains(&r.id))
                && !excluded_relay_ids.contains(&r.id)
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

    // Strictly snapshot SQLite relays + debounce flags + fingerprint-verified batch soft-hold
    // INSIDE a single `storage.lock()` (strict lock order `storage -> streaks / soft_hold`),
    // ensuring edited relay endpoints never inherit stale soft-hold protection from an older generation.
    let (mut enabled_relays, mut debouncing_relay_ids, soft_hold_relay_ids) =
        match state.storage.lock() {
            Ok(db) => {
                let relays = db.list_preaccel_relays(true).unwrap_or_default();
                let debouncing = state.snapshot_active_low_down_debounce_relay_ids();
                let soft_hold = state.snapshot_relay_batch_soft_hold_ids_for_relays(
                    &relays,
                    crate::commands::state::RELAY_BATCH_SOFT_HOLD_TTL,
                );
                (relays, debouncing, soft_hold)
            }
            Err(_) => return None,
        };
    if let Some(ctx) = batch_ctx {
        debouncing_relay_ids.extend(ctx.debounced_this_batch_relay_ids.iter().cloned());
    }
    let inherited_soft_hold_ctx = if batch_ctx.is_none() && !soft_hold_relay_ids.is_empty() {
        Some(RelayBatchFailoverContext {
            fresh_healthy_relay_ids: HashSet::new(),
            moderate_non_collapsed_relay_ids: soft_hold_relay_ids,
            batch_no_fresh_bidirectional_healthy: true,
            ..Default::default()
        })
    } else {
        None
    };
    let effective_batch_ctx = batch_ctx.or(inherited_soft_hold_ctx.as_ref());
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

    let pre_await_relay_snapshot = snapshot_enabled_relay_order_and_fps(&enabled_relays);
    let host_selection = select_physical_host_relays(&enabled_relays);
    let in_two_layer_lb = crate::commands::tray_runtime::is_preaccel_pool_lb_effective(
        prev_cfg.preaccel.dispatch_strategy,
        explicit_active_id,
        &enabled_relays,
        host_selection.distinct_host_count,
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
            // Only perform live LB demotion when controller readback actually confirms active LB
            // membership — NEVER guess membership from DB `primary_host_relays` when controller is
            // unreachable, and scan the REAL active LB members so promoted secondaries are covered.
            let LivePreAccelSelection::FallbackLoadBalance(ref pre_lb_live_members) =
                live_selection
            else {
                return None;
            };
            let pre_lb_live_set: HashSet<&str> =
                pre_lb_live_members.iter().map(String::as_str).collect();
            let mut degraded_lb_members: Vec<String> = Vec::new();
            let mut degraded_lb_proxy_names: Vec<String> = Vec::new();
            let mut degraded_lb_relay_ids: Vec<String> = Vec::new();
            for r in &enabled_relays {
                let compiled_name = id_to_proxy_name
                    .get(&r.id)
                    .cloned()
                    .unwrap_or_else(|| r.name.trim().to_string());
                if !pre_lb_live_set.contains(compiled_name.as_str()) {
                    continue;
                }
                if is_relay_degraded_in_pool(r, &enabled_relays) {
                    let reason = describe_relay_degradation_reason(r, &enabled_relays)
                        .unwrap_or_else(|| "性能劣化".to_string());
                    degraded_lb_members.push(format!("「{}」({reason})", r.name));
                    degraded_lb_proxy_names.push(compiled_name);
                    degraded_lb_relay_ids.push(r.id.clone());
                }
            }
            if !degraded_lb_members.is_empty() {
                let lb_hard_guidance = state
                    .chain_runtime
                    .live_preaccel_relay_guidance(Duration::from_secs(600))
                    .map(|g| g.hard_unhealthy_relay_names)
                    .unwrap_or_default();
                let lb_live_faulty_history =
                    query_live_faulty_relay_names_from_history(state, &degraded_lb_proxy_names)
                        .await;
                let (hard_lb_drain, soft_lb_grace) = partition_failover_departed_relays(
                    &degraded_lb_proxy_names,
                    &enabled_relays,
                    &id_to_proxy_name,
                    &lb_hard_guidance,
                    &lb_live_faulty_history,
                    None,
                );
                let lb_origin_ownership_seq = state.current_preaccel_guard_ownership_seq();
                let lb_session_id = state.routing_snapshot().0.core_session_id;
                let mut owned_lb_graces: Vec<(String, u64)> = Vec::new();
                if !soft_lb_grace.is_empty() {
                    for soft_name in &soft_lb_grace {
                        let Some(gid) = state.reserve_preaccel_soft_failover_grace(
                            lb_session_id,
                            soft_name.clone(),
                            PREACCEL_LB_GROUP.to_string(),
                        ) else {
                            for (_, prev_gid) in owned_lb_graces {
                                state.remove_preaccel_smooth_return_grace(prev_gid);
                            }
                            tracing::warn!(
                                trigger_source,
                                relay = %soft_name,
                                "failed to reserve soft-failover grace before LB demotion (cap/session); deferring"
                            );
                            return None;
                        };
                        owned_lb_graces.push((soft_name.clone(), gid));
                    }
                    if tokio::time::timeout(
                        Duration::from_secs(3),
                        state.preaccel_hold_drain_barrier.write(),
                    )
                    .await
                    .is_err()
                    {
                        for (_, gid) in owned_lb_graces {
                            state.remove_preaccel_smooth_return_grace(gid);
                        }
                        tracing::warn!(
                            trigger_source,
                            "timed out waiting for preaccel_hold_drain_barrier before LB soft demotion; deferring"
                        );
                        return None;
                    }
                }
                if !hard_lb_drain.is_empty() {
                    state.suppress_planned_closes();
                }
                let lb_reload_ok =
                    trigger_reload_if_running_with_options(app, state, false, false)
                        .await
                        .is_some_and(|o| !o.rejected);
                if !lb_reload_ok {
                    for (_, gid) in owned_lb_graces {
                        state.remove_preaccel_smooth_return_grace(gid);
                    }
                    return None;
                }
                let post_lb_observed_at = std::time::Instant::now();
                let post_lb_ver = state.routing_snapshot().0;
                let post_lb_session_id = if post_lb_ver.core_session_id != 0 {
                    post_lb_ver.core_session_id
                } else {
                    state.last_known_core_session_id()
                };
                let post_lb_selection =
                    resolve_live_preaccel_selection(state, &enabled_relays, &id_to_proxy_name)
                        .await;
                if matches!(post_lb_selection, LivePreAccelSelection::ControllerUnavailable) {
                    state.request_preaccel_health_recheck();
                    // Reload was accepted yet post-reload membership readback is temporarily
                    // unavailable: NEVER treat unknown as empty (which would mis-drain still-active
                    // LB relays) and NEVER drop reserved graces or hard-drain candidates (attach
                    // both with exact active-before provenance & dial fingerprints to
                    // `PendingSelectorPlan` so `reconcile_selector` settles against reality).
                    if state.last_manual_clear_pin_seq() > lb_origin_ownership_seq {
                        for (_, gid) in owned_lb_graces {
                            state.remove_preaccel_smooth_return_grace(gid);
                        }
                    } else if !owned_lb_graces.is_empty() || !hard_lb_drain.is_empty() {
                        let observed_now = std::time::Instant::now();
                        let hard_entries: Vec<crate::watchdog::chain_runtime::PendingHardDrainEntry> =
                            hard_lb_drain
                                .iter()
                                .filter(|n| n.as_str() != PREACCEL_DEGRADED_DIRECT_TOKEN)
                                .map(|n| {
                                    let fp = enabled_relays
                                        .iter()
                                        .find(|r| {
                                            id_to_proxy_name
                                                .get(&r.id)
                                                .map(String::as_str)
                                                .unwrap_or(r.name.trim())
                                                == n.as_str()
                                        })
                                        .map(crate::commands::preaccel_relay_endpoint_fingerprint);
                                    crate::watchdog::chain_runtime::PendingHardDrainEntry {
                                        relay_name: n.clone(),
                                        was_active_before: pre_lb_live_set.contains(n.as_str()),
                                        observed_at: observed_now,
                                        dial_fingerprint: fp,
                                    }
                                })
                                .collect();
                        let (_, superseded) = state.chain_runtime.mark_selector_write_with_plan(
                            post_lb_session_id,
                            PREACCEL_FALLBACK_GROUP,
                            crate::watchdog::chain_runtime::PendingSelectorPlan {
                                attempt_id: 0,
                                origin: crate::watchdog::chain_runtime::PendingSelectorOrigin::CtrlReload,
                                origin_ownership_seq: lb_origin_ownership_seq,
                                inhibitions: Vec::new(),
                                pending_quarantines: Vec::new(),
                                owned_graces: owned_lb_graces
                                    .into_iter()
                                    .map(|(departed_relay_name, grace_id)| {
                                        let fp = enabled_relays
                                            .iter()
                                            .find(|r| {
                                                id_to_proxy_name
                                                    .get(&r.id)
                                                    .map(String::as_str)
                                                    .unwrap_or(r.name.trim())
                                                    == departed_relay_name.as_str()
                                            })
                                            .map(crate::commands::preaccel_relay_endpoint_fingerprint);
                                        crate::watchdog::chain_runtime::OwnedPendingGrace {
                                            departed_relay_name,
                                            grace_id,
                                            is_soft_degraded_failover: true,
                                            dial_fingerprint: fp,
                                        }
                                    })
                                    .collect(),
                                hard_drain_entries: hard_entries,
                                restore_prior_direct:
                                    crate::watchdog::chain_runtime::RestorePriorDirectKind::None,
                                owed_direct_teardown: false,
                                drain_retry_count: 0,
                                created_at: Some(observed_now),
                            },
                        );
                        for stale_gid in superseded {
                            state.remove_preaccel_smooth_return_grace(stale_gid);
                        }
                        state.watchdog_wake_notify.notify_one();
                    }
                    state.log_app_event(
                        "warning",
                        "国内提速",
                        &format!(
                            "{trigger_source}多云均衡池重编译已受理但控制器回读暂不可达，暂延后旧连接清理与离场结算待下轮对账"
                        ),
                    );
                    return None;
                }
                let post_lb_active = post_lb_selection.active_proxy_names();
                let post_lb_active_set: HashSet<&str> =
                    post_lb_active.iter().map(String::as_str).collect();
                if matches!(post_lb_selection, LivePreAccelSelection::ConfirmedDirect) {
                    state.chain_runtime.sync_non_relay_selection(true);
                }
                // Keep `owned_lb_graces` in provisional reserved state during hard-fault draining
                // and finalize ONCE against the FINAL post-drain readback!
                let confirmed_hard_lb_drain: Vec<String> = hard_lb_drain
                    .into_iter()
                    .filter(|name| !post_lb_active_set.contains(name.as_str()))
                    .collect();
                if !confirmed_hard_lb_drain.is_empty() {
                    let lb_hard_affected: HashSet<String> =
                        confirmed_hard_lb_drain.iter().cloned().collect();
                    let lb_hard_departed: Vec<&str> = confirmed_hard_lb_drain
                        .iter()
                        .filter(|name| pre_lb_live_set.contains(name.as_str()))
                        .map(String::as_str)
                        .collect();
                    if !lb_hard_departed.is_empty() {
                        state.reset_relay_path_storms_with_departed_list(
                            &lb_hard_affected,
                            &lb_hard_departed,
                        );
                    }
                    // NEVER delete graces before drain completes! Retire confirmed graces ONLY for
                    // targets that positively settled under the same routing version, and hand off
                    // any unsettled targets to bounded deferred hard-drain debt.
                    let lb_drain_out = drain_zombie_connections_for_faulty_relays_detailed(
                        state,
                        &confirmed_hard_lb_drain,
                        None,
                        &lb_hard_departed,
                        &format!("{trigger_source}将劣化中转移出多云均衡主池"),
                        Some(post_lb_ver),
                    )
                    .await;
                    if state.is_routing_version(post_lb_ver)
                        && !lb_drain_out.settled_concrete_relays.is_empty()
                    {
                        state.remove_confirmed_preaccel_graces_for_relays_in_session_before(
                            post_lb_session_id,
                            &lb_drain_out.settled_concrete_relays,
                            post_lb_observed_at,
                        );
                    }
                    if !lb_drain_out.unsettled_concrete_relays.is_empty() {
                        enqueue_unsettled_ctrl_hard_debt(
                            state,
                            post_lb_session_id,
                            &lb_drain_out.unsettled_concrete_relays,
                            pre_lb_live_members,
                            &enabled_relays,
                            &id_to_proxy_name,
                            post_lb_observed_at,
                        );
                    }
                }
                // Re-query the live controller AFTER draining finishes and settle BOTH owned soft
                // graces AND degraded-member `low_down_streak` resets STRICTLY from the FINAL
                // verifiable carrier set (never clearing any streak on `ControllerUnavailable` or
                // for members still present in the final active set!).
                let lb_reverify = reverify_live_ctrl_landed_carriers_after_drain(
                    state,
                    &enabled_relays,
                    &id_to_proxy_name,
                    &post_lb_selection,
                )
                .await;
                let final_lb_sel = match lb_reverify {
                    PostDrainCarrierVerification::StableClean(sel) => sel,
                    PostDrainCarrierVerification::StableUnhealthy(sel) => {
                        state.watchdog_wake_notify.notify_one();
                        sel
                    }
                    PostDrainCarrierVerification::DriftedOrUnreadable(sel) => {
                        sync_chain_runtime_to_live_selection(state, &sel);
                        state.watchdog_wake_notify.notify_one();
                        sel
                    }
                };
                let (confirmed_soft_lb_count, _) =
                    finalize_ctrl_owned_soft_graces_for_final_selection(
                        state,
                        &final_lb_sel,
                        post_lb_session_id,
                        lb_origin_ownership_seq,
                        &enabled_relays,
                        &id_to_proxy_name,
                        &owned_lb_graces,
                        true,
                        None,
                        PREACCEL_LB_GROUP,
                        PREACCEL_FALLBACK_GROUP,
                        crate::watchdog::chain_runtime::PendingSelectorOrigin::CtrlReload,
                    );
                let final_lb_unreadable =
                    matches!(final_lb_sel, LivePreAccelSelection::ControllerUnavailable);
                let mut actually_departed_lb_count = 0usize;
                if !final_lb_unreadable {
                    let final_lb_active = final_lb_sel.active_proxy_names();
                    let final_lb_active_set: HashSet<&str> =
                        final_lb_active.iter().map(String::as_str).collect();
                    for rid in &degraded_lb_relay_ids {
                        let cname = id_to_proxy_name.get(rid).map(String::as_str).unwrap_or("");
                        if !final_lb_active_set.contains(cname) {
                            state.reset_relay_low_down_streak(rid);
                            actually_departed_lb_count += 1;
                        }
                    }
                }
                sync_running_global_preaccel_if_active(state, &prev_cfg).await;
                let drain_note = if final_lb_unreadable {
                    "已重编译但清理后控制器复读暂不可达，已保留在途流保护并移交看门狗对账（未清劣化计数）"
                } else if actually_departed_lb_count == 0 {
                    "已重编译，最终复读劣化成员仍在活跃池中（未签结移出、保留劣化计数）"
                } else if actually_departed_lb_count < degraded_lb_relay_ids.len() {
                    if confirmed_hard_lb_drain.is_empty() && confirmed_soft_lb_count > 0 {
                        "已自动重编译，部分劣化成员已移出均衡主池（保留在途健康长流 5 分钟平滑排空），其余仍留在活跃池中"
                    } else {
                        "已自动重编译，部分劣化成员已移出均衡主池，其余仍留在活跃池中"
                    }
                } else if confirmed_hard_lb_drain.is_empty() && confirmed_soft_lb_count > 0 {
                    "已自动重编译并移出均衡主池（保留在途健康长流 5 分钟平滑排空）"
                } else {
                    "已自动重编译并移出均衡主池（保留兜底）"
                };
                state.log_app_event(
                    "warning",
                    "国内提速",
                    &format!(
                        "{trigger_source}检测到多云均衡池内中转劣化：{}，{drain_note}",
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

    // Prefer healthy backup relays that are NOT confirmed hard-unhealthy/blackholed in fresh
    // runtime guidance and NOT currently under per-exit cross-cloud E2E return inhibition. Never
    // actively failover onto a relay already proven hard-unhealthy in live guidance!
    let live_hard_unhealthy_names = state
        .chain_runtime
        .live_preaccel_relay_guidance(Duration::from_secs(600))
        .map(|g| g.hard_unhealthy_relay_names)
        .unwrap_or_default();
    let live_hard_unhealthy_ids: HashSet<String> = enabled_relays
        .iter()
        .filter(|r| {
            let compiled = id_to_proxy_name
                .get(&r.id)
                .map(String::as_str)
                .unwrap_or(r.name.trim());
            live_hard_unhealthy_names.contains(compiled)
        })
        .map(|r| r.id.clone())
        .collect();
    let best_id = {
        let now_failover = std::time::Instant::now();
        let inhibited_relay_ids: HashSet<String> =
            if state.has_any_active_preaccel_exit_relay_inhibit(now_failover) {
                let db_snap = state.storage.try_lock().ok().and_then(|db| {
                    let nodes = db.list_nodes().ok()?;
                    let groups = db.list_multi_groups().ok()?;
                    Some((nodes, groups))
                });
                let inhibited_dks = if let Some((nodes, groups)) = db_snap {
                    let (_, topology) = state.routing_snapshot();
                    let partitioned_entries =
                        crate::commands::resolve_partitioned_preaccel_entry_host_keys(
                            &prev_cfg, &nodes, &groups, &topology,
                        );
                    state
                        .snapshot_partitioned_inhibited_relay_dial_keys(
                            &partitioned_entries,
                            now_failover,
                        )
                        .effective_for_primary_return()
                } else {
                    let empty_entries = HashSet::new();
                    state.snapshot_inhibited_relay_dial_keys_for_entries(
                        &empty_entries,
                        now_failover,
                    )
                };
                enabled_relays
                    .iter()
                    .filter(|r| {
                        let dk = format!(
                            "{}@{}",
                            r.id,
                            crate::commands::preaccel_relay_endpoint_fingerprint(r)
                        );
                        inhibited_dks.contains(&dk)
                    })
                    .map(|r| r.id.clone())
                    .collect()
            } else {
                HashSet::new()
            };
        let mut strict_excluded = live_hard_unhealthy_ids.clone();
        strict_excluded.extend(inhibited_relay_ids.iter().cloned());
        let preferred_pick = if !strict_excluded.is_empty() {
            select_failover_backup_relay_id_excluding(
                &enabled_relays,
                current_primary,
                &debouncing_relay_ids,
                &strict_excluded,
                effective_batch_ctx,
            )
        } else {
            None
        };
        preferred_pick.or_else(|| {
            if !live_hard_unhealthy_ids.is_empty() {
                select_failover_backup_relay_id_excluding(
                    &enabled_relays,
                    current_primary,
                    &debouncing_relay_ids,
                    &live_hard_unhealthy_ids,
                    effective_batch_ctx,
                )
            } else {
                select_failover_backup_relay_id(
                    &enabled_relays,
                    current_primary,
                    &debouncing_relay_ids,
                    effective_batch_ctx,
                )
            }
        })
    }?;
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

    let (cfg, written_rev, written_preaccel_bytes, written_health_epoch) =
        match commit_preaccel_auto_selection_if_unmodified_verified(
            state,
            &prev_cfg,
            &pre_await_relay_snapshot,
            best_relay,
            true,
        ) {
        Ok(Some(quad)) => quad,
        Ok(None) => {
            tracing::info!(
                trigger_source,
                "domestic preaccel config/relay order changed externally during auto-failover; aborting stale batch write"
            );
            return None;
        }
        Err(err) => {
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
    };

    let prev_confirmed_single_primary = matches!(
        &live_selection,
        LivePreAccelSelection::DirectSelectedRelay(live_name)
            | LivePreAccelSelection::FallbackSingleRelay(live_name)
            if live_name.trim() == old_proxy_name
    );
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
    let post_l2_actual_proxy: Option<String>;
    let primary_soft_grace_active: bool;
    let live_controller_active = state.adapter.has_live_controller().await;
    if live_controller_active {
        let mut faulty_to_drain: Vec<String> = vec![old_proxy_name.clone()];
        if prev_was_degraded_direct {
            faulty_to_drain.push(PREACCEL_DEGRADED_DIRECT_TOKEN.to_string());
        }
        // If `configured_primary` differs from the live `current_primary` (e.g. guard pinned a
        // backup while configured primary remained degraded) and is not the target backup, include
        // it in drain & streak reset ONLY when it has hard degradation or is actively carrying traffic.
        if let Some(cfg_p) = configured_primary
            && cfg_p.id != current_primary.id
            && cfg_p.id != best_relay.id
            && is_relay_degraded_in_pool(cfg_p, &enabled_relays)
        {
            let cfg_p_name = id_to_proxy_name
                .get(&cfg_p.id)
                .cloned()
                .unwrap_or_else(|| cfg_p.name.trim().to_string());
            let cfg_p_was_live = live_active_relays.iter().any(|live| live == &cfg_p_name);
            let cfg_p_is_hard = is_relay_hard_degraded_in_pool(cfg_p, &enabled_relays)
                || live_hard_unhealthy_names.contains(&cfg_p_name);
            if cfg_p_was_live || cfg_p_is_hard {
                if cfg_p_name != new_proxy_name
                    && !faulty_to_drain.iter().any(|n| n == &cfg_p_name)
                {
                    faulty_to_drain.push(cfg_p_name.clone());
                }
                if cfg_p_was_live {
                    if cfg_p_name != new_proxy_name
                        && !extra_degraded_live_proxy_names.iter().any(|n| n == &cfg_p_name)
                    {
                        extra_degraded_live_proxy_names.push(cfg_p_name);
                    }
                    if !extra_degraded_live_relay_ids.iter().any(|id| id == &cfg_p.id) {
                        extra_degraded_live_relay_ids.push(cfg_p.id.clone());
                    }
                }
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
        let concrete_candidates: Vec<String> = faulty_to_drain
            .iter()
            .filter(|name| name.as_str() != PREACCEL_DEGRADED_DIRECT_TOKEN)
            .cloned()
            .collect();
        let live_faulty_history_names =
            query_live_faulty_relay_names_from_history(state, &concrete_candidates).await;
        let (hard_faulty_to_drain, mut soft_departed_to_grace) = partition_failover_departed_relays(
            &faulty_to_drain,
            &enabled_relays,
            &id_to_proxy_name,
            &live_hard_unhealthy_names,
            &live_faulty_history_names,
            Some(&new_proxy_name),
        );
        // Only grant/refresh 5-minute soft-failover grace windows for carriers that were ACTUALLY
        // observed carrying live traffic (or `old_proxy_name` when pre-switch controller readback
        // was temporarily unavailable) — NEVER repeatedly extend 5m grace on inactive relays or
        // when pre-switch traffic was confirmed on `DIRECT`.
        match &live_selection {
            LivePreAccelSelection::ConfirmedDirect => {
                soft_departed_to_grace.clear();
            }
            LivePreAccelSelection::ControllerUnavailable => {
                soft_departed_to_grace.retain(|name| name == &old_proxy_name);
            }
            LivePreAccelSelection::DirectSelectedRelay(_)
            | LivePreAccelSelection::FallbackSingleRelay(_)
            | LivePreAccelSelection::FallbackLoadBalance(_) => {
                soft_departed_to_grace
                    .retain(|name| live_active_relays.iter().any(|live| live == name));
            }
        }
        // Pre-publish bounded 5-minute graceful-failover grace records for moderately degraded
        // (non-blackhole, non-collapsed, low-latency) departed relays BEFORE L2 reload / controller
        // switching becomes externally visible and serialize ahead of any in-flight `preaccel_guard
        // Hold` DELETE chunk via `preaccel_hold_drain_barrier`.
        let failover_session_id = state.routing_snapshot().0.core_session_id;
        let mut owned_soft_graces: Vec<(String, u64)> = Vec::new();
        if !soft_departed_to_grace.is_empty() {
            for soft_name in &soft_departed_to_grace {
                let Some(gid) = state.reserve_preaccel_soft_failover_grace(
                    failover_session_id,
                    soft_name.clone(),
                    new_proxy_name.clone(),
                ) else {
                    tracing::warn!(
                        trigger_source,
                        relay = %soft_name,
                        "failed to reserve soft-failover grace before L2 reload (cap/session); rolling back"
                    );
                    for (_, prev_gid) in owned_soft_graces {
                        state.remove_preaccel_smooth_return_grace(prev_gid);
                    }
                    let _ = rollback_preaccel_config_if_unmodified(
                        state,
                        &prev_cfg,
                        written_rev,
                        &written_preaccel_bytes,
                    );
                    let live_cfg = state.snapshot_config();
                    sync_tray_and_window_side_effects(app, state, &live_cfg);
                    return None;
                };
                owned_soft_graces.push((soft_name.clone(), gid));
            }
            if tokio::time::timeout(
                Duration::from_secs(3),
                state.preaccel_hold_drain_barrier.write(),
            )
            .await
            .is_err()
            {
                tracing::warn!(
                    trigger_source,
                    "timed out waiting for in-flight preaccel_guard Hold drain chunk before graceful failover; aborting L2 and rolling back"
                );
                for (_, gid) in owned_soft_graces {
                    state.remove_preaccel_smooth_return_grace(gid);
                }
                let rb_outcome = rollback_preaccel_config_if_unmodified(
                    state,
                    &prev_cfg,
                    written_rev,
                    &written_preaccel_bytes,
                );
                if rb_outcome == PreAccelRollbackOutcome::Failed {
                    state.log_app_event(
                        "warning",
                        "国内提速",
                        &format!(
                            "{trigger_source}温和切备等待连接屏障超时且配置回退写盘失败，请留意当前磁盘配置状态"
                        ),
                    );
                }
                let live_cfg = state.snapshot_config();
                sync_tray_and_window_side_effects(app, state, &live_cfg);
                return None;
            }
        }
        let revoke_owned_soft_graces = |graces: &[(String, u64)]| {
            for (_, gid) in graces {
                state.remove_preaccel_smooth_return_grace(*gid);
            }
        };
        // Re-verify target health right before dispatching L2 reload if `preaccel_health_publish_epoch`
        // advanced after disk commit (e.g. concurrent watchdog blackhole or maintenance collapse):
        // cancel and roll back instead of pushing a newly degraded/collapsed target live!
        if state.preaccel_health_publish_epoch() != written_health_epoch
            && verify_preaccel_target_still_clean_with_epoch(
                state,
                &best_relay.id,
                Some(&pre_await_relay_snapshot),
            )
            .is_none()
        {
            revoke_owned_soft_graces(&owned_soft_graces);
            let _ = rollback_preaccel_config_if_unmodified(
                state,
                &prev_cfg,
                written_rev,
                &written_preaccel_bytes,
            );
            let live_cfg = state.snapshot_config();
            sync_tray_and_window_side_effects(app, state, &live_cfg);
            tracing::info!(
                trigger_source,
                target = %best_relay.name,
                "target relay health changed before L2 dispatch; rolled back stale auto-failover"
            );
            return None;
        }
        let build_hard_entries = |names: &[String]| -> Vec<crate::watchdog::chain_runtime::PendingHardDrainEntry> {
            let observed_now = std::time::Instant::now();
            names
                .iter()
                .filter(|n| n.as_str() != PREACCEL_DEGRADED_DIRECT_TOKEN)
                .map(|n| {
                    let fp = enabled_relays
                        .iter()
                        .find(|r| {
                            id_to_proxy_name
                                .get(&r.id)
                                .map(String::as_str)
                                .unwrap_or(r.name.trim())
                                == n.as_str()
                        })
                        .map(crate::commands::preaccel_relay_endpoint_fingerprint);
                    crate::watchdog::chain_runtime::PendingHardDrainEntry {
                        relay_name: n.clone(),
                        was_active_before: live_active_relays.iter().any(|live| live == n),
                        observed_at: observed_now,
                        dial_fingerprint: fp,
                    }
                })
                .collect()
        };
        let l2_origin_ownership_seq = state.current_preaccel_guard_ownership_seq();
        if !hard_faulty_to_drain.is_empty() {
            state.suppress_planned_closes();
        }
        match trigger_reload_if_running_with_options(app, state, true, false).await {
            None => {
                revoke_owned_soft_graces(&owned_soft_graces);
                let rb_outcome = rollback_preaccel_config_if_unmodified(
                    state,
                    &prev_cfg,
                    written_rev,
                    &written_preaccel_bytes,
                );
                let live_cfg_after_rb = state.snapshot_config();
                sync_tray_and_window_side_effects(app, state, &live_cfg_after_rb);
                let rb_note = match rb_outcome {
                    PreAccelRollbackOutcome::RolledBack => "已回退原配置",
                    PreAccelRollbackOutcome::SupersededByExternalWrite => "期间已有外部新配置写入，保留外部配置",
                    PreAccelRollbackOutcome::Failed => "配置回退写盘失败，请留意当前状态",
                };
                state.log_app_event(
                    "warning",
                    "国内提速",
                    &format!(
                        "{trigger_source}自动切备至「{}」未获运行核重载确认，{rb_note}",
                        best_relay.name
                    ),
                );
                return None;
            }
            Some(outcome) if outcome.rejected => {
                let rb_outcome = rollback_preaccel_config_if_unmodified(
                    state,
                    &prev_cfg,
                    written_rev,
                    &written_preaccel_bytes,
                );
                let live_cfg_after_rb = state.snapshot_config();
                sync_tray_and_window_side_effects(app, state, &live_cfg_after_rb);
                match rb_outcome {
                    PreAccelRollbackOutcome::SupersededByExternalWrite => {
                        revoke_owned_soft_graces(&owned_soft_graces);
                        tracing::info!(
                            trigger_source,
                            "external preaccel write superseded rejected auto-failover batch; skipping emergency pin"
                        );
                        return None;
                    }
                    PreAccelRollbackOutcome::Failed => {
                        revoke_owned_soft_graces(&owned_soft_graces);
                        state.log_app_event(
                            "warning",
                            "国内提速",
                            &format!(
                                "{trigger_source}自动切备至「{}」热重载未通过且配置回退写盘失败，跳过应急锁定待下次对账",
                                best_relay.name
                            ),
                        );
                        return None;
                    }
                    PreAccelRollbackOutcome::RolledBack => {}
                }
                // Re-confirm live controller state before skipping idempotently.
                let fresh_live_selected = state
                    .adapter
                    .get_group_selected_proxy(
                        catcloud_core::core_adapter::PREACCEL_SELECT_GROUP_NAME,
                    )
                    .await
                    .ok()
                    .flatten();
                if fresh_live_selected.as_deref() == Some(new_proxy_name.as_str())
                    && prev_live_selected.as_deref() == Some(new_proxy_name.as_str())
                {
                    revoke_owned_soft_graces(&owned_soft_graces);
                    return None;
                }
                let detail = outcome
                    .error
                    .as_deref()
                    .map(format_mihomo_error_for_user)
                    .unwrap_or_else(|| "未知原因".to_string());
                // Re-validate backup against BOTH fresh runtime guidance (incl. collapse) AND
                // linearized SQLite health + debounce inside one `storage.lock()` before emergency pin,
                // capturing `pin_health_epoch` so post-PUT staleness triggers controlled recheck.
                let pin_health_epoch = verify_preaccel_target_still_clean_with_epoch(
                    state,
                    &best_relay.id,
                    Some(&pre_await_relay_snapshot),
                );
                enum EmergencyPinReadback {
                    NotAttemptedOrRejected,
                    ConfirmedTarget,
                    AmbiguousReadback,
                    LandedOther(String),
                }
                let em_origin_ownership_seq = state.current_preaccel_guard_ownership_seq();
                let emergency_outcome = if let Some(verified_pin_epoch) = pin_health_epoch
                    && state.last_manual_clear_pin_seq() <= l2_origin_ownership_seq
                    && state.preaccel_health_publish_epoch() == verified_pin_epoch
                    && !new_proxy_name.is_empty()
                    && state.adapter.has_live_controller().await
                    && state.last_manual_clear_pin_seq() <= em_origin_ownership_seq
                    && state.preaccel_health_publish_epoch() == verified_pin_epoch
                    && state
                        .adapter
                        .select_group_proxy(
                            catcloud_core::core_adapter::PREACCEL_SELECT_GROUP_NAME,
                            &new_proxy_name,
                        )
                        .await
                        .is_ok()
                {
                    match state
                        .adapter
                        .get_group_selected_proxy(
                            catcloud_core::core_adapter::PREACCEL_SELECT_GROUP_NAME,
                        )
                        .await
                        .ok()
                        .flatten()
                    {
                        Some(actual) if actual == new_proxy_name => {
                            EmergencyPinReadback::ConfirmedTarget
                        }
                        Some(other) => EmergencyPinReadback::LandedOther(other),
                        None => EmergencyPinReadback::AmbiguousReadback,
                    }
                } else {
                    EmergencyPinReadback::NotAttemptedOrRejected
                };
                match emergency_outcome {
                    EmergencyPinReadback::ConfirmedTarget => {
                        state.bump_route_selection();
                        let em_observed_at = std::time::Instant::now();
                        let em_ver = state.routing_snapshot().0;
                        let session_id = if em_ver.core_session_id != 0 {
                            em_ver.core_session_id
                        } else {
                            state.last_known_core_session_id()
                        };
                        // Controlled compensation BEFORE `sync_active_relay_selection_only` bumps
                        // the health epoch: if health published during controller PUT and the newly
                        // pinned target degraded/collapsed/debounced, wake watchdog immediately!
                        if pin_health_epoch
                            .is_some_and(|ep| state.preaccel_health_publish_epoch() != ep)
                            && verify_preaccel_target_still_clean_with_epoch(
                                state,
                                &best_relay.id,
                                None,
                            )
                            .is_none()
                        {
                            state.request_preaccel_health_recheck();
                        }
                        // Sync selector pointer ONLY without fabricating 1ms latency or marking
                        // non-blackhole high-latency relays as E2E blackholes.
                        state
                            .chain_runtime
                            .sync_active_relay_selection_only(new_proxy_name.clone(), true);
                        // Only retire stale confirmed grace on the active landing carrier itself;
                        // departed hard-relay grace retirement MUST wait until drain settles, and
                        // owned soft graces + `emergency_pinned_backup` handoff MUST wait until the
                        // FINAL post-drain readback confirms where traffic actually landed!
                        state.remove_confirmed_preaccel_graces_for_relays_in_session_before(
                            session_id,
                            std::slice::from_ref(&new_proxy_name),
                            em_observed_at,
                        );
                        let mut em_hard_targets = hard_faulty_to_drain.clone();
                        if prev_was_degraded_direct
                            && !em_hard_targets
                                .iter()
                                .any(|n| n == PREACCEL_DEGRADED_DIRECT_TOKEN)
                        {
                            em_hard_targets.push(PREACCEL_DEGRADED_DIRECT_TOKEN.to_string());
                        }
                        if !em_hard_targets.is_empty() {
                            let em_affected: HashSet<String> =
                                em_hard_targets.iter().cloned().collect();
                            let mut em_departed: Vec<&str> = Vec::new();
                            if prev_was_degraded_direct
                                && em_hard_targets
                                    .iter()
                                    .any(|n| n == PREACCEL_DEGRADED_DIRECT_TOKEN)
                            {
                                em_departed.push("DIRECT");
                            }
                            for name in &em_hard_targets {
                                if name != PREACCEL_DEGRADED_DIRECT_TOKEN
                                    && live_active_relays.iter().any(|live| live == name)
                                    && !em_departed.contains(&name.as_str())
                                {
                                    em_departed.push(name.as_str());
                                }
                            }
                            if state.has_applied_routing() {
                                state.reset_relay_path_storms_with_departed_list(
                                    &em_affected,
                                    &em_departed,
                                );
                            } else {
                                state.reset_all_session_storms_after_relay_failover();
                            }
                            let em_drain_out = drain_zombie_connections_for_faulty_relays_detailed(
                                state,
                                &em_hard_targets,
                                Some(&new_proxy_name),
                                &em_departed,
                                &format!("{trigger_source}应急控制器切备至「{}」", best_relay.name),
                                Some(em_ver),
                            )
                            .await;
                            if state.is_routing_version(em_ver)
                                && !em_drain_out.settled_concrete_relays.is_empty()
                            {
                                state.remove_confirmed_preaccel_graces_for_relays_in_session_before(
                                    session_id,
                                    &em_drain_out.settled_concrete_relays,
                                    em_observed_at,
                                );
                            }
                            if !em_drain_out.unsettled_concrete_relays.is_empty() {
                                enqueue_unsettled_ctrl_hard_debt(
                                    state,
                                    session_id,
                                    &em_drain_out.unsettled_concrete_relays,
                                    &live_active_relays,
                                    &enabled_relays,
                                    &id_to_proxy_name,
                                    em_observed_at,
                                );
                            }
                            if prev_was_degraded_direct {
                                if em_drain_out.settled_degraded_direct
                                    && !em_drain_out.had_direct_error
                                    && state.is_routing_version(em_ver)
                                {
                                    state
                                        .chain_runtime
                                        .clear_owed_degraded_direct_teardown(session_id);
                                } else {
                                    state
                                        .chain_runtime
                                        .mark_owed_degraded_direct_teardown_with_seq(
                                            session_id,
                                            state.next_preaccel_guard_ownership_seq(),
                                        );
                                    state.watchdog_wake_notify.notify_one();
                                }
                            }
                        }
                        // Final post-drain readback & single-epoch verification of the emergency
                        // pinned carrier: finalize owned soft graces and `emergency_pinned_backup`
                        // handoff STRICTLY from this final verdict (never pre-committing before
                        // drain or claiming ownership after a newer manual selection!).
                        let expected_em_sel =
                            LivePreAccelSelection::DirectSelectedRelay(new_proxy_name.clone());
                        let em_departed_for_handoff = if prev_confirmed_single_primary {
                            old_proxy_name.clone()
                        } else {
                            String::new()
                        };
                        let em_primary_soft_protected = match reverify_live_ctrl_landed_carriers_after_drain(
                            state,
                            &enabled_relays,
                            &id_to_proxy_name,
                            &expected_em_sel,
                        )
                        .await
                        {
                            PostDrainCarrierVerification::StableClean(final_em_sel) => {
                                let (_, protected_primary) =
                                    finalize_ctrl_owned_soft_graces_for_final_selection(
                                        state,
                                        &final_em_sel,
                                        session_id,
                                        em_origin_ownership_seq,
                                        &enabled_relays,
                                        &id_to_proxy_name,
                                        &owned_soft_graces,
                                        true,
                                        Some(&old_proxy_name),
                                        &new_proxy_name,
                                        &new_proxy_name,
                                        crate::watchdog::chain_runtime::PendingSelectorOrigin::CtrlReload,
                                    );
                                if state.last_manual_clear_pin_seq() > em_origin_ownership_seq {
                                    state.log_app_event(
                                        "info",
                                        "国内提速",
                                        &format!(
                                            "{trigger_source}应急锁定备线「{}」清理期间检测到更新的手动切换，已让出所有权未签结自动切备",
                                            best_relay.name
                                        ),
                                    );
                                    emit_runtime_snapshot(app, state);
                                    return None;
                                }
                                state.chain_runtime.record_emergency_pinned_backup_with_seq(
                                    session_id,
                                    em_origin_ownership_seq,
                                    new_proxy_name.clone(),
                                    em_departed_for_handoff,
                                );
                                protected_primary
                            }
                            PostDrainCarrierVerification::DriftedOrUnreadable(actual) => {
                                sync_chain_runtime_to_live_selection(state, &actual);
                                let _ = finalize_ctrl_owned_soft_graces_for_final_selection(
                                    state,
                                    &actual,
                                    session_id,
                                    em_origin_ownership_seq,
                                    &enabled_relays,
                                    &id_to_proxy_name,
                                    &owned_soft_graces,
                                    true,
                                    Some(&old_proxy_name),
                                    &new_proxy_name,
                                    &new_proxy_name,
                                    crate::watchdog::chain_runtime::PendingSelectorOrigin::CtrlReload,
                                );
                                // If our emergency PUT was ALREADY confirmed on `new_proxy_name`
                                // before draining and final post-drain readback merely timed out
                                // (`ControllerUnavailable`), still hand off the emergency backup
                                // pin (with `em_origin_ownership_seq`) so watchdog verifies and
                                // tracks auto-recovery instead of treating an unowned pin as manual!
                                if matches!(actual, LivePreAccelSelection::ControllerUnavailable)
                                    && state.last_manual_clear_pin_seq() <= em_origin_ownership_seq
                                {
                                    state.chain_runtime.record_emergency_pinned_backup_with_seq(
                                        session_id,
                                        em_origin_ownership_seq,
                                        new_proxy_name.clone(),
                                        em_departed_for_handoff,
                                    );
                                }
                                state.watchdog_wake_notify.notify_one();
                                state.log_app_event(
                                    "warning",
                                    "国内提速",
                                    &format!(
                                        "{trigger_source}应急锁定备线「{}」清理后复读发现运行态漂移或暂不可达（{actual:?}），已移交看门狗实时复核，未按旧落点签结成功",
                                        best_relay.name
                                    ),
                                );
                                emit_runtime_snapshot(app, state);
                                return None;
                            }
                            PostDrainCarrierVerification::StableUnhealthy(final_em_sel) => {
                                let _ = finalize_ctrl_owned_soft_graces_for_final_selection(
                                    state,
                                    &final_em_sel,
                                    session_id,
                                    em_origin_ownership_seq,
                                    &enabled_relays,
                                    &id_to_proxy_name,
                                    &owned_soft_graces,
                                    true,
                                    Some(&old_proxy_name),
                                    &new_proxy_name,
                                    &new_proxy_name,
                                    crate::watchdog::chain_runtime::PendingSelectorOrigin::CtrlReload,
                                );
                                if state.last_manual_clear_pin_seq() <= em_origin_ownership_seq {
                                    state.chain_runtime.record_emergency_pinned_backup_with_seq(
                                        session_id,
                                        em_origin_ownership_seq,
                                        new_proxy_name.clone(),
                                        em_departed_for_handoff,
                                    );
                                }
                                state.watchdog_wake_notify.notify_one();
                                state.log_app_event(
                                    "warning",
                                    "国内提速",
                                    &format!(
                                        "{trigger_source}应急锁定备线「{}」清理后复核发现目标健康已失效，已排队看门狗复核，未按旧落点签结成功",
                                        best_relay.name
                                    ),
                                );
                                emit_runtime_snapshot(app, state);
                                return None;
                            }
                        };
                        if prev_confirmed_single_primary {
                            state.reset_relay_low_down_streak(&current_primary.id);
                            state.reset_preaccel_high_priority_healthy_streak(&current_primary.id);
                        }
                        for rid in &extra_degraded_live_relay_ids {
                            state.reset_relay_low_down_streak(rid);
                            state.reset_preaccel_high_priority_healthy_streak(rid);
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
                        sync_running_global_preaccel_if_active(state, &live_cfg_after_rb).await;
                        let em_soft_note = if em_primary_soft_protected {
                            "（仅新连接切往健康备线，保留在途健康长流 5 分钟平滑排空）"
                        } else {
                            ""
                        };
                        state.log_app_event(
                            "warning",
                            "国内提速",
                            &format!(
                                "{trigger_source}检测到主力中转「{}」劣化（{degradation_reason}），热重载受限已回退磁盘配置（{detail}），已通过运行时控制器应急锁定备线「{}」（{backup_brief}）{em_soft_note}并移交看门狗自动回切跟踪（按需重启核心可固化主配置）",
                                current_primary.name, best_relay.name
                            ),
                        );
                        state.reset_preaccel_high_priority_healthy_streak(&best_relay.id);
                        state.set_preaccel_active_relay_is_auto_failover(false);
                        state.record_preaccel_auto_switch_at();
                        emit_runtime_snapshot(app, state);
                        return Some(PreAccelFailoverResult {
                            departed_relay_id: prev_confirmed_single_primary
                                .then(|| current_primary.id.clone()),
                            selected_relay_id: best_relay.id.clone(),
                        });
                    }
                    EmergencyPinReadback::AmbiguousReadback => {
                        // Emergency PUT returned Ok but readback timed out: do NOT revoke owned
                        // soft graces or drop hard-drain candidates. Hand off to `reconcile_selector`
                        // via `PendingSelectorPlan` (preserving `owed_direct_teardown`!) and wake watchdog.
                        state.bump_route_selection();
                        let session_id = state.last_known_core_session_id();
                        if state.last_manual_clear_pin_seq() > em_origin_ownership_seq {
                            revoke_owned_soft_graces(&owned_soft_graces);
                        } else {
                            let (_, superseded) = state.chain_runtime.mark_selector_write_with_plan(
                                session_id,
                                &new_proxy_name,
                                crate::watchdog::chain_runtime::PendingSelectorPlan {
                                    attempt_id: 0,
                                    origin: crate::watchdog::chain_runtime::PendingSelectorOrigin::CtrlReload,
                                    origin_ownership_seq: em_origin_ownership_seq,
                                    inhibitions: Vec::new(),
                                    pending_quarantines: Vec::new(),
                                    owned_graces: owned_soft_graces
                                        .into_iter()
                                        .map(|(departed_relay_name, grace_id)| {
                                            let fp = enabled_relays
                                                .iter()
                                                .find(|r| {
                                                    id_to_proxy_name
                                                        .get(&r.id)
                                                        .map(String::as_str)
                                                        .unwrap_or(r.name.trim())
                                                        == departed_relay_name.as_str()
                                                })
                                                .map(crate::commands::preaccel_relay_endpoint_fingerprint);
                                            crate::watchdog::chain_runtime::OwnedPendingGrace {
                                                departed_relay_name,
                                                grace_id,
                                                is_soft_degraded_failover: true,
                                                dial_fingerprint: fp,
                                            }
                                        })
                                        .collect(),
                                    hard_drain_entries: build_hard_entries(&hard_faulty_to_drain),
                                    restore_prior_direct:
                                        crate::watchdog::chain_runtime::RestorePriorDirectKind::None,
                                    owed_direct_teardown: prev_was_degraded_direct,
                                    drain_retry_count: 0,
                                    created_at: Some(std::time::Instant::now()),
                                },
                            );
                            for stale_gid in superseded {
                                state.remove_preaccel_smooth_return_grace(stale_gid);
                            }
                            state.watchdog_wake_notify.notify_one();
                        }
                        state.request_preaccel_health_recheck();
                        state.log_app_event(
                            "warning",
                            "国内提速",
                            &format!(
                                "{trigger_source}热重载受限已回退磁盘配置（{detail}），运行时应急锁定「{}」已发往控制器但回读暂不可达，已保留在途流保护并移交看门狗下轮对账",
                                best_relay.name
                            ),
                        );
                        return None;
                    }
                    EmergencyPinReadback::LandedOther(other) => {
                        // Settle BOTH owned soft graces AND departed hard-fault drains through the
                        // shared `settle_ctrl_post_reload_carriers` helper, mirroring L2 settlement.
                        let observed_at = std::time::Instant::now();
                        let actual_sel = resolve_live_preaccel_selection(
                            state,
                            &enabled_relays,
                            &id_to_proxy_name,
                        )
                        .await;
                        if matches!(actual_sel, LivePreAccelSelection::ControllerUnavailable) {
                            state.bump_route_selection();
                            let session_id = state.last_known_core_session_id();
                            if state.last_manual_clear_pin_seq() > em_origin_ownership_seq {
                                revoke_owned_soft_graces(&owned_soft_graces);
                            } else {
                                let (_, superseded) = state.chain_runtime.mark_selector_write_with_plan(
                                    session_id,
                                    &new_proxy_name,
                                    crate::watchdog::chain_runtime::PendingSelectorPlan {
                                        attempt_id: 0,
                                        origin: crate::watchdog::chain_runtime::PendingSelectorOrigin::CtrlUnownedSettlement,
                                        origin_ownership_seq: em_origin_ownership_seq,
                                        inhibitions: Vec::new(),
                                        pending_quarantines: Vec::new(),
                                        owned_graces: owned_soft_graces
                                            .into_iter()
                                            .map(|(departed_relay_name, grace_id)| {
                                                let fp = enabled_relays
                                                    .iter()
                                                    .find(|r| {
                                                        id_to_proxy_name
                                                            .get(&r.id)
                                                            .map(String::as_str)
                                                            .unwrap_or(r.name.trim())
                                                            == departed_relay_name.as_str()
                                                    })
                                                    .map(crate::commands::preaccel_relay_endpoint_fingerprint);
                                                crate::watchdog::chain_runtime::OwnedPendingGrace {
                                                    departed_relay_name,
                                                    grace_id,
                                                    is_soft_degraded_failover: true,
                                                    dial_fingerprint: fp,
                                                }
                                            })
                                            .collect(),
                                        hard_drain_entries: build_hard_entries(&hard_faulty_to_drain),
                                        restore_prior_direct:
                                            crate::watchdog::chain_runtime::RestorePriorDirectKind::None,
                                        owed_direct_teardown: prev_was_degraded_direct,
                                        drain_retry_count: 0,
                                        created_at: Some(observed_at),
                                    },
                                );
                                for stale_gid in superseded {
                                    state.remove_preaccel_smooth_return_grace(stale_gid);
                                }
                                state.watchdog_wake_notify.notify_one();
                            }
                            state.request_preaccel_health_recheck();
                        } else {
                            // Bump routing selection BEFORE capturing `landed_ver` for the drain
                            // fence, then finalize owned soft graces against the FINAL post-drain
                            // carrier set.
                            state.bump_route_selection();
                            let landed_ver = state.routing_snapshot().0;
                            let landed_session_id = if landed_ver.core_session_id != 0 {
                                landed_ver.core_session_id
                            } else {
                                state.last_known_core_session_id()
                            };
                            let _landed_proxy = settle_ctrl_post_reload_carriers(
                                state,
                                &actual_sel,
                                landed_ver,
                                observed_at,
                                &enabled_relays,
                                &id_to_proxy_name,
                                &hard_faulty_to_drain,
                                &live_active_relays,
                                prev_was_degraded_direct,
                                &format!("{trigger_source}应急切备实际落位「{other}」清理已离场硬故障中转"),
                            )
                            .await;
                            let final_other_sel = match reverify_live_ctrl_landed_carriers_after_drain(
                                state,
                                &enabled_relays,
                                &id_to_proxy_name,
                                &actual_sel,
                            )
                            .await
                            {
                                PostDrainCarrierVerification::StableClean(sel)
                                | PostDrainCarrierVerification::StableUnhealthy(sel) => sel,
                                PostDrainCarrierVerification::DriftedOrUnreadable(sel) => {
                                    sync_chain_runtime_to_live_selection(state, &sel);
                                    state.watchdog_wake_notify.notify_one();
                                    sel
                                }
                            };
                            let _ = finalize_ctrl_owned_soft_graces_for_final_selection(
                                state,
                                &final_other_sel,
                                landed_session_id,
                                em_origin_ownership_seq,
                                &enabled_relays,
                                &id_to_proxy_name,
                                &owned_soft_graces,
                                true,
                                Some(&old_proxy_name),
                                other.as_str(),
                                &new_proxy_name,
                                crate::watchdog::chain_runtime::PendingSelectorOrigin::CtrlUnownedSettlement,
                            );
                        }
                        state.log_app_event(
                            "warning",
                            "国内提速",
                            &format!(
                                "{trigger_source}热重载受限已回退磁盘配置（{detail}），运行时应急锁定回读落点为「{other}」而非预期备线「{}」",
                                best_relay.name
                            ),
                        );
                        return None;
                    }
                    EmergencyPinReadback::NotAttemptedOrRejected => {
                        revoke_owned_soft_graces(&owned_soft_graces);
                        state.log_app_event(
                            "warning",
                            "国内提速",
                            &format!(
                                "{trigger_source}检测到主力中转「{}」劣化（{degradation_reason}），自动切备至「{}」热重载未通过已回退磁盘配置：{detail}",
                                current_primary.name, best_relay.name
                            ),
                        );
                        return None;
                    }
                }
            }
            Some(_) => {}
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
        // Read back the actual structured selection AFTER L2 reload + fallback reset before
        // performing any storm reset, grace confirmation, or zombie drain:
        // - `ControllerUnavailable`: reload was accepted yet readback is unavailable — NEVER revoke
        //   reserved soft graces prematurely; hand off to `reconcile_selector` via `PendingSelectorPlan`.
        // - `ConfirmedDirect` / `FallbackLoadBalance` / still on `old_proxy_name`: sync runtime
        //   truth and NEVER misreport a single-relay failover onto `best_relay`.
        let post_l2_observed_at = std::time::Instant::now();
        let post_l2_ver = state.routing_snapshot().0;
        let post_l2_session_id = if post_l2_ver.core_session_id != 0 {
            post_l2_ver.core_session_id
        } else {
            state.last_known_core_session_id()
        };
        let post_l2_selection =
            resolve_live_preaccel_selection(state, &enabled_relays, &id_to_proxy_name).await;
        if matches!(post_l2_selection, LivePreAccelSelection::ControllerUnavailable) {
            let is_non_top_backup = enabled_relays
                .first()
                .is_some_and(|top| top.id != best_relay.id);
            if is_non_top_backup {
                state.set_preaccel_active_relay_is_auto_failover(true);
            }
            let hard_entries = build_hard_entries(&hard_faulty_to_drain);
            if state.last_manual_clear_pin_seq() > l2_origin_ownership_seq {
                revoke_owned_soft_graces(&owned_soft_graces);
            } else if !owned_soft_graces.is_empty()
                || !hard_entries.is_empty()
                || prev_was_degraded_direct
            {
                let (_, superseded) = state.chain_runtime.mark_selector_write_with_plan(
                    post_l2_session_id,
                    PREACCEL_FALLBACK_GROUP,
                    crate::watchdog::chain_runtime::PendingSelectorPlan {
                        attempt_id: 0,
                        origin: crate::watchdog::chain_runtime::PendingSelectorOrigin::CtrlReload,
                        origin_ownership_seq: l2_origin_ownership_seq,
                        inhibitions: Vec::new(),
                        pending_quarantines: Vec::new(),
                        owned_graces: owned_soft_graces
                            .into_iter()
                            .map(|(departed_relay_name, grace_id)| {
                                let fp = enabled_relays
                                    .iter()
                                    .find(|r| {
                                        id_to_proxy_name
                                            .get(&r.id)
                                            .map(String::as_str)
                                            .unwrap_or(r.name.trim())
                                            == departed_relay_name.as_str()
                                    })
                                    .map(crate::commands::preaccel_relay_endpoint_fingerprint);
                                crate::watchdog::chain_runtime::OwnedPendingGrace {
                                    departed_relay_name,
                                    grace_id,
                                    is_soft_degraded_failover: true,
                                    dial_fingerprint: fp,
                                }
                            })
                            .collect(),
                        hard_drain_entries: hard_entries,
                        restore_prior_direct:
                            crate::watchdog::chain_runtime::RestorePriorDirectKind::None,
                        owed_direct_teardown: prev_was_degraded_direct,
                        drain_retry_count: 0,
                        created_at: Some(post_l2_observed_at),
                    },
                );
                for stale_gid in superseded {
                    state.remove_preaccel_smooth_return_grace(stale_gid);
                }
                state.watchdog_wake_notify.notify_one();
            }
            // Readback unavailable -> actual landing carrier cannot be certified healthy.
            state.request_preaccel_health_recheck();
            state.log_app_event(
                "warning",
                "国内提速",
                &format!(
                    "{trigger_source}自动切备至「{}」完成重载但控制器回读不可达，已保留在途流保护并暂跳过强制断连待看门狗对账",
                    best_relay.name
                ),
            );
            sync_tray_and_window_side_effects(app, state, &cfg);
            emit_config_updated(app, &cfg);
            emit_relays_updated(app);
            emit_runtime_snapshot(app, state);
            return None;
        }
        let settled_actual_proxy = settle_ctrl_post_reload_carriers(
            state,
            &post_l2_selection,
            post_l2_ver,
            post_l2_observed_at,
            &enabled_relays,
            &id_to_proxy_name,
            &hard_faulty_to_drain,
            &live_active_relays,
            prev_was_degraded_direct,
            &format!("{trigger_source}自动熔断切备至「{}」", best_relay.name),
        )
        .await;
        // Re-query the live controller AFTER draining finishes and verify the entire stable
        // post-L2 carrier set under one single health publish epoch: finalize owned soft graces
        // ONCE against this FINAL readback, and NEVER commit failover success, clear streaks,
        // clear `is_auto_failover`, or stamp cooldown on a drifted/unreadable/unhealthy carrier!
        let disk_target_is_non_top = enabled_relays
            .first()
            .is_some_and(|top| top.id != best_relay.id);
        let settled_primary_soft = match reverify_live_ctrl_landed_carriers_after_drain(
            state,
            &enabled_relays,
            &id_to_proxy_name,
            &post_l2_selection,
        )
        .await
        {
            PostDrainCarrierVerification::StableClean(final_l2_sel) => {
                let (_, protected_primary) = finalize_ctrl_owned_soft_graces_for_final_selection(
                    state,
                    &final_l2_sel,
                    post_l2_session_id,
                    l2_origin_ownership_seq,
                    &enabled_relays,
                    &id_to_proxy_name,
                    &owned_soft_graces,
                    true,
                    Some(&old_proxy_name),
                    &new_proxy_name,
                    PREACCEL_FALLBACK_GROUP,
                    crate::watchdog::chain_runtime::PendingSelectorOrigin::CtrlReload,
                );
                protected_primary
            }
            PostDrainCarrierVerification::DriftedOrUnreadable(actual) => {
                sync_chain_runtime_to_live_selection(state, &actual);
                let _ = finalize_ctrl_owned_soft_graces_for_final_selection(
                    state,
                    &actual,
                    post_l2_session_id,
                    l2_origin_ownership_seq,
                    &enabled_relays,
                    &id_to_proxy_name,
                    &owned_soft_graces,
                    true,
                    Some(&old_proxy_name),
                    &new_proxy_name,
                    PREACCEL_FALLBACK_GROUP,
                    crate::watchdog::chain_runtime::PendingSelectorOrigin::CtrlReload,
                );
                if disk_target_is_non_top
                    && state.last_manual_clear_pin_seq() <= l2_origin_ownership_seq
                {
                    state.set_preaccel_active_relay_is_auto_failover(true);
                }
                state.watchdog_wake_notify.notify_one();
                state.log_app_event(
                    "warning",
                    "国内提速",
                    &format!(
                        "{trigger_source}切备重载清理后复读发现实际载体已漂移或暂不可达（{actual:?}），已排队看门狗实时复核，未按旧落点签结切备成功"
                    ),
                );
                sync_tray_and_window_side_effects(app, state, &cfg);
                emit_config_updated(app, &cfg);
                emit_relays_updated(app);
                emit_runtime_snapshot(app, state);
                return None;
            }
            PostDrainCarrierVerification::StableUnhealthy(actual) => {
                let _ = finalize_ctrl_owned_soft_graces_for_final_selection(
                    state,
                    &actual,
                    post_l2_session_id,
                    l2_origin_ownership_seq,
                    &enabled_relays,
                    &id_to_proxy_name,
                    &owned_soft_graces,
                    true,
                    Some(&old_proxy_name),
                    &new_proxy_name,
                    PREACCEL_FALLBACK_GROUP,
                    crate::watchdog::chain_runtime::PendingSelectorOrigin::CtrlReload,
                );
                if disk_target_is_non_top
                    && state.last_manual_clear_pin_seq() <= l2_origin_ownership_seq
                {
                    state.set_preaccel_active_relay_is_auto_failover(true);
                }
                state.watchdog_wake_notify.notify_one();
                state.log_app_event(
                    "warning",
                    "国内提速",
                    &format!(
                        "{trigger_source}切备重载清理后同代核验发现实际落点（{actual:?}）健康已失效，已排队看门狗复核，未按旧落点签结切备成功"
                    ),
                );
                sync_tray_and_window_side_effects(app, state, &cfg);
                emit_config_updated(app, &cfg);
                emit_relays_updated(app);
                emit_runtime_snapshot(app, state);
                return None;
            }
        };
        if state.last_manual_clear_pin_seq() > l2_origin_ownership_seq {
            state.log_app_event(
                "info",
                "国内提速",
                &format!(
                    "{trigger_source}切备重载清理期间检测到更新的手动切换，已让出所有权未签结自动切备"
                ),
            );
            let live_cfg = state.snapshot_config();
            sync_tray_and_window_side_effects(app, state, &live_cfg);
            emit_runtime_snapshot(app, state);
            return None;
        }
        primary_soft_grace_active = settled_primary_soft;
        post_l2_actual_proxy = settled_actual_proxy;
        // Only proceed to single-relay failover completion when live readback confirmed an actual
        // concrete single relay DIFFERENT from `old_proxy_name`! `ConfirmedDirect`,
        // `FallbackLoadBalance`, or staying on `old_proxy_name` MUST NOT report switching to B.
        match &post_l2_selection {
            LivePreAccelSelection::ConfirmedDirect => {
                if disk_target_is_non_top {
                    state.set_preaccel_active_relay_is_auto_failover(true);
                }
                sync_running_global_preaccel_if_active(state, &cfg).await;
                state.log_app_event(
                    "warning",
                    "国内提速",
                    &format!(
                        "{trigger_source}切备重载后运行态回读为 DIRECT，未确认落位备线「{}」",
                        best_relay.name
                    ),
                );
                sync_tray_and_window_side_effects(app, state, &cfg);
                emit_config_updated(app, &cfg);
                emit_relays_updated(app);
                emit_runtime_snapshot(app, state);
                return None;
            }
            LivePreAccelSelection::FallbackLoadBalance(lb_names) => {
                if disk_target_is_non_top {
                    state.set_preaccel_active_relay_is_auto_failover(true);
                }
                sync_running_global_preaccel_if_active(state, &cfg).await;
                state.log_app_event(
                    "info",
                    "国内提速",
                    &format!(
                        "{trigger_source}重载后运行态由多云均衡池承载（{} 条活跃成员），不伪报单中转切备「{}」",
                        lb_names.len(),
                        best_relay.name
                    ),
                );
                sync_tray_and_window_side_effects(app, state, &cfg);
                emit_config_updated(app, &cfg);
                emit_relays_updated(app);
                emit_runtime_snapshot(app, state);
                return None;
            }
            LivePreAccelSelection::DirectSelectedRelay(actual)
            | LivePreAccelSelection::FallbackSingleRelay(actual)
                if actual == &old_proxy_name =>
            {
                if disk_target_is_non_top {
                    state.set_preaccel_active_relay_is_auto_failover(true);
                }
                sync_running_global_preaccel_if_active(state, &cfg).await;
                state.log_app_event(
                    "warning",
                    "国内提速",
                    &format!(
                        "{trigger_source}切备重载后运行态仍停留在原中转「{actual}」，未实际切离至「{}」",
                        best_relay.name
                    ),
                );
                sync_tray_and_window_side_effects(app, state, &cfg);
                emit_config_updated(app, &cfg);
                emit_relays_updated(app);
                emit_runtime_snapshot(app, state);
                return None;
            }
            LivePreAccelSelection::DirectSelectedRelay(_)
            | LivePreAccelSelection::FallbackSingleRelay(_) => {}
            LivePreAccelSelection::ControllerUnavailable => return None,
        }
    } else {
        // Offline / no live controller: configuration has been updated for the next core start,
        // NOT a verified live runtime switch — still mark `auto_failover` ownership so smooth
        // higher-priority return can activate once the core starts, without touching runtime
        // failover cooldowns or emitting a fake live departure result.
        let is_non_top_backup = enabled_relays
            .first()
            .is_some_and(|top| top.id != best_relay.id);
        state.set_preaccel_active_relay_is_auto_failover(is_non_top_backup);
        state.log_app_event(
            "info",
            "国内提速",
            &format!(
                "{trigger_source}检测到主力中转「{}」劣化（{degradation_reason}），当前无运行中核心，已将默认备线配置更新为「{}」（{backup_brief}，核心启动后生效）",
                current_primary.name, best_relay.name
            ),
        );
        sync_tray_and_window_side_effects(app, state, &cfg);
        emit_config_updated(app, &cfg);
        emit_relays_updated(app);
        return None;
    }

    let Some(actual_landing_proxy) = post_l2_actual_proxy.as_deref() else {
        return None;
    };
    let landed_on_different_relay = actual_landing_proxy != new_proxy_name;
    let resolved_landing_relay_id: Option<String> = if landed_on_different_relay {
        enabled_relays
            .iter()
            .find(|r| {
                id_to_proxy_name
                    .get(&r.id)
                    .map(String::as_str)
                    .unwrap_or(r.name.trim())
                    == actual_landing_proxy
            })
            .map(|r| r.id.clone())
    } else {
        Some(best_relay.id.clone())
    };
    let Some(effective_selected_id) = resolved_landing_relay_id else {
        // Never masquerade an unmapped Mihomo proxy display name as a SQLite relay ID.
        state.log_app_event(
            "warning",
            "国内提速",
            &format!(
                "{trigger_source}切备重载后实际落点「{actual_landing_proxy}」未映射到本地中转库，跳过伪报选定 ID"
            ),
        );
        sync_tray_and_window_side_effects(app, state, &cfg);
        emit_config_updated(app, &cfg);
        emit_relays_updated(app);
        emit_runtime_snapshot(app, state);
        return None;
    };
    let audit_target_id = effective_selected_id.clone();
    let audit_target_proxy_name = actual_landing_proxy.to_string();
    // Controlled post-L2 health re-verification: if health published while L2 reload/drain was in
    // flight and the actual landed relay is no longer clean, ABORT committing failover success
    // (never reset streaks, stamp cooldown, emit success logs, or return `Some` on a stale ticket!).
    if state.preaccel_health_publish_epoch() != written_health_epoch
        && verify_preaccel_target_still_clean_with_epoch(state, &effective_selected_id, None)
            .is_none()
    {
        state.request_preaccel_health_recheck();
        if enabled_relays
            .first()
            .is_some_and(|top| top.id != best_relay.id)
        {
            state.set_preaccel_active_relay_is_auto_failover(true);
        }
        state.watchdog_wake_notify.notify_one();
        state.log_app_event(
            "warning",
            "国内提速",
            &format!(
                "{trigger_source}切备重载落位「{actual_landing_proxy}」后二次健康核验已失效，已中止旧票成功签结并排队看门狗复核"
            ),
        );
        sync_tray_and_window_side_effects(app, state, &cfg);
        emit_config_updated(app, &cfg);
        emit_relays_updated(app);
        emit_runtime_snapshot(app, state);
        return None;
    }

    if prev_confirmed_single_primary {
        state.reset_relay_low_down_streak(&current_primary.id);
        state.reset_preaccel_high_priority_healthy_streak(&current_primary.id);
    }
    state.reset_preaccel_high_priority_healthy_streak(&best_relay.id);
    if effective_selected_id != best_relay.id {
        state.reset_preaccel_high_priority_healthy_streak(&effective_selected_id);
    }
    let is_non_top_backup = enabled_relays
        .first()
        .is_some_and(|top| top.id != effective_selected_id);
    state.set_preaccel_active_relay_is_auto_failover(is_non_top_backup);
    for rid in &extra_degraded_live_relay_ids {
        state.reset_relay_low_down_streak(rid);
        state.reset_preaccel_high_priority_healthy_streak(rid);
    }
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
    if primary_soft_grace_active {
        state.log_app_event(
            "info",
            "国内提速",
            &format!(
                "{trigger_source}触发国内提速温和切备：原主力「{}」轻度吞吐劣化（{degradation_reason}）→ 已将新连接切至健康备线「{}」（{backup_brief}），保留旧中转在途长流平滑排空（若旧中转转为黑洞/失速/持续高延迟将自动穿透清理）{landing_note}",
                current_primary.name, best_relay.name
            ),
        );
    } else {
        state.log_app_event(
            "warning",
            "国内提速",
            &format!(
                "{trigger_source}触发国内提速自动熔断切备：原主力「{}」劣化（{degradation_reason}）→ 已切换至健康备线「{}」（{backup_brief}）{landing_note}",
                current_primary.name, best_relay.name
            ),
        );
    }
    state.record_preaccel_auto_switch_at();
    sync_tray_and_window_side_effects(app, state, &cfg);
    emit_config_updated(app, &cfg);
    emit_relays_updated(app);
    emit_runtime_snapshot(app, state);
    Some(PreAccelFailoverResult {
        departed_relay_id: prev_confirmed_single_primary.then(|| current_primary.id.clone()),
        selected_relay_id: effective_selected_id,
    })
}

/// Smoothly return `cfg.preaccel.active_relay_id` from a lower-priority failover backup to a
/// strictly higher-priority (`priority ASC`) enabled domestic relay once fresh same-batch E2E
/// throughput proves the higher-priority relay is clearly faster (Channel A) or consistently
/// full-health across 2+ batches (Channel B).
///
/// Strictly zero-disruption:
/// - Never alters DB `priority` ordering (only updates `cfg.preaccel.active_relay_id`);
/// - Never runs while two-layer LB is active or `preaccel_guard` holds a single-relay override;
/// - Never calls `drain_zombie_connections_for_faulty_relays` (existing live connections keep
///   flowing uninterrupted while new dials smoothly land on the recovered higher-priority relay).
pub(crate) async fn maybe_smooth_return_to_higher_priority_preaccel_relay(
    app: &AppHandle,
    state: &AppState,
    trigger_source: &str,
    batch_ctx: &RelayBatchFailoverContext,
) -> Option<PreAccelFailoverResult> {
    let quick_cfg = state.snapshot_config();
    if !quick_cfg.preaccel.enabled
        || !quick_cfg.preaccel.auto_failover
        || !state.is_preaccel_active_relay_auto_failover()
    {
        return None;
    }

    let _cfg_guard = state.config_transition_lock.lock().await;
    let prev_cfg = state.snapshot_config();
    if !prev_cfg.preaccel.enabled
        || !prev_cfg.preaccel.auto_failover
        || !state.is_preaccel_active_relay_auto_failover()
    {
        return None;
    }

    let debouncing_relay_ids = state.snapshot_active_low_down_debounce_relay_ids();
    let cooldown_elapsed =
        state.is_preaccel_auto_switch_cooldown_elapsed(PREACCEL_SMOOTH_RETURN_COOLDOWN);
    let mut blackholed_relay_names = state
        .chain_runtime
        .live_preaccel_relay_guidance(Duration::from_secs(600))
        .map(|g| g.hard_unhealthy_relay_names)
        .unwrap_or_default();

    let (mut enabled_relays, active_nodes_opt, active_groups_opt) = match state.storage.lock() {
        Ok(db) => (
            db.list_preaccel_relays(true).unwrap_or_default(),
            db.list_nodes().ok(),
            db.list_multi_groups().ok(),
        ),
        Err(_) => return None,
    };
    if enabled_relays.len() < 2 {
        return None;
    }
    enabled_relays.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
    let pre_await_relay_snapshot = snapshot_enabled_relay_order_and_fps(&enabled_relays);
    let now_smooth = std::time::Instant::now();
    let healthy_streaks =
        state.snapshot_preaccel_high_priority_healthy_streaks_for_relays(&enabled_relays, now_smooth);
    let pre_await_routing_version = state.routing_snapshot().0;
    // Honor primary-route per-exit cross-cloud E2E and confirmed relay-wide (`"*"`) return
    // inhibitions without letting non-primary independent-group-only `(I, R)` inhibitions block
    // the primary route from returning to a healthy higher-priority relay.
    let Some(inhibited_for_primary) = collect_primary_inhibited_relay_names_for_smooth_return(
        state,
        &prev_cfg,
        &enabled_relays,
        active_nodes_opt.as_deref(),
        active_groups_opt.as_deref(),
        pre_await_routing_version,
        now_smooth,
    ) else {
        return None;
    };
    blackholed_relay_names.extend(inhibited_for_primary);

    let explicit_active_id = prev_cfg
        .preaccel
        .active_relay_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let host_selection = select_physical_host_relays(&enabled_relays);
    // Reuse the single source of truth LB predicate shared with `generator.rs` and `tray_runtime`.
    let in_two_layer_lb = crate::commands::tray_runtime::is_preaccel_pool_lb_effective(
        prev_cfg.preaccel.dispatch_strategy,
        explicit_active_id,
        &enabled_relays,
        host_selection.distinct_host_count,
    );
    if in_two_layer_lb {
        return None;
    }

    // Smooth return requires a live controller proving traffic is currently carried by the
    // configured lower-priority relay through `PREACCEL_FALLBACK_GROUP`; never override manual
    // `DIRECT`, unreachable/unconfirmed controllers, guard single-relay pins, or active LB pools.
    if !state.adapter.has_live_controller().await
        || is_live_preaccel_on_degraded_direct(state).await
    {
        return None;
    }

    let id_to_proxy_name = build_compiled_preaccel_relay_id_to_name(&enabled_relays);
    let live_selection =
        resolve_live_preaccel_selection(state, &enabled_relays, &id_to_proxy_name).await;
    let LivePreAccelSelection::FallbackSingleRelay(ref live_fallback_name) = live_selection else {
        return None;
    };
    let (current_primary_opt, configured_primary, using_live_single_override) =
        resolve_effective_primary_relay(
            &enabled_relays,
            &id_to_proxy_name,
            explicit_active_id,
            false,
            &host_selection,
            &live_selection,
        );
    if using_live_single_override {
        return None;
    }
    let current_primary = current_primary_opt?;
    let current_proxy_name = id_to_proxy_name
        .get(&current_primary.id)
        .cloned()
        .unwrap_or_else(|| current_primary.name.trim().to_string());
    if configured_primary.is_none_or(|cfg_p| cfg_p.id != current_primary.id)
        || live_fallback_name.trim() != current_proxy_name
    {
        return None;
    }

    let candidate = select_smooth_higher_priority_return_relay(
        &enabled_relays,
        &id_to_proxy_name,
        current_primary,
        &debouncing_relay_ids,
        &blackholed_relay_names,
        &healthy_streaks,
        batch_ctx,
        cooldown_elapsed,
    )?;
    let target_relay = enabled_relays.iter().find(|r| r.id == candidate.relay_id)?;
    if !state.is_routing_version(pre_await_routing_version) {
        tracing::info!(
            trigger_source,
            "routing topology changed during smooth-return live probe; aborting stale return"
        );
        return None;
    }

    // Fail-closed cross-process race guard: re-read latest disk config & SQLite order/endpoints
    // AND re-verify target health, debounce, and runtime hard-fault guidance under the commit lock.
    let (cfg, written_rev, written_preaccel_bytes, written_health_epoch) =
        match commit_preaccel_auto_selection_if_unmodified_verified(
            state,
            &prev_cfg,
            &pre_await_relay_snapshot,
            target_relay,
            true,
        ) {
        Ok(Some(quad)) => quad,
        Ok(None) => {
            tracing::info!(
                trigger_source,
                "domestic preaccel config/relay order changed externally before smooth return; aborting stale write"
            );
            return None;
        }
        Err(err) => {
            state.log_app_event(
                "warning",
                "国内提速",
                &format!(
                    "{trigger_source}平滑回切高优中转「{}」保存配置失败，已维持现役「{}」：{err}",
                    target_relay.name, current_primary.name
                ),
            );
            return None;
        }
    };

    let target_proxy_name = id_to_proxy_name
        .get(&target_relay.id)
        .cloned()
        .unwrap_or_else(|| target_relay.name.trim().to_string());

    // Pre-publish an independently owned smooth-return grace entry scoped to the live core session
    // BEFORE the L2 reload / selector switch becomes externally visible so a concurrent
    // `preaccel_guard` `Hold` tick can NEVER kill draining streams on `current_proxy_name` or lose
    // protection for any earlier still-active smooth return.
    let smooth_origin_ownership_seq = state.current_preaccel_guard_ownership_seq();
    let smooth_session_id = state.routing_snapshot().0.core_session_id;
    let Some(owned_grace_id) = state.reserve_preaccel_smooth_return_grace(
        smooth_session_id,
        current_proxy_name.clone(),
        target_proxy_name.clone(),
    ) else {
        tracing::warn!(
            trigger_source,
            relay = %current_proxy_name,
            "failed to reserve smooth-return grace (cap/session); rolling back config"
        );
        let _ = rollback_preaccel_config_if_unmodified(
            state,
            &prev_cfg,
            written_rev,
            &written_preaccel_bytes,
        );
        let live_cfg = state.snapshot_config();
        sync_tray_and_window_side_effects(app, state, &live_cfg);
        return None;
    };
    // Drain any already-dispatched Hold close chunk (<= 8 loopback DELETEs) AFTER publishing grace
    // and strictly BEFORE dispatching L2 reload (write guard dropped immediately, never held across
    // L2 `.await`), proving no late Hold DELETE can land after smooth return becomes active.
    // Fail CLOSED on barrier timeout: abort L2, revoke ONLY our grace ID, and conditionally roll
    // back `config.json` rather than proceeding without the happens-before guarantee.
    if tokio::time::timeout(
        Duration::from_secs(3),
        state.preaccel_hold_drain_barrier.write(),
    )
    .await
    .is_err()
    {
        tracing::warn!(
            trigger_source,
            "timed out waiting for in-flight preaccel_guard Hold drain chunk before smooth return; aborting L2 and rolling back"
        );
        state.remove_preaccel_smooth_return_grace(owned_grace_id);
        let rb_outcome = rollback_preaccel_config_if_unmodified(
            state,
            &prev_cfg,
            written_rev,
            &written_preaccel_bytes,
        );
        if rb_outcome == PreAccelRollbackOutcome::Failed {
            state.log_app_event(
                "warning",
                "国内提速",
                &format!(
                    "{trigger_source}平滑回切等待连接屏障超时且配置回退写盘失败，请留意当前磁盘配置状态"
                ),
            );
        }
        let live_cfg = state.snapshot_config();
        sync_tray_and_window_side_effects(app, state, &live_cfg);
        return None;
    }
    // Re-verify target health right before L2 reload if health published during the barrier wait.
    if state.preaccel_health_publish_epoch() != written_health_epoch
        && verify_preaccel_target_still_clean_with_epoch(
            state,
            &target_relay.id,
            Some(&pre_await_relay_snapshot),
        )
        .is_none()
    {
        state.remove_preaccel_smooth_return_grace(owned_grace_id);
        let _ = rollback_preaccel_config_if_unmodified(
            state,
            &prev_cfg,
            written_rev,
            &written_preaccel_bytes,
        );
        let live_cfg = state.snapshot_config();
        sync_tray_and_window_side_effects(app, state, &live_cfg);
        tracing::info!(
            trigger_source,
            target = %target_relay.name,
            "target relay health changed before smooth-return L2 dispatch; rolled back"
        );
        return None;
    }

    let reload_outcome = trigger_reload_if_running_with_options(app, state, true, false).await;
    let (reload_ok, reload_fail_reason) = match reload_outcome {
        Some(ref outcome) if !outcome.rejected => (true, None),
        Some(ref outcome) => {
            let detail = outcome
                .error
                .as_deref()
                .map(format_mihomo_error_for_user)
                .unwrap_or_else(|| "未知原因".to_string());
            (false, Some(format!("未获 L2 放行（{detail}）")))
        }
        None => (false, Some("未获得运行核重载确认".to_string())),
    };
    if !reload_ok {
        state.remove_preaccel_smooth_return_grace(owned_grace_id);
        let rb_outcome = rollback_preaccel_config_if_unmodified(
            state,
            &prev_cfg,
            written_rev,
            &written_preaccel_bytes,
        );
        let rb_note = match rb_outcome {
            PreAccelRollbackOutcome::RolledBack => "已回退磁盘配置保持现役",
            PreAccelRollbackOutcome::SupersededByExternalWrite => {
                "期间已有外部新配置写入，保留外部配置"
            }
            PreAccelRollbackOutcome::Failed => "磁盘配置回退写盘失败，请留意当前配置状态",
        };
        state.log_app_event(
            if rb_outcome == PreAccelRollbackOutcome::Failed {
                "warning"
            } else {
                "info"
            },
            "国内提速",
            &format!(
                "{trigger_source}平滑回切高优中转「{}」{}，{rb_note}「{}」",
                target_relay.name,
                reload_fail_reason.as_deref().unwrap_or("未通过"),
                current_primary.name
            ),
        );
        let live_cfg = state.snapshot_config();
        sync_tray_and_window_side_effects(app, state, &live_cfg);
        return None;
    }

    let select_ok = state
        .adapter
        .select_group_proxy(
            catcloud_core::core_adapter::PREACCEL_SELECT_GROUP_NAME,
            catcloud_core::core_adapter::PREACCEL_FALLBACK_GROUP_NAME,
        )
        .await
        .is_ok();
    if select_ok {
        state.bump_route_selection();
    }
    let post_smooth_session_id = state.last_known_core_session_id();
    let post_sel =
        resolve_live_preaccel_selection(state, &enabled_relays, &id_to_proxy_name).await;
    if matches!(post_sel, LivePreAccelSelection::ControllerUnavailable) {
        // Reload was accepted yet readback is transiently unreachable: preserve the reserved
        // 30-minute smooth-return grace (`is_soft_degraded_failover: false`) via
        // `PendingSelectorPlan` stamped with `smooth_origin_ownership_seq` (unless superseded by a
        // newer manual selection), wake watchdog promptly, AND emit UI/tray sync events since
        // `config.json` and `state.config` have already advanced!
        if state.last_manual_clear_pin_seq() > smooth_origin_ownership_seq {
            state.remove_preaccel_smooth_return_grace(owned_grace_id);
        } else {
            let (_, superseded) = state.chain_runtime.mark_selector_write_with_plan(
                post_smooth_session_id,
                PREACCEL_FALLBACK_GROUP,
                crate::watchdog::chain_runtime::PendingSelectorPlan {
                    attempt_id: 0,
                    origin: crate::watchdog::chain_runtime::PendingSelectorOrigin::CtrlReload,
                    origin_ownership_seq: smooth_origin_ownership_seq,
                    inhibitions: Vec::new(),
                    pending_quarantines: Vec::new(),
                    owned_graces: vec![crate::watchdog::chain_runtime::OwnedPendingGrace {
                        departed_relay_name: current_proxy_name.clone(),
                        grace_id: owned_grace_id,
                        is_soft_degraded_failover: false,
                        dial_fingerprint: Some(crate::commands::preaccel_relay_endpoint_fingerprint(
                            current_primary,
                        )),
                    }],
                    hard_drain_entries: Vec::new(),
                    restore_prior_direct:
                        crate::watchdog::chain_runtime::RestorePriorDirectKind::None,
                    owed_direct_teardown: false,
                    drain_retry_count: 0,
                    created_at: Some(std::time::Instant::now()),
                },
            );
            for stale_gid in superseded {
                state.remove_preaccel_smooth_return_grace(stale_gid);
            }
            state.watchdog_wake_notify.notify_one();
        }
        // Landing carrier is unreadable: unconditionally schedule a controlled health recheck!
        state.request_preaccel_health_recheck();
        state.log_app_event(
            "warning",
            "国内提速",
            &format!(
                "{trigger_source}平滑回切高优中转「{}」重载已受理但控制器回读暂不可达，已保留在途流保护待看门狗对账",
                target_relay.name
            ),
        );
        sync_tray_and_window_side_effects(app, state, &cfg);
        emit_config_updated(app, &cfg);
        emit_relays_updated(app);
        emit_runtime_snapshot(app, state);
        return None;
    }
    let landed_on_target = select_ok
        && matches!(
            &post_sel,
            LivePreAccelSelection::FallbackSingleRelay(actual) if actual == &target_proxy_name
        );
    if !landed_on_target {
        // Do NOT revoke `owned_grace_id` before compensation finishes: keep ownership until
        // readback proves we actually returned onto `current_proxy_name`; if compensation leaves
        // live traffic on another carrier or becomes unreadable, confirm or hand off protection!
        let rb_outcome = rollback_preaccel_config_if_unmodified(
            state,
            &prev_cfg,
            written_rev,
            &written_preaccel_bytes,
        );
        let effective_post_sel = if rb_outcome == PreAccelRollbackOutcome::RolledBack {
            let _ = trigger_reload_if_running_with_options(app, state, true, false).await;
            resolve_live_preaccel_selection(state, &enabled_relays, &id_to_proxy_name).await
        } else {
            post_sel
        };
        let comp_session_id = state.last_known_core_session_id();
        let final_comp_sel = match reverify_live_ctrl_landed_carriers_after_drain(
            state,
            &enabled_relays,
            &id_to_proxy_name,
            &effective_post_sel,
        )
        .await
        {
            PostDrainCarrierVerification::StableClean(sel)
            | PostDrainCarrierVerification::StableUnhealthy(sel)
            | PostDrainCarrierVerification::DriftedOrUnreadable(sel) => sel,
        };
        sync_chain_runtime_to_live_selection(state, &final_comp_sel);
        let owned_smooth_slice = [(current_proxy_name.clone(), owned_grace_id)];
        let _ = finalize_ctrl_owned_soft_graces_for_final_selection(
            state,
            &final_comp_sel,
            comp_session_id,
            smooth_origin_ownership_seq,
            &enabled_relays,
            &id_to_proxy_name,
            &owned_smooth_slice,
            false,
            Some(&current_proxy_name),
            PREACCEL_FALLBACK_GROUP,
            PREACCEL_FALLBACK_GROUP,
            crate::watchdog::chain_runtime::PendingSelectorOrigin::CtrlReload,
        );
        let live_cfg = state.snapshot_config();
        sync_tray_and_window_side_effects(app, state, &live_cfg);
        let rb_note = match rb_outcome {
            PreAccelRollbackOutcome::RolledBack => "已安全回退配置并复读运行态",
            PreAccelRollbackOutcome::SupersededByExternalWrite => {
                "期间检测到外部新配置写入，已保留外部配置未覆盖回滚"
            }
            PreAccelRollbackOutcome::Failed => "回退写盘失败，请留意当前配置状态",
        };
        state.log_app_event(
            "info",
            "国内提速",
            &format!(
                "{trigger_source}尝试平滑回切至高优中转「{}」，但控制器回读实际未落位（最终状态：{final_comp_sel:?}），{rb_note}",
                target_relay.name
            ),
        );
        return None;
    }

    // Controlled post-L2 readback & single-epoch health verification BEFORE committing smooth-return
    // grace, clearing auto-failover ownership, or returning `Some(target_relay.id)`!
    let owned_smooth_slice = [(current_proxy_name.clone(), owned_grace_id)];
    let smooth_grace_protected = match reverify_live_ctrl_landed_carriers_after_drain(
        state,
        &enabled_relays,
        &id_to_proxy_name,
        &post_sel,
    )
    .await
    {
        PostDrainCarrierVerification::StableClean(final_smooth_sel) => {
            if state.last_manual_clear_pin_seq() > smooth_origin_ownership_seq {
                state.remove_preaccel_smooth_return_grace(owned_grace_id);
                state.log_app_event(
                    "info",
                    "国内提速",
                    &format!(
                        "{trigger_source}平滑回切高优中转「{}」复读期间检测到更新的手动切换，已让出所有权未签结回切成功",
                        target_relay.name
                    ),
                );
                let live_cfg = state.snapshot_config();
                sync_tray_and_window_side_effects(app, state, &live_cfg);
                emit_runtime_snapshot(app, state);
                return None;
            }
            state
                .chain_runtime
                .sync_active_relay_selection_only(target_proxy_name.clone(), false);
            let (_, protected) = finalize_ctrl_owned_soft_graces_for_final_selection(
                state,
                &final_smooth_sel,
                post_smooth_session_id,
                smooth_origin_ownership_seq,
                &enabled_relays,
                &id_to_proxy_name,
                &owned_smooth_slice,
                false,
                Some(&current_proxy_name),
                &target_proxy_name,
                PREACCEL_FALLBACK_GROUP,
                crate::watchdog::chain_runtime::PendingSelectorOrigin::CtrlReload,
            );
            protected
        }
        PostDrainCarrierVerification::DriftedOrUnreadable(actual) => {
            let back_on_departed = matches!(
                &actual,
                LivePreAccelSelection::DirectSelectedRelay(a)
                    | LivePreAccelSelection::FallbackSingleRelay(a)
                    if a == &current_proxy_name
            );
            if back_on_departed {
                // Controller actually remained/reverted onto old backup `current_proxy_name`:
                // revoke the unused `B -> A` grace reservation, conditionally roll back the
                // unmodified `config.json` write so subsequent smooth-return cycles are NOT wedged
                // by a stale config-vs-live override mismatch, and keep auto-failover ownership!
                state.remove_preaccel_smooth_return_grace(owned_grace_id);
                let _ = rollback_preaccel_config_if_unmodified(
                    state,
                    &prev_cfg,
                    written_rev,
                    &written_preaccel_bytes,
                );
                sync_chain_runtime_to_live_selection(state, &actual);
            } else {
                // Readable external drift (including manual DIRECT / LB / another relay) settles
                // owned grace immediately without queuing a stale `PendingSelectorPlan`; ONLY
                // `ControllerUnavailable` hands off to `reconcile_selector` with
                // `smooth_origin_ownership_seq`!
                sync_chain_runtime_to_live_selection(state, &actual);
                let _ = finalize_ctrl_owned_soft_graces_for_final_selection(
                    state,
                    &actual,
                    post_smooth_session_id,
                    smooth_origin_ownership_seq,
                    &enabled_relays,
                    &id_to_proxy_name,
                    &owned_smooth_slice,
                    false,
                    Some(&current_proxy_name),
                    PREACCEL_FALLBACK_GROUP,
                    PREACCEL_FALLBACK_GROUP,
                    crate::watchdog::chain_runtime::PendingSelectorOrigin::CtrlReload,
                );
            }
            state.watchdog_wake_notify.notify_one();
            state.log_app_event(
                "warning",
                "国内提速",
                &format!(
                    "{trigger_source}平滑回切高优中转「{}」后复读发现运行态已漂移或暂不可达（{actual:?}），保留自动切备跟踪并已排队看门狗复核，未按旧目标签结成功",
                    target_relay.name
                ),
            );
            let live_cfg = state.snapshot_config();
            sync_tray_and_window_side_effects(app, state, &live_cfg);
            emit_config_updated(app, &live_cfg);
            emit_relays_updated(app);
            emit_runtime_snapshot(app, state);
            return None;
        }
        PostDrainCarrierVerification::StableUnhealthy(final_smooth_sel) => {
            // Traffic IS confirmed on `target_proxy_name`, so confirm the 30m grace (unless a newer
            // manual selection superseded us) to shield old streams while watchdog immediately
            // rechecks the degraded target, yet NEVER clear `preaccel_active_relay_is_auto_failover`
            // or report smooth-return success!
            state
                .chain_runtime
                .sync_active_relay_selection_only(target_proxy_name.clone(), false);
            let _ = finalize_ctrl_owned_soft_graces_for_final_selection(
                state,
                &final_smooth_sel,
                post_smooth_session_id,
                smooth_origin_ownership_seq,
                &enabled_relays,
                &id_to_proxy_name,
                &owned_smooth_slice,
                false,
                Some(&current_proxy_name),
                &target_proxy_name,
                PREACCEL_FALLBACK_GROUP,
                crate::watchdog::chain_runtime::PendingSelectorOrigin::CtrlReload,
            );
            state.watchdog_wake_notify.notify_one();
            state.log_app_event(
                "warning",
                "国内提速",
                &format!(
                    "{trigger_source}平滑回切高优中转「{}」后同代核验发现目标健康已失效，已保护存量流并排队看门狗复核，未签结回切成功",
                    target_relay.name
                ),
            );
            sync_tray_and_window_side_effects(app, state, &cfg);
            emit_config_updated(app, &cfg);
            emit_relays_updated(app);
            emit_runtime_snapshot(app, state);
            return None;
        }
    };
    if !smooth_grace_protected {
        tracing::warn!(
            trigger_source,
            departed = %current_proxy_name,
            target = %target_proxy_name,
            "smooth-return landed yet 30-minute grace confirmation/re-arm failed (cap/session)"
        );
    }
    let returned_to_top = enabled_relays
        .first()
        .is_some_and(|top| top.id == target_relay.id);
    if returned_to_top {
        state.set_preaccel_active_relay_is_auto_failover(false);
    }
    state.record_preaccel_auto_switch_at();
    state.reset_relay_low_down_streak(&target_relay.id);
    state.reset_preaccel_high_priority_healthy_streak(&target_relay.id);
    sync_running_global_preaccel_if_active(state, &cfg).await;

    let reason_desc = match candidate.reason {
        PreAccelSmoothReturnReason::HigherPriorityClearlyFaster => {
            let cur_txt = match (candidate.cur_up_mbps, candidate.cur_down_mbps) {
                (Some(u), Some(d)) => format!("现役实测 ↑{u:.1}/↓{d:.1}M"),
                _ => "现役较弱".to_string(),
            };
            format!(
                "高优顺位实测显著胜出（↑{:.1}/↓{:.1}M vs {cur_txt}）",
                candidate.cand_up_mbps, candidate.cand_down_mbps
            )
        }
        PreAccelSmoothReturnReason::HigherPrioritySustainedHealthy => format!(
            "高优顺位连续 {} 轮双向满血（本轮 ↑{:.1}/↓{:.1}M）",
            candidate.healthy_streak, candidate.cand_up_mbps, candidate.cand_down_mbps
        ),
    };
    let grace_note = if smooth_grace_protected {
        "保留存量连接零断流，新连接平滑切换"
    } else {
        "新连接已切换（旧中转在途保护因上限或会话切换未能登记）"
    };
    state.log_app_event(
        if smooth_grace_protected { "info" } else { "warning" },
        "国内提速",
        &format!(
            "{trigger_source}触发高优中转平滑回切：「{}」→「{}」（{reason_desc}；{grace_note}）",
            current_primary.name, target_relay.name
        ),
    );
    sync_tray_and_window_side_effects(app, state, &cfg);
    emit_config_updated(app, &cfg);
    emit_relays_updated(app);
    emit_runtime_snapshot(app, state);
    Some(PreAccelFailoverResult {
        departed_relay_id: Some(current_primary.id.clone()),
        selected_relay_id: target_relay.id.clone(),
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

    // Serialize SQLite reorder + optional `config.json` convergence under the short cross-process
    // config write lock (released strictly before awaiting reload), snapshotting the post-lock
    // pre-commit disk config for safe conditional rollback.
    let (
        pre_commit_disk_cfg,
        prev_priorities,
        written_priorities,
        reordered,
        next_cfg,
        cfg_changed,
        written_rev,
        written_preaccel_bytes,
    ) = {
        let _cfg_lock = catcloud_core::process_guard::acquire_config_write_lock(
            &state.paths.root_data_dir,
            Duration::from_secs(3),
        )
        .map_err(|e| e.to_string())?;
        let mut latest_disk_cfg = if state.paths.config_path.is_file() {
            config::load_or_default(&state.paths).map_err(|e| e.to_string())?
        } else {
            state.clone_config()
        };
        let pre_commit_disk_cfg = Arc::new(latest_disk_cfg.clone());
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
        let written_priorities: Vec<(String, i32)> =
            reordered.iter().map(|r| (r.id.clone(), r.priority)).collect();
        let _cfg_changed = converge_active_relay_after_reorder(&mut latest_disk_cfg, &reordered);
        // Always bump `preaccel.write_revision` and persist `config.json` even when only SQLite
        // priority ordering changed (e.g. Auto mode with `active_relay_id == None`), so every
        // reorder carries a unique monotonic operation token and rollback can never undo a newer
        // same-order commit.
        let written_rev = latest_disk_cfg.preaccel.bump_write_revision();
        let written_preaccel_bytes =
            serde_json::to_vec(&latest_disk_cfg.preaccel).map_err(|e| e.to_string())?;
        if let Err(err) = config::save(&state.paths, &latest_disk_cfg) {
            if let Ok(db) = state.storage.lock() {
                let _ = db.restore_preaccel_relay_priorities_atomic(&prev_priorities);
            }
            return Err(err.to_string());
        }
        if let Ok(mut guard) = state.config.write() {
            *guard = Arc::new(latest_disk_cfg.clone());
        }
        (
            pre_commit_disk_cfg,
            prev_priorities,
            written_priorities,
            reordered,
            latest_disk_cfg,
            true,
            written_rev,
            written_preaccel_bytes,
        )
    };

    if let Some(outcome) =
        trigger_reload_if_running_with_options(&app, &state, true, false).await
    {
        if outcome.rejected {
            let _ = cfg_changed;
            let _ = rollback_preaccel_manual_selection_if_unmodified(
                &state,
                &pre_commit_disk_cfg,
                written_rev,
                &written_preaccel_bytes,
                Some(&prev_priorities),
                Some(&written_priorities),
            );
            let live_cfg_after_rb = state.snapshot_config();
            sync_tray_and_window_side_effects(&app, &state, &live_cfg_after_rb);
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
                .await
                .is_ok()
            {
                state.bump_route_selection();
            }
        }
        let post_sel = resolve_live_preaccel_selection(
            &state,
            &next_enabled_relays,
            &next_id_to_proxy_name,
        )
        .await;
        match post_sel {
            LivePreAccelSelection::FallbackSingleRelay(actual_name) => {
                state
                    .chain_runtime
                    .sync_active_relay_selection_only(actual_name, false);
            }
            LivePreAccelSelection::DirectSelectedRelay(actual_name) => {
                state
                    .chain_runtime
                    .sync_active_relay_selection_only(actual_name, true);
            }
            _ => {}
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

    state.set_preaccel_active_relay_is_auto_failover(false);
    state.clear_preaccel_smooth_return_grace();
    state.record_preaccel_auto_switch_at();
    state.request_preaccel_guard_clear_pin();
    state.bump_preaccel_manual_selection_epoch();
    if let Some(top_relay) = next_enabled_relays.first() {
        let top_map = build_compiled_preaccel_relay_id_to_name(&next_enabled_relays);
        let top_proxy = top_map
            .get(&top_relay.id)
            .map(String::as_str)
            .unwrap_or(top_relay.name.trim());
        state.chain_runtime.clear_relay_blackhole_sample(top_proxy);
    }
    if let Some(prev_id) = prev_primary_id.as_deref() {
        state.reset_preaccel_high_priority_healthy_streak(prev_id);
    }
    if let Some(next_id) = next_primary_id.as_deref() {
        state.reset_preaccel_high_priority_healthy_streak(next_id);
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

/// Resolve compiled relay names under active return inhibition for primary-route smooth return:
/// applies ONLY confirmed relay-wide (`"*"`) inhibitions and per-exit inhibitions hitting the
/// verified primary route's physical entries, keeping non-primary independent-group `(I, R)`
/// inhibitions strictly isolated. Returns `None` to fail closed if topology shifted or DB/topology
/// is transiently unreadable while active per-exit inhibitions exist.
fn collect_primary_inhibited_relay_names_for_smooth_return(
    state: &AppState,
    prev_cfg: &AppConfig,
    enabled_relays: &[PreAccelRelay],
    active_nodes_opt: Option<&[catcloud_core::models::ProxyNode]>,
    active_groups_opt: Option<&[catcloud_core::models::MultiGroup]>,
    pre_await_routing_version: crate::commands::TopologyVersion,
    now_smooth: std::time::Instant,
) -> Option<HashSet<String>> {
    if !state.has_any_active_preaccel_exit_relay_inhibit(now_smooth) {
        return Some(HashSet::new());
    }
    let id_to_name_inhibit = build_compiled_preaccel_relay_id_to_name(enabled_relays);
    let inhibited_dks = if let (Some(nodes), Some(groups)) = (active_nodes_opt, active_groups_opt) {
        let (snap_ver, topology) = state.routing_snapshot();
        if snap_ver != pre_await_routing_version {
            return None;
        }
        if !topology.bindings.is_empty() {
            let partitioned_entries =
                crate::commands::resolve_partitioned_preaccel_entry_host_keys(
                    prev_cfg, nodes, groups, &topology,
                );
            state
                .snapshot_partitioned_inhibited_relay_dial_keys(&partitioned_entries, now_smooth)
                .effective_for_primary_return()
        } else if state.has_any_active_per_exit_preaccel_relay_inhibit(now_smooth) {
            return None;
        } else {
            let empty = HashSet::new();
            state.snapshot_inhibited_relay_dial_keys_for_entries(&empty, now_smooth)
        }
    } else if state.has_any_active_per_exit_preaccel_relay_inhibit(now_smooth) {
        // Fail closed if DB failed to list nodes/groups while active per-exit inhibitions exist.
        return None;
    } else {
        let empty = HashSet::new();
        state.snapshot_inhibited_relay_dial_keys_for_entries(&empty, now_smooth)
    };
    let mut blocked = HashSet::new();
    for r in enabled_relays {
        let dk = format!(
            "{}@{}",
            r.id,
            crate::commands::preaccel_relay_endpoint_fingerprint(r)
        );
        if inhibited_dks.contains(&dk) {
            let pname = id_to_name_inhibit
                .get(&r.id)
                .cloned()
                .unwrap_or_else(|| r.name.trim().to_string());
            blocked.insert(pname);
        }
    }
    Some(blocked)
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

        // Live controller history shows timeout (0ms) or severe high latency (1030ms) with a fresh
        // RFC3339 timestamp; missing/malformed/future/stale timestamps MUST fail closed.
        let fresh_ts = chrono::Utc::now().to_rfc3339();
        assert!(is_controller_proxy_history_faulty(&serde_json::json!({
            "history": [{ "time": fresh_ts, "delay": 20 }, { "time": fresh_ts, "delay": 0 }]
        })));
        assert!(is_controller_proxy_history_faulty(&serde_json::json!({
            "history": [{ "time": fresh_ts, "delay": 1030 }]
        })));
        assert!(!is_controller_proxy_history_faulty(&serde_json::json!({
            "history": [{ "time": fresh_ts, "delay": 22 }]
        })));
        assert!(!is_controller_proxy_history_faulty(&serde_json::json!({
            "history": []
        })));
        assert!(!is_controller_proxy_history_faulty(&serde_json::json!({
            "history": [{ "delay": 0 }]
        })));
        assert!(!is_controller_proxy_history_faulty(&serde_json::json!({
            "history": [{ "time": 12345, "delay": 0 }]
        })));
        let future_ts = (chrono::Utc::now() + chrono::Duration::seconds(180)).to_rfc3339();
        assert!(!is_controller_proxy_history_faulty(&serde_json::json!({
            "history": [{ "time": future_ts, "delay": 0 }]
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
            &LivePreAccelSelection::ConfirmedDirect,
        );
        assert_eq!(eff_direct.map(|r| r.id.as_str()), Some("r3"));
        assert!(!is_ov_direct);

        let (eff_unavail, _, is_ov_unavail) = resolve_effective_primary_relay(
            &relays,
            &id_to_name,
            Some("r3"),
            false,
            &host_sel,
            &LivePreAccelSelection::ControllerUnavailable,
        );
        assert_eq!(eff_unavail.map(|r| r.id.as_str()), Some("r3"));
        assert!(!is_ov_unavail);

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
            ..Default::default()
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
            ..Default::default()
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
            ..Default::default()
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

    #[test]
    fn smooth_higher_priority_return_covers_channel_a_channel_b_and_safety_guards() {
        // Replay real scenario: P1 Shanghai recovered (20.9/22.6M, 17ms) while active P2 Hangzhou
        // is non-degraded yet slow (3.78/14.9M, 18ms).
        let relays = vec![
            mk_test_relay("r1", "Ali-SH-Self", "198.51.100.1", 1, Some(17.0), Some(20.9), Some(22.6)),
            mk_test_relay("r2", "Ali-HZ-Self", "198.51.100.2", 2, Some(18.0), Some(3.78), Some(14.9)),
            mk_test_relay("r3", "Tx-SH-Backup", "198.51.100.3", 3, Some(15.0), Some(25.0), Some(25.0)),
        ];
        let id_to_name = build_compiled_preaccel_relay_id_to_name(&relays);
        let empty = HashSet::new();
        let no_streaks = HashMap::new();

        let mut ctx_a = RelayBatchFailoverContext {
            fresh_healthy_relay_ids: ["r1", "r2", "r3"].into_iter().map(str::to_string).collect(),
            moderate_non_collapsed_relay_ids: ["r1", "r2", "r3"]
                .into_iter()
                .map(str::to_string)
                .collect(),
            batch_no_fresh_bidirectional_healthy: false,
            fresh_e2e_speeds: [
                ("r1".to_string(), (20.9, 22.6)),
                ("r2".to_string(), (3.78, 14.9)),
                ("r3".to_string(), (25.0, 25.0)),
            ]
            .into_iter()
            .collect(),
            fresh_direct_rtt_ms: [
                ("r1".to_string(), 17.0),
                ("r2".to_string(), 18.0),
                ("r3".to_string(), 15.0),
            ]
            .into_iter()
            .collect(),
            ..Default::default()
        };

        // 1. Channel A: P1 clearly faster (>=8/8M vs cur_min 3.78 < 6M, ratio 5.5x >= 2x) -> returns to P1!
        let picked = select_smooth_higher_priority_return_relay(
            &relays,
            &id_to_name,
            &relays[1],
            &empty,
            &empty,
            &no_streaks,
            &ctx_a,
            true,
        )
        .expect("Channel A must return to clearly faster P1");
        assert_eq!(picked.relay_id, "r1");
        assert_eq!(picked.reason, PreAccelSmoothReturnReason::HigherPriorityClearlyFaster);

        // 2. Cooldown not elapsed -> blocked.
        assert!(select_smooth_higher_priority_return_relay(
            &relays,
            &id_to_name,
            &relays[1],
            &empty,
            &empty,
            &no_streaks,
            &ctx_a,
            false,
        )
        .is_none());

        // 3. Already on highest priority P1 -> never returns to lower-priority P3 even if P3 is faster!
        assert!(select_smooth_higher_priority_return_relay(
            &relays,
            &id_to_name,
            &relays[0],
            &empty,
            &empty,
            &no_streaks,
            &ctx_a,
            true,
        )
        .is_none());

        // 4. Blackholed or debouncing or high-RTT (>=60ms) P1 -> blocked.
        let blackholed: HashSet<String> = [id_to_name["r1"].clone()].into_iter().collect();
        assert!(select_smooth_higher_priority_return_relay(
            &relays,
            &id_to_name,
            &relays[1],
            &empty,
            &blackholed,
            &no_streaks,
            &ctx_a,
            true,
        )
        .is_none());
        let debouncing: HashSet<String> = ["r1".to_string()].into_iter().collect();
        assert!(select_smooth_higher_priority_return_relay(
            &relays,
            &id_to_name,
            &relays[1],
            &debouncing,
            &empty,
            &no_streaks,
            &ctx_a,
            true,
        )
        .is_none());
        ctx_a.fresh_direct_rtt_ms.insert("r1".to_string(), 62.0);
        assert!(select_smooth_higher_priority_return_relay(
            &relays,
            &id_to_name,
            &relays[1],
            &empty,
            &empty,
            &no_streaks,
            &ctx_a,
            true,
        )
        .is_none());

        // 5. Channel B: both P1 (12/10M) and P2 (10/11M) are healthy (Channel A does NOT fire
        //    since cur_min 10 >= 6M); 1st streak holds, 2nd consecutive full-health streak returns!
        let ctx_b = RelayBatchFailoverContext {
            fresh_healthy_relay_ids: ["r1", "r2"].into_iter().map(str::to_string).collect(),
            moderate_non_collapsed_relay_ids: ["r1", "r2"].into_iter().map(str::to_string).collect(),
            batch_no_fresh_bidirectional_healthy: false,
            fresh_e2e_speeds: [
                ("r1".to_string(), (12.0, 10.0)),
                ("r2".to_string(), (10.0, 11.0)),
            ]
            .into_iter()
            .collect(),
            fresh_direct_rtt_ms: [("r1".to_string(), 18.0), ("r2".to_string(), 19.0)]
                .into_iter()
                .collect(),
            ..Default::default()
        };
        let streak_1: HashMap<String, u32> = [("r1".to_string(), 1)].into_iter().collect();
        assert!(select_smooth_higher_priority_return_relay(
            &relays,
            &id_to_name,
            &relays[1],
            &empty,
            &empty,
            &streak_1,
            &ctx_b,
            true,
        )
        .is_none());
        let streak_2: HashMap<String, u32> = [("r1".to_string(), 2)].into_iter().collect();
        let picked_b = select_smooth_higher_priority_return_relay(
            &relays,
            &id_to_name,
            &relays[1],
            &empty,
            &empty,
            &streak_2,
            &ctx_b,
            true,
        )
        .expect("Channel B must smoothly return on 2nd consecutive >=6/6M healthy batch");
        assert_eq!(picked_b.relay_id, "r1");
        assert_eq!(picked_b.reason, PreAccelSmoothReturnReason::HigherPrioritySustainedHealthy);
        assert_eq!(picked_b.healthy_streak, 2);

        // 6. Channel A must NOT bypass first-round debounce on the currently active relay.
        let mut ctx_active_debounce = ctx_a.clone();
        ctx_active_debounce.fresh_direct_rtt_ms.insert("r1".to_string(), 17.0);
        ctx_active_debounce.debounced_this_batch_relay_ids.insert("r2".to_string());
        assert!(
            select_smooth_higher_priority_return_relay(
                &relays,
                &id_to_name,
                &relays[1],
                &empty,
                &empty,
                &no_streaks,
                &ctx_active_debounce,
                true,
            )
            .is_none(),
            "Channel A must hold when active relay is under first-round debounce"
        );

        // 7. Missing fresh direct RTT in THIS batch must NOT fall back to stale DB `last_probe_ms`.
        let mut ctx_no_fresh_rtt = ctx_a.clone();
        ctx_no_fresh_rtt.fresh_direct_rtt_ms.remove("r1");
        assert!(
            select_smooth_higher_priority_return_relay(
                &relays,
                &id_to_name,
                &relays[1],
                &empty,
                &empty,
                &streak_2,
                &ctx_no_fresh_rtt,
                true,
            )
            .is_none(),
            "missing fresh direct RTT must reject candidate despite stale DB last_probe_ms"
        );

        // 8. Channel B must NOT regress from a substantially faster active P2 (20/20M) back to a
        //    slower P1 (6.5/6.5M), and must respect `enforce_committed_e2e_set`.
        let mut ctx_regress = ctx_b.clone();
        ctx_regress.fresh_e2e_speeds.insert("r1".to_string(), (6.5, 6.5));
        ctx_regress.fresh_e2e_speeds.insert("r2".to_string(), (20.0, 20.0));
        assert!(
            select_smooth_higher_priority_return_relay(
                &relays,
                &id_to_name,
                &relays[1],
                &empty,
                &empty,
                &streak_2,
                &ctx_regress,
                true,
            )
            .is_none(),
            "Channel B must not regress away from a much faster healthy active relay"
        );
        let mut ctx_uncommitted = ctx_b.clone();
        ctx_uncommitted.enforce_committed_e2e_set = true;
        assert!(
            select_smooth_higher_priority_return_relay(
                &relays,
                &id_to_name,
                &relays[1],
                &empty,
                &empty,
                &streak_2,
                &ctx_uncommitted,
                true,
            )
            .is_none(),
            "uncommitted DB rows must not qualify when enforce_committed_e2e_set is true"
        );

        // 9. R3 regression: when active P2 (20/20M baseline) hits a first-round debounce dip
        //    (20/2M this batch) while P1 has streak>=2 at 6.5/6.5M, Channel B MUST NOT bypass
        //    debounce by comparing 6.5 against the unconfirmed raw 2.0M dip.
        let mut ctx_r3_debounce = RelayBatchFailoverContext {
            fresh_healthy_relay_ids: ["r1".to_string(), "r2".to_string()].into_iter().collect(),
            fresh_e2e_speeds: [("r1".to_string(), (6.5, 6.5)), ("r2".to_string(), (20.0, 2.0))]
                .into_iter()
                .collect(),
            fresh_direct_rtt_ms: [("r1".to_string(), 18.0), ("r2".to_string(), 19.0)]
                .into_iter()
                .collect(),
            debounced_this_batch_relay_ids: ["r2".to_string()].into_iter().collect(),
            enforce_committed_e2e_set: true,
            committed_e2e_relay_ids: ["r1".to_string(), "r2".to_string()].into_iter().collect(),
            committed_full_blood_relay_ids: ["r1".to_string()].into_iter().collect(),
            ..Default::default()
        };
        let mut p2_fast_baseline = relays[1].clone();
        p2_fast_baseline.last_up_mbps = Some(20.0);
        p2_fast_baseline.last_down_mbps = Some(20.0);
        let relays_r3 = vec![relays[0].clone(), p2_fast_baseline];
        assert!(
            select_smooth_higher_priority_return_relay(
                &relays_r3,
                &id_to_name,
                &relays_r3[1],
                &empty,
                &empty,
                &streak_2,
                &ctx_r3_debounce,
                true,
            )
            .is_none(),
            "Channel B must hold when active P2 is under first-round debounce (20->2M dip)"
        );

        // 10. R3 regression: missing active reference speed must NOT fail-open Channel B.
        ctx_r3_debounce.debounced_this_batch_relay_ids.clear();
        ctx_r3_debounce.fresh_e2e_speeds.remove("r2");
        let mut p2_no_speed = relays[1].clone();
        p2_no_speed.last_up_mbps = None;
        p2_no_speed.last_down_mbps = None;
        p2_no_speed.last_mbps = None;
        let relays_no_ref = vec![relays[0].clone(), p2_no_speed];
        assert!(
            select_smooth_higher_priority_return_relay(
                &relays_no_ref,
                &id_to_name,
                &relays_no_ref[1],
                &empty,
                &empty,
                &streak_2,
                &ctx_r3_debounce,
                true,
            )
            .is_none(),
            "Channel B must not fail-open when active relay reference speed is missing"
        );
    }

    #[test]
    fn r1_rollback_preserves_concurrent_cli_same_relay_reselect_with_option_change() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "catcloud-r1-rollback-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let paths = catcloud_core::paths::AppPaths::from_data_dir(tmp_dir.clone(), false)
            .expect("init paths");

        let mut prev_cfg = AppConfig::default();
        prev_cfg.preaccel.sync_unified_enabled(true);
        prev_cfg.preaccel.auto_failover = true;
        prev_cfg.preaccel.active_relay_id = Some("r2".to_string());
        prev_cfg.preaccel.probe_url = "https://old-probe.example/204".to_string();
        catcloud_core::config::save(&paths, &prev_cfg).expect("save prev");
        let storage = catcloud_core::storage::Storage::open_in_memory().expect("open mem db");
        let job_guard = Arc::new(catcloud_core::process_guard::JobGuard::new().expect("job guard"));
        let state = crate::commands::AppState::new(paths.clone(), prev_cfg.clone(), storage, job_guard);

        // GUI writes smooth-return selection to r1 at revision 1.
        let mut gui_written = prev_cfg.clone();
        gui_written.preaccel.active_relay_id = Some("r1".to_string());
        let written_rev = gui_written.preaccel.bump_write_revision();
        let written_bytes = serde_json::to_vec(&gui_written.preaccel).expect("serialize written");
        catcloud_core::config::save(&paths, &gui_written).expect("save gui_written");

        // Concurrently, CLI reselects the SAME relay r1 (even with identical fields!) -> bumps
        // `write_revision` to 2, AND also updates `probe_url`.
        let mut cli_written = gui_written.clone();
        cli_written.preaccel.probe_url = "https://new-cli-probe.example/204".to_string();
        cli_written.preaccel.bump_write_revision();
        catcloud_core::config::save(&paths, &cli_written).expect("save cli_written");

        // GUI rollback MUST detect write_revision / byte mismatch and refuse to clobber CLI's write!
        let outcome = rollback_preaccel_config_if_unmodified(
            &state,
            &Arc::new(prev_cfg.clone()),
            written_rev,
            &written_bytes,
        );
        assert_eq!(outcome, PreAccelRollbackOutcome::SupersededByExternalWrite);

        let disk_after = catcloud_core::config::load_or_default(&paths).expect("load disk after");
        assert_eq!(disk_after.preaccel.active_relay_id.as_deref(), Some("r1"));
        assert_eq!(
            disk_after.preaccel.probe_url,
            "https://new-cli-probe.example/204"
        );
        assert_eq!(
            state.snapshot_config().preaccel.probe_url,
            "https://new-cli-probe.example/204"
        );

        // Identical-value external re-selection (ONLY `write_revision` bumped) must STILL block
        // rollback!
        let mut same_val = prev_cfg.clone();
        same_val.preaccel.active_relay_id = Some("r1".to_string());
        let rev_a = same_val.preaccel.bump_write_revision();
        let bytes_a = serde_json::to_vec(&same_val.preaccel).expect("serialize a");
        let mut same_val_reselected = same_val.clone();
        same_val_reselected.preaccel.bump_write_revision();
        catcloud_core::config::save(&paths, &same_val_reselected)
            .expect("save same-value reselect");
        let rb_blocked = rollback_preaccel_config_if_unmodified(
            &state,
            &Arc::new(prev_cfg.clone()),
            rev_a,
            &bytes_a,
        );
        assert_eq!(
            rb_blocked,
            PreAccelRollbackOutcome::SupersededByExternalWrite,
            "identical-value reselect bumping write_revision must supersede rollback"
        );

        // When our own rollback legitimately owns `write_revision`, a concurrent non-preaccel edit
        // (e.g. `dns.fake_ip_range`) MUST be preserved cleanly.
        same_val.dns.fake_ip_range = "198.18.0.1/16".to_string();
        catcloud_core::config::save(&paths, &same_val).expect("save with concurrent dns edit");
        let rb_ok = rollback_preaccel_config_if_unmodified(
            &state,
            &Arc::new(prev_cfg),
            rev_a,
            &bytes_a,
        );
        assert_eq!(rb_ok, PreAccelRollbackOutcome::RolledBack);
        let after_ok = catcloud_core::config::load_or_default(&paths).expect("load after ok");
        assert_eq!(after_ok.preaccel.active_relay_id.as_deref(), Some("r2"));
        assert!(after_ok.preaccel.write_revision > rev_a);
        assert_eq!(after_ok.dns.fake_ip_range, "198.18.0.1/16");
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn preserve_relay_speed_ref_clears_metrics_on_any_seven_column_dial_change() {
        let mut base = mk_test_relay(
            "r1",
            "Ali-SH",
            "203.0.113.10",
            1,
            Some(30.0),
            Some(20.0),
            Some(18.0),
        );
        base.last_mbps = Some(18.0);
        base.password = "secret-a".to_string();
        base.sni = Some("a.example.com".to_string());
        base.skip_cert_verify = false;
        base.supports_ipv6 = false;
        base.last_direct_up_mbps = Some(40.0);
        base.last_direct_down_mbps = Some(35.0);
        base.last_speed_ref_node = Some("TW-01".to_string());

        // Cosmetic rename preserves cached speed metrics and reference node.
        let mut renamed = base.clone();
        renamed.name = "Ali-SH-Renamed".to_string();
        renamed.last_speed_ref_node = None;
        renamed.last_direct_up_mbps = None;
        renamed.last_direct_down_mbps = None;
        preserve_relay_speed_ref_on_edit(&mut renamed, Some(&base));
        assert_eq!(renamed.last_up_mbps, Some(20.0));
        assert_eq!(renamed.last_direct_up_mbps, Some(40.0));
        assert_eq!(renamed.last_speed_ref_node.as_deref(), Some("TW-01"));

        // Changing password, SNI, skip_cert_verify, or supports_ipv6 MUST wipe cached metrics.
        for mutate in [
            Box::new(|r: &mut PreAccelRelay| r.password = "secret-b".to_string())
                as Box<dyn Fn(&mut PreAccelRelay)>,
            Box::new(|r: &mut PreAccelRelay| r.sni = Some("b.example.com".to_string())),
            Box::new(|r: &mut PreAccelRelay| r.skip_cert_verify = true),
            Box::new(|r: &mut PreAccelRelay| r.supports_ipv6 = true),
        ] {
            let mut edited = base.clone();
            mutate(&mut edited);
            preserve_relay_speed_ref_on_edit(&mut edited, Some(&base));
            assert!(edited.last_probe_ms.is_none());
            assert!(edited.last_up_mbps.is_none());
            assert!(edited.last_down_mbps.is_none());
            assert!(edited.last_mbps.is_none());
            assert!(edited.last_direct_up_mbps.is_none());
            assert!(edited.last_direct_down_mbps.is_none());
            assert!(edited.last_speed_ref_node.is_none());
        }
    }

    #[test]
    fn preaccel_three_way_merge_and_ui_dto_preserve_concurrent_cli_selection() {
        let mut base = AppConfig::default();
        base.preaccel.sync_unified_enabled(true);
        base.preaccel.active_relay_id = Some("relay-a".to_string());
        base.preaccel.probe_url = "https://old-probe.example/204".to_string();
        base.preaccel.write_revision = 5;

        // 1. Unrelated desktop settings save via `apply_ui_dto` MUST NOT bump `write_revision` or
        //    report semantic preaccel diffs.
        let mut dto = crate::commands::UiAppConfigDto::from(&base);
        dto.personalization.ui_language = "en".to_string();
        let mut after_ui = base.clone();
        crate::commands::state::apply_ui_dto(&mut after_ui, &dto);
        assert_eq!(after_ui.preaccel.write_revision, 5);
        assert!(base.preaccel.semantic_eq(&after_ui.preaccel));

        // Simulate concurrent CLI `preaccel select relay-b` advancing disk to revision 6.
        let mut disk = base.clone();
        disk.preaccel.active_relay_id = Some("relay-b".to_string());
        disk.preaccel.bump_write_revision();
        assert_eq!(disk.preaccel.write_revision, 6);

        // Merging unrelated UI edit onto disk MUST keep CLI's `relay-b` and revision 6 untouched.
        let mut merged_unrelated = disk.preaccel.clone();
        let changed_unrelated =
            merged_unrelated.merge_changed_fields_from(&base.preaccel, &after_ui.preaccel);
        assert!(!changed_unrelated);
        assert_eq!(
            merged_unrelated.active_relay_id.as_deref(),
            Some("relay-b")
        );
        assert_eq!(merged_unrelated.write_revision, 6);

        // 2. Partial preaccel patch (desktop only changes `probe_url`) MUST apply ONLY `probe_url`
        //    onto latest disk and preserve CLI's concurrent `active_relay_id = relay-b`.
        let mut desired_partial = base.preaccel.clone();
        desired_partial.probe_url = "https://new-probe.example/204".to_string();
        let mut merged_partial = disk.preaccel.clone();
        let changed_partial =
            merged_partial.merge_changed_fields_from(&base.preaccel, &desired_partial);
        assert!(changed_partial);
        assert_eq!(merged_partial.probe_url, "https://new-probe.example/204");
        assert_eq!(merged_partial.active_relay_id.as_deref(), Some("relay-b"));
    }

    #[tokio::test]
    async fn smooth_return_barrier_timeout_blocks_while_hold_chunk_holds_read_lock() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "catcloud_barrier_timeout_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let paths = catcloud_core::paths::AppPaths::from_data_dir(tmp_dir.clone(), false)
            .expect("create temp AppPaths");
        let storage = catcloud_core::storage::Storage::open_in_memory().expect("open mem db");
        let job_guard = Arc::new(JobGuard::new().expect("job guard"));
        let state = crate::commands::AppState::new(paths, AppConfig::default(), storage, job_guard);

        let grace_id = state
            .record_preaccel_smooth_return_grace(
                1,
                "Ali-HZ".to_string(),
                "Ali-SH".to_string(),
            )
            .expect("smooth grace");
        let hold_read_guard = state.preaccel_hold_drain_barrier.read().await;
        let timed_out = tokio::time::timeout(
            Duration::from_millis(60),
            state.preaccel_hold_drain_barrier.write(),
        )
        .await
        .is_err();
        assert!(timed_out, "write barrier must time out while Hold chunk holds read guard");
        state.remove_preaccel_smooth_return_grace(grace_id);
        assert!(
            state
                .snapshot_active_preaccel_smooth_return_graces(1, std::time::Instant::now())
                .is_empty(),
            "aborted smooth return must revoke its owned grace id"
        );
        drop(hold_read_guard);
        assert!(
            tokio::time::timeout(
                Duration::from_millis(60),
                state.preaccel_hold_drain_barrier.write(),
            )
            .await
            .is_ok(),
            "write barrier must succeed immediately once Hold chunk releases read guard"
        );
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn partition_failover_departed_relays_gracefully_spares_soft_low_speed_and_drains_hard_faults() {
        let mut sh_soft = mk_test_relay("r-sh", "Ali-SH", "203.0.113.10", 1, Some(20.0), Some(2.35), Some(17.5));
        sh_soft.last_probe_ms = Some(20.0);
        let hz_healthy = mk_test_relay("r-hz", "Ali-HZ", "203.0.113.11", 2, Some(20.5), Some(18.4), Some(13.6));
        let tx_collapsed = mk_test_relay("r-tx", "Tencent-SH", "203.0.113.12", 3, Some(18.0), Some(0.4), Some(12.0));
        let hi_lat = mk_test_relay("r-hi", "High-Lat", "203.0.113.13", 4, Some(140.0), Some(2.2), Some(14.0));
        let relays = vec![sh_soft, hz_healthy, tx_collapsed, hi_lat];
        let id_to_name = build_compiled_preaccel_relay_id_to_name(&relays);
        let sh_name = id_to_name["r-sh"].clone();
        let hz_name = id_to_name["r-hz"].clone();
        let tx_name = id_to_name["r-tx"].clone();
        let hi_name = id_to_name["r-hi"].clone();

        // 1. Soft-only Ali-SH goes to graceful drain; collapsed/high-lat/DIRECT token MUST hard-drain.
        let (hard, soft) = partition_failover_departed_relays(
            &[
                sh_name.clone(),
                tx_name.clone(),
                hi_name.clone(),
                PREACCEL_DEGRADED_DIRECT_TOKEN.to_string(),
                hz_name.clone(),
            ],
            &relays,
            &id_to_name,
            &HashSet::new(),
            &HashSet::new(),
            Some(&hz_name),
        );
        assert_eq!(soft, vec![sh_name.clone()]);
        assert_eq!(
            hard,
            vec![tx_name, hi_name, PREACCEL_DEGRADED_DIRECT_TOKEN.to_string()]
        );

        // 2. If live guidance marks Ali-SH as blackhole/hard-unhealthy OR live history reports fault,
        //    Ali-SH MUST be promoted back to hard drain.
        let live_hard: HashSet<String> = [sh_name.clone()].into_iter().collect();
        let (hard_bh, soft_bh) = partition_failover_departed_relays(
            &[sh_name.clone()],
            &relays,
            &id_to_name,
            &live_hard,
            &HashSet::new(),
            Some(&hz_name),
        );
        assert_eq!(hard_bh, vec![sh_name.clone()]);
        assert!(soft_bh.is_empty());

        let (hard_hist, soft_hist) = partition_failover_departed_relays(
            &[sh_name.clone()],
            &relays,
            &id_to_name,
            &HashSet::new(),
            &live_hard,
            Some(&hz_name),
        );
        assert_eq!(hard_hist, vec![sh_name]);
        assert!(soft_hist.is_empty());
    }

    #[test]
    fn select_failover_backup_respects_batch_debounced_ids_and_overrides_soft_hold_on_collapse() {
        let mut sh_collapsed = mk_test_relay("r-sh", "Ali-SH", "203.0.113.10", 1, Some(20.0), Some(0.5), Some(14.0));
        sh_collapsed.last_probe_ms = Some(20.0);
        let mut hz_debounced = mk_test_relay("r-hz", "Ali-HZ", "203.0.113.11", 2, Some(18.0), Some(18.0), Some(16.0));
        hz_debounced.last_probe_ms = Some(18.0);
        let mut tx_healthy = mk_test_relay("r-tx", "Tencent-SH", "203.0.113.12", 3, Some(22.0), Some(15.0), Some(15.0));
        tx_healthy.last_probe_ms = Some(22.0);
        let relays = vec![sh_collapsed.clone(), hz_debounced, tx_healthy];

        let batch_ctx = RelayBatchFailoverContext {
            batch_no_fresh_bidirectional_healthy: true,
            fresh_healthy_relay_ids: HashSet::new(),
            moderate_non_collapsed_relay_ids: HashSet::from(["r-sh".to_string()]),
            debounced_this_batch_relay_ids: HashSet::from(["r-hz".to_string()]),
            ..Default::default()
        };

        // 1. Primary collapsed (< 1.0 Mbps) MUST bypass stale `moderate_non_collapsed` hold AND
        //    skip `r-hz` (debounced in this batch) to pick `r-tx` cleanly.
        let picked = select_failover_backup_relay_id_excluding(
            &relays,
            &sh_collapsed,
            &HashSet::new(),
            &HashSet::new(),
            Some(&batch_ctx),
        );
        assert_eq!(picked.as_deref(), Some("r-tx"));

        // 2. If `r-tx` is excluded as live hard-unhealthy, selector returns None instead of
        //    promoting the debounced `r-hz` or broken `r-tx`.
        let excluded = HashSet::from(["r-tx".to_string()]);
        let none_picked = select_failover_backup_relay_id_excluding(
            &relays,
            &sh_collapsed,
            &HashSet::new(),
            &excluded,
            Some(&batch_ctx),
        );
        assert!(none_picked.is_none());

        // 3. Stale Mihomo proxy history (> 5 min old) MUST NOT escalate a mild failover to hard kill,
        //    whereas fresh timeout history (< 5 min) MUST be detected as faulty.
        let stale_ts = (chrono::Utc::now() - chrono::Duration::seconds(900)).to_rfc3339();
        let fresh_ts = (chrono::Utc::now() - chrono::Duration::seconds(30)).to_rfc3339();
        assert!(!is_controller_proxy_history_faulty(&serde_json::json!({
            "history": [{ "time": stale_ts, "delay": 0 }]
        })));
        assert!(is_controller_proxy_history_faulty(&serde_json::json!({
            "history": [{ "time": fresh_ts, "delay": 0 }]
        })));

        // 4. Tri-state partition: one-way moderate dip with missing opposite direction (Unknown,
        //    non-collapsed, low RTT) MUST go to graceful 5m drain rather than hard kill.
        let mut r_partial =
            mk_test_relay("r-part", "Partial-SH", "203.0.113.99", 5, Some(22.0), Some(2.2), None);
        r_partial.last_probe_ms = Some(22.0);
        let id_map = build_compiled_preaccel_relay_id_to_name(&[r_partial.clone()]);
        let part_name = id_map["r-part"].clone();
        let (hard_u, soft_u) = partition_failover_departed_relays(
            &[part_name.clone()],
            &[r_partial],
            &id_map,
            &HashSet::new(),
            &HashSet::new(),
            None,
        );
        assert!(hard_u.is_empty(), "non-collapsed Unknown direction must NOT escalate to hard kill");
        assert_eq!(soft_u, vec![part_name]);

        // 5. P1-1: live LB member parser MUST enforce the same semantic consistency contract as
        //    `preaccel_guard::group_members_semantically_consistent` (headless LB allowed, but
        //    malformed `now` type or contradictory `now ∉ all` fail closed to `None`).
        assert_eq!(
            parse_live_group_members_from_body(&serde_json::json!({
                "all": ["Relay-A", "Relay-B"]
            })),
            Some(vec!["Relay-A".to_string(), "Relay-B".to_string()])
        );
        assert_eq!(
            parse_live_group_members_from_body(&serde_json::json!({
                "now": null,
                "all": ["Relay-A", "Relay-B"]
            })),
            Some(vec!["Relay-A".to_string(), "Relay-B".to_string()])
        );
        assert_eq!(
            parse_live_group_members_from_body(&serde_json::json!({
                "now": "Relay-A",
                "all": ["Relay-A", "Relay-B"]
            })),
            Some(vec!["Relay-A".to_string(), "Relay-B".to_string()])
        );
        assert!(
            parse_live_group_members_from_body(&serde_json::json!({
                "now": "Relay-C-Outside",
                "all": ["Relay-A", "Relay-B"]
            }))
            .is_none(),
            "contradictory now not in all MUST fail closed"
        );
        assert!(
            parse_live_group_members_from_body(&serde_json::json!({
                "now": 123,
                "all": ["Relay-A", "Relay-B"]
            }))
            .is_none(),
            "malformed non-string now MUST fail closed"
        );
    }

    #[tokio::test]
    async fn r9_same_epoch_lb_verification_and_post_drain_carrier_drift_trigger_recheck() {
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let tmp_dir = std::env::temp_dir().join(format!(
            "catcloud_r9_ctrl_reverify_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let paths = catcloud_core::paths::AppPaths::from_data_dir(tmp_dir.clone(), false).expect("paths");
        let storage = catcloud_core::storage::Storage::open_in_memory().expect("db");
        let r_a = mk_test_relay("r-a", "Relay-A", "203.0.113.21", 1, Some(22.0), Some(18.0), Some(18.0));
        let r_b = mk_test_relay("r-b", "Relay-B", "203.0.113.22", 2, Some(24.0), Some(17.0), Some(17.0));
        storage.upsert_preaccel_relay(&r_a).expect("insert a");
        storage.upsert_preaccel_relay(&r_b).expect("insert b");
        let job_guard = Arc::new(catcloud_core::process_guard::JobGuard::new().expect("jg"));
        let mut raw_state = AppState::new(
            paths,
            catcloud_core::models::AppConfig::default(),
            storage,
            Arc::clone(&job_guard),
        );
        raw_state.adapter = Arc::new(
            catcloud_core::core_adapter::MihomoAdapter::with_controller_endpoint(
                job_guard,
                "127.0.0.1",
                port,
                "secret-r9-ctrl",
            )
            .expect("adapter"),
        );
        let state = Arc::new(raw_state);
        let enabled = vec![r_a.clone(), r_b.clone()];
        let id_map = build_compiled_preaccel_relay_id_to_name(&enabled);
        let name_a = id_map["r-a"].clone();
        let name_b = id_map["r-b"].clone();

        // 1. Both LB members clean under the SAME health publish epoch -> returns Some(ep).
        assert!(verify_preaccel_carrier_set_still_clean_same_epoch(&state, &["r-a", "r-b"]).is_some());
        verify_ctrl_landed_carriers_or_recheck(
            &state,
            &enabled,
            &id_map,
            &LivePreAccelSelection::FallbackLoadBalance(vec![name_a.clone(), name_b.clone()]),
            None,
            false,
        );
        assert!(state.take_preaccel_health_recheck().is_none());

        // 2. Single live snapshot marks Relay-B hard-unhealthy -> whole-set same-epoch check rejects
        //    LB `{A, B}` and schedules a controlled watchdog health recheck.
        state.chain_runtime.set_test_live_relay_delays(vec![
            (name_a.clone(), Some(25)),
            (name_b.clone(), None),
        ]);
        state.bump_preaccel_health_publish_epoch();
        assert!(verify_preaccel_carrier_set_still_clean_same_epoch(&state, &["r-a", "r-b"]).is_none());
        verify_ctrl_landed_carriers_or_recheck(
            &state,
            &enabled,
            &id_map,
            &LivePreAccelSelection::FallbackLoadBalance(vec![name_a.clone(), name_b.clone()]),
            None,
            false,
        );
        assert!(
            state.take_preaccel_health_recheck().is_some(),
            "whole-set same-epoch check MUST request health recheck when any LB member is hard-unhealthy"
        );

        // 3. Post-drain controller readback detects Mihomo inner Fallback drifted from Relay-A to
        //    Relay-B during drain -> immediately triggers controlled health recheck!
        let nb_srv = name_b.clone();
        let na_srv = name_a.clone();
        let select_encoded: String = PREACCEL_SELECT_GROUP
            .as_bytes()
            .iter()
            .map(|b| format!("%{b:02X}"))
            .collect();
        let select_encoded_lower = select_encoded.to_ascii_lowercase();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let na = na_srv.clone();
                let nb = nb_srv.clone();
                let sel_enc = select_encoded.clone();
                let sel_enc_l = select_encoded_lower.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first = req.lines().next().unwrap_or_default();
                    let body = if first.contains(PREACCEL_SELECT_GROUP)
                        || first.contains(&sel_enc)
                        || first.contains(&sel_enc_l)
                    {
                        serde_json::json!({
                            "name": PREACCEL_SELECT_GROUP,
                            "now": PREACCEL_FALLBACK_GROUP,
                            "all": [PREACCEL_FALLBACK_GROUP, na, nb, "DIRECT"]
                        })
                        .to_string()
                    } else {
                        // Inner Fallback rotated its head to Relay-B while drain was in flight!
                        serde_json::json!({
                            "name": PREACCEL_FALLBACK_GROUP,
                            "now": nb,
                            "all": [na, nb]
                        })
                        .to_string()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let before_drain = LivePreAccelSelection::FallbackSingleRelay(name_a.clone());
        let drift_verdict =
            reverify_live_ctrl_landed_carriers_after_drain(&state, &enabled, &id_map, &before_drain)
                .await;
        assert_eq!(
            drift_verdict,
            PostDrainCarrierVerification::DriftedOrUnreadable(
                LivePreAccelSelection::FallbackSingleRelay(name_b.clone())
            ),
            "post-drain readback MUST return DriftedOrUnreadable(Relay-B) instead of unit ()"
        );
        assert!(
            state.take_preaccel_health_recheck().is_some(),
            "carrier drift during drain (Fallback A -> B) MUST trigger controlled health recheck"
        );

        // 4. Stable on Relay-B while Relay-B is hard-unhealthy MUST return StableUnhealthy,
        //    and after Relay-B recovers MUST return StableClean.
        let before_b = LivePreAccelSelection::FallbackSingleRelay(name_b.clone());
        let unhealthy_verdict =
            reverify_live_ctrl_landed_carriers_after_drain(&state, &enabled, &id_map, &before_b)
                .await;
        assert_eq!(
            unhealthy_verdict,
            PostDrainCarrierVerification::StableUnhealthy(before_b.clone()),
            "stable yet hard-unhealthy carrier MUST return StableUnhealthy"
        );
        assert!(state.take_preaccel_health_recheck().is_some());

        state.chain_runtime.set_test_live_relay_delays(vec![
            (name_a.clone(), Some(25)),
            (name_b.clone(), Some(28)),
        ]);
        state.bump_preaccel_health_publish_epoch();
        let clean_verdict =
            reverify_live_ctrl_landed_carriers_after_drain(&state, &enabled, &id_map, &before_b)
                .await;
        srv.abort();
        assert_eq!(
            clean_verdict,
            PostDrainCarrierVerification::StableClean(before_b),
            "stable clean carrier MUST return StableClean"
        );
        assert!(state.take_preaccel_health_recheck().is_none());
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn r11_finalize_owned_soft_graces_handles_all_final_selection_transitions_and_manual_supersede() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "catcloud_r11_finalize_grace_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let paths = catcloud_core::paths::AppPaths::from_data_dir(tmp_dir.clone(), false).expect("paths");
        let storage = catcloud_core::storage::Storage::open_in_memory().expect("db");
        let job_guard = Arc::new(JobGuard::new().expect("jg"));
        let state = crate::commands::AppState::new(paths, AppConfig::default(), storage, job_guard);
        let ver = state.publish_test_routing_version();
        let sid = ver.core_session_id;

        let relay_a = mk_test_relay("r-a", "Relay-A", "203.0.113.10", 1, Some(20.0), Some(15.0), Some(15.0));
        let relay_b = mk_test_relay("r-b", "Relay-B", "203.0.113.11", 2, Some(22.0), Some(16.0), Some(16.0));
        let relay_c = mk_test_relay("r-c", "Relay-C", "203.0.113.12", 3, Some(24.0), Some(17.0), Some(17.0));
        let enabled = vec![relay_a.clone(), relay_b.clone(), relay_c.clone()];
        let id_map = build_compiled_preaccel_relay_id_to_name(&enabled);
        let name_a = id_map.get(&relay_a.id).unwrap().clone();
        let name_b = id_map.get(&relay_b.id).unwrap().clone();
        let name_c = id_map.get(&relay_c.id).unwrap().clone();

        // Plant an unrelated existing confirmed grace: MUST NEVER be wiped by any transition below.
        let unrelated_gid = state
            .record_preaccel_smooth_return_grace(sid, "Relay-Unrelated".to_string(), name_c.clone())
            .expect("unrelated");
        let origin_seq = state.current_preaccel_guard_ownership_seq();

        // Case 1: Pre-drain read was A, final post-drain read drifted to B -> confirm A -> B!
        let gid1 = state
            .reserve_preaccel_soft_failover_grace(sid, name_a.clone(), name_b.clone())
            .expect("reserve 1");
        let (cnt1, prim1) = finalize_ctrl_owned_soft_graces_for_final_selection(
            &state,
            &LivePreAccelSelection::FallbackSingleRelay(name_b.clone()),
            sid,
            origin_seq,
            &enabled,
            &id_map,
            &[(name_a.clone(), gid1)],
            true,
            Some(&name_a),
            &name_b,
            PREACCEL_FALLBACK_GROUP,
            crate::watchdog::chain_runtime::PendingSelectorOrigin::CtrlReload,
        );
        assert_eq!((cnt1, prim1), (1, true));
        let snap1 = state.snapshot_active_preaccel_smooth_return_graces(sid, std::time::Instant::now());
        assert!(snap1.iter().any(|g| g.id == gid1 && g.new_relay_name == name_b));
        assert!(snap1.iter().any(|g| g.id == unrelated_gid));
        state.remove_preaccel_smooth_return_grace(gid1);

        // Case 2: Pre-drain read was B, final post-drain read reverted to A -> revoke A's reservation!
        let gid2 = state
            .reserve_preaccel_soft_failover_grace(sid, name_a.clone(), name_b.clone())
            .expect("reserve 2");
        let (cnt2, prim2) = finalize_ctrl_owned_soft_graces_for_final_selection(
            &state,
            &LivePreAccelSelection::FallbackSingleRelay(name_a.clone()),
            sid,
            origin_seq,
            &enabled,
            &id_map,
            &[(name_a.clone(), gid2)],
            true,
            Some(&name_a),
            &name_b,
            PREACCEL_FALLBACK_GROUP,
            crate::watchdog::chain_runtime::PendingSelectorOrigin::CtrlReload,
        );
        assert_eq!((cnt2, prim2), (0, false));
        let snap2 = state.snapshot_active_preaccel_smooth_return_graces(sid, std::time::Instant::now());
        assert!(!snap2.iter().any(|g| g.id == gid2));
        assert!(snap2.iter().any(|g| g.id == unrelated_gid));

        // Case 3: Pre-drain read was B, final post-drain read landed on C -> confirm with updated label C!
        let gid3 = state
            .reserve_preaccel_soft_failover_grace(sid, name_a.clone(), name_b.clone())
            .expect("reserve 3");
        let (cnt3, prim3) = finalize_ctrl_owned_soft_graces_for_final_selection(
            &state,
            &LivePreAccelSelection::FallbackSingleRelay(name_c.clone()),
            sid,
            origin_seq,
            &enabled,
            &id_map,
            &[(name_a.clone(), gid3)],
            true,
            Some(&name_a),
            &name_b,
            PREACCEL_FALLBACK_GROUP,
            crate::watchdog::chain_runtime::PendingSelectorOrigin::CtrlReload,
        );
        assert_eq!((cnt3, prim3), (1, true));
        let snap3 = state.snapshot_active_preaccel_smooth_return_graces(sid, std::time::Instant::now());
        assert!(snap3.iter().any(|g| g.id == gid3 && g.new_relay_name == name_c));
        state.remove_preaccel_smooth_return_grace(gid3);

        // Case 4: Final post-drain read is ControllerUnavailable -> hand off owned grace in PendingSelectorPlan!
        let gid4 = state
            .reserve_preaccel_soft_failover_grace(sid, name_a.clone(), name_b.clone())
            .expect("reserve 4");
        let (cnt4, prim4) = finalize_ctrl_owned_soft_graces_for_final_selection(
            &state,
            &LivePreAccelSelection::ControllerUnavailable,
            sid,
            origin_seq,
            &enabled,
            &id_map,
            &[(name_a.clone(), gid4)],
            true,
            Some(&name_a),
            &name_b,
            PREACCEL_FALLBACK_GROUP,
            crate::watchdog::chain_runtime::PendingSelectorOrigin::CtrlReload,
        );
        assert_eq!((cnt4, prim4), (0, false));
        assert_eq!(
            state.chain_runtime.pending_selector(sid).as_deref(),
            Some(PREACCEL_FALLBACK_GROUP)
        );
        let plan = state
            .chain_runtime
            .resolve_selector_with_plan(sid, PREACCEL_FALLBACK_GROUP)
            .expect("pending plan");
        assert_eq!(plan.origin_ownership_seq, origin_seq);
        assert_eq!(plan.owned_graces.len(), 1);
        assert_eq!(plan.owned_graces[0].grace_id, gid4);
        assert_eq!(plan.owned_graces[0].departed_relay_name, name_a);
        state.remove_preaccel_smooth_return_grace(gid4);

        // Case 5: Concurrent newer manual selection during drain -> MUST revoke owned grace and
        // NEVER re-create protection or enqueue PendingSelectorPlan!
        let gid5 = state
            .reserve_preaccel_soft_failover_grace(sid, name_a.clone(), name_b.clone())
            .expect("reserve 5");
        state.clear_preaccel_smooth_return_grace();
        state.request_preaccel_guard_clear_pin();
        let (cnt5, prim5) = finalize_ctrl_owned_soft_graces_for_final_selection(
            &state,
            &LivePreAccelSelection::FallbackSingleRelay(name_c.clone()),
            sid,
            origin_seq,
            &enabled,
            &id_map,
            &[(name_a.clone(), gid5)],
            true,
            Some(&name_a),
            &name_b,
            PREACCEL_FALLBACK_GROUP,
            crate::watchdog::chain_runtime::PendingSelectorOrigin::CtrlReload,
        );
        assert_eq!((cnt5, prim5), (0, false));
        assert!(
            state
                .snapshot_active_preaccel_smooth_return_graces(sid, std::time::Instant::now())
                .is_empty(),
            "superseded finalize MUST NOT reconstruct grace cleared by newer manual selection"
        );
        assert!(state.chain_runtime.pending_selector(sid).is_none());
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn r11_late_health_invalidation_and_smooth_return_rollback_unwedge_retry() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "catcloud_r11_late_health_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let paths = catcloud_core::paths::AppPaths::from_data_dir(tmp_dir.clone(), false).expect("paths");
        let storage = catcloud_core::storage::Storage::open_in_memory().expect("db");
        let relay_a = mk_test_relay("r-a", "Relay-A", "203.0.113.10", 1, Some(20.0), Some(18.0), Some(18.0));
        let relay_b = mk_test_relay("r-b", "Relay-B", "203.0.113.11", 2, Some(22.0), Some(16.0), Some(16.0));
        storage.upsert_preaccel_relay(&relay_a).expect("upsert a");
        storage.upsert_preaccel_relay(&relay_b).expect("upsert b");
        let mut init_cfg = AppConfig::default();
        init_cfg.preaccel.enabled = true;
        init_cfg.preaccel.auto_failover = true;
        init_cfg.preaccel.active_relay_id = Some(relay_b.id.clone());
        let job_guard = Arc::new(JobGuard::new().expect("jg"));
        let state = crate::commands::AppState::new(paths.clone(), init_cfg.clone(), storage, job_guard);
        config::save(&state.paths, &init_cfg).expect("save init cfg");
        let persisted_cfg = config::load_or_default(&state.paths).expect("load persisted cfg");
        if let Ok(mut w) = state.config.write() {
            *w = Arc::new(persisted_cfg.clone());
        }
        let init_cfg_arc = Arc::new(persisted_cfg.clone());

        // 1. Late health invalidation between first clean check and second per-target verification.
        let ep1 = verify_preaccel_target_still_clean_with_epoch(&state, &relay_b.id, None)
            .expect("initially clean");
        // Independent writer marks relay_b hard-unhealthy and bumps health publish epoch.
        let mut enabled = state
            .storage
            .lock()
            .unwrap()
            .list_preaccel_relays(true)
            .expect("list enabled");
        enabled.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
        let id_map = build_compiled_preaccel_relay_id_to_name(&enabled);
        let name_b = id_map.get(&relay_b.id).unwrap().clone();
        state.chain_runtime.set_test_live_relay_delays(vec![
            (id_map.get(&relay_a.id).unwrap().clone(), Some(20)),
            (name_b.clone(), None),
        ]);
        state.bump_preaccel_health_publish_epoch();
        assert_ne!(state.preaccel_health_publish_epoch(), ep1);
        assert!(
            verify_preaccel_target_still_clean_with_epoch(&state, &relay_b.id, None).is_none(),
            "late hard-unhealthy publication MUST fail second verification and abort commit"
        );

        // 2. Smooth-return rollback on B -> A -> B revert restores `active_relay_id = r-b` so next
        //    smooth-return cycle does NOT see a false config-vs-live override mismatch.
        let snap = snapshot_enabled_relay_order_and_fps(&enabled);
        let (_, written_rev, written_bytes, _) =
            commit_preaccel_auto_selection_if_unmodified_verified(
                &state,
                &persisted_cfg,
                &snap,
                &relay_a,
                true,
            )
            .expect("commit ok")
            .expect("unmodified");
        assert_eq!(
            state.snapshot_config().preaccel.active_relay_id.as_deref(),
            Some("r-a")
        );
        let rb = rollback_preaccel_config_if_unmodified(&state, &init_cfg_arc, written_rev, &written_bytes);
        assert_eq!(rb, PreAccelRollbackOutcome::RolledBack);
        assert_eq!(
            state.snapshot_config().preaccel.active_relay_id.as_deref(),
            Some("r-b"),
            "rolling back drifted B->A->B smooth-return write restores retryable config"
        );
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn smooth_return_inhibit_blacklist_isolates_independent_per_exit_from_primary_route() {
        use catcloud_core::core_adapter::config_compiler::{
            CompiledDialerBinding, CompiledRoutingTopology,
        };
        use catcloud_core::models::{MultiGroup, ProxyNode, RouteTargetMode};

        let tmp_dir = std::env::temp_dir().join(format!(
            "catcloud-p104-smooth-inhibit-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let paths = catcloud_core::paths::AppPaths::from_data_dir(tmp_dir.clone(), true).unwrap();
        let storage = catcloud_core::storage::Storage::open_in_memory().unwrap();
        let mut cfg = AppConfig::default();
        cfg.route_mode = RouteTargetMode::Group;
        cfg.active_group_id = Some("grp-main".into());
        let state = crate::commands::AppState::new(
            paths,
            cfg.clone(),
            storage,
            Arc::new(catcloud_core::process_guard::JobGuard::new().unwrap()),
        );

        let n_main = ProxyNode {
            id: "n-main".into(),
            sub_id: "sub-1".into(),
            name: "Main-TW".into(),
            server: "198.51.100.11".into(),
            port: 443,
            enabled: true,
            ..Default::default()
        };
        let n_indep = ProxyNode {
            id: "n-indep".into(),
            sub_id: "sub-1".into(),
            name: "Indep-JP".into(),
            server: "198.51.100.22".into(),
            port: 443,
            enabled: true,
            ..Default::default()
        };
        let mut g_main = MultiGroup::default();
        g_main.id = "grp-main".into();
        g_main.name = "主力组".into();
        g_main.member_node_ids = vec!["n-main".into()];
        g_main.active_node_id = Some("n-main".into());

        let mut g_indep = MultiGroup::default();
        g_indep.id = "grp-indep".into();
        g_indep.name = "规则独立组".into();
        g_indep.independent_routing = true;
        g_indep.match_rules = vec!["DOMAIN-SUFFIX,app.example.invalid".into()];
        g_indep.member_node_ids = vec!["n-indep".into()];
        g_indep.active_node_id = Some("n-indep".into());

        let nodes = vec![n_main, n_indep];
        let groups = vec![g_main, g_indep];

        let mut topo = CompiledRoutingTopology::default();
        topo.group_names.insert("grp-main".into(), "主力组".into());
        topo.group_names
            .insert("grp-indep".into(), "规则独立组".into());
        topo.select_group_ids.insert("grp-main".into());
        topo.select_group_ids.insert("grp-indep".into());
        topo.group_members
            .insert("grp-main".into(), vec!["n-main".into()]);
        topo.group_members
            .insert("grp-indep".into(), vec!["n-indep".into()]);
        topo.bindings
            .insert("n-main".into(), CompiledDialerBinding::GlobalPreAccel);
        topo.bindings
            .insert("n-indep".into(), CompiledDialerBinding::GlobalPreAccel);
        state.publish_test_topology(topo);
        let ver = state.routing_snapshot().0;

        let relay_a = PreAccelRelay {
            id: "r-a".into(),
            name: "Relay-A".into(),
            server: "192.0.2.1".into(),
            port: 443,
            priority: 1,
            enabled: true,
            ..Default::default()
        };
        let relay_b = PreAccelRelay {
            id: "r-b".into(),
            name: "Relay-B".into(),
            server: "192.0.2.2".into(),
            port: 443,
            priority: 2,
            enabled: true,
            ..Default::default()
        };
        let relays = vec![relay_a.clone(), relay_b.clone()];
        let id_to_name = build_compiled_preaccel_relay_id_to_name(&relays);
        let name_a = id_to_name.get("r-a").unwrap().clone();
        let name_b = id_to_name.get("r-b").unwrap().clone();
        let dk_a = format!(
            "r-a@{}",
            crate::commands::preaccel_relay_endpoint_fingerprint(&relay_a)
        );
        let dk_b = format!(
            "r-b@{}",
            crate::commands::preaccel_relay_endpoint_fingerprint(&relay_b)
        );
        let t0 = std::time::Instant::now();

        // Independent-only per-exit inhibition on Relay-A + relay-wide inhibition on Relay-B.
        let _ = state.record_preaccel_exit_relay_inhibit("198.51.100.22:443", &dk_a, t0);
        let _ = state.record_preaccel_exit_relay_inhibit(
            crate::commands::PREACCEL_RELAY_GLOBAL_INHIBIT_ENTRY_KEY,
            &dk_b,
            t0,
        );
        let blocked = collect_primary_inhibited_relay_names_for_smooth_return(
            &state,
            &cfg,
            &relays,
            Some(&nodes),
            Some(&groups),
            ver,
            t0 + Duration::from_secs(5),
        )
        .expect("resolved");
        assert!(
            !blocked.contains(&name_a),
            "independent-group-only (I, R) inhibit must NOT blacklist Relay-A for primary smooth return: {blocked:?}"
        );
        assert!(
            blocked.contains(&name_b),
            "relay-wide (*) inhibit must blacklist Relay-B for primary smooth return"
        );

        // Primary-entry inhibition on Relay-A MUST blacklist Relay-A.
        let _ = state.record_preaccel_exit_relay_inhibit("198.51.100.11:443", &dk_a, t0);
        let blocked_primary = collect_primary_inhibited_relay_names_for_smooth_return(
            &state,
            &cfg,
            &relays,
            Some(&nodes),
            Some(&groups),
            ver,
            t0 + Duration::from_secs(5),
        )
        .expect("resolved");
        assert!(blocked_primary.contains(&name_a));

        drop(state);
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}

