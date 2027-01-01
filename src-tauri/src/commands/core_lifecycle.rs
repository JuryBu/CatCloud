use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;
use catcloud_core::config;
use catcloud_core::core_adapter::binary_resolver::compute_file_sha256;
use catcloud_core::core_adapter::binary_resolver::resolve_mihomo_binary;
#[cfg(target_os = "windows")]
use catcloud_core::core_adapter::binary_resolver::resolve_mihomo_binary_with_exe_dir;
use catcloud_core::core_adapter::config_compiler::CompileInput;
use catcloud_core::core_adapter::config_compiler::compile_mihomo_config_with_tun_excludes_and_affinities;
use catcloud_core::core_adapter::config_compiler::is_effective_domestic_im_tun_bypass_enabled;
use catcloud_core::core_adapter::domestic_im_bypass::adopt_live_im_bypass_cidrs_with_meta;
use catcloud_core::core_adapter::domestic_im_bypass::build_applied_tun_route_exclude_meta;
use catcloud_core::core_adapter::domestic_im_bypass::config_fake_ip_ranges;
use catcloud_core::core_adapter::domestic_im_bypass::load_effective_domestic_im_bypass_cidrs_for_config;
use catcloud_core::core_adapter::domestic_im_bypass::read_domestic_im_bypass_cache_status;
use catcloud_core::core_adapter::domestic_im_bypass::refresh_domestic_im_bypass_cache;
use catcloud_core::core_adapter::domestic_im_bypass::remove_applied_tun_route_exclude_meta;
use catcloud_core::core_adapter::domestic_im_bypass::write_applied_tun_route_exclude_meta;
use catcloud_core::core_adapter::hot_reload::DiskReloadOptions;
use catcloud_core::core_adapter::hot_reload::read_live_tun_route_exclude_from_path;
use catcloud_core::core_adapter::mihomo::generate_controller_secret;
use catcloud_core::core_adapter::mihomo::verify_config_with_binary;
use catcloud_core::core_adapter::port_guard::AllocatedPorts;
use catcloud_core::core_adapter::port_guard::allocate_safe_ports;
use catcloud_core::core_adapter::CoreAdapter;
use catcloud_core::core_adapter::CoreRuntimeStatus;
use catcloud_core::core_adapter::CoreStartRequest;
use catcloud_core::core_adapter::ReloadLevel;
use catcloud_core::core_adapter::ReloadOutcome;
use catcloud_core::core_adapter::TrafficTick;
#[cfg(target_os = "windows")]
use catcloud_core::core_adapter::TunServiceStatus;
#[cfg(target_os = "windows")]
use catcloud_core::core_adapter::install_or_upgrade_tun_service_elevated;
#[cfg(target_os = "windows")]
use catcloud_core::core_adapter::resolve_bundled_helper_service_binary;
#[cfg(target_os = "windows")]
use catcloud_core::core_adapter::resolve_helper_service_binary;
#[cfg(target_os = "windows")]
use catcloud_core::core_adapter::sync_tun_service_core_elevated;
#[cfg(target_os = "windows")]
use catcloud_core::core_adapter::uninstall_tun_service_elevated;
use catcloud_core::models::AppConfig;
use catcloud_core::models::ProxyMode;
use catcloud_core::models::RouteTargetMode;
use catcloud_core::models::validate_group_chain_safety;
use catcloud_core::platform::ThirdPartyTunConflict;
#[cfg(not(test))]
use catcloud_core::platform::detect_active_third_party_tun;
use catcloud_core::AppPaths;
use chrono::Utc;
use tauri::AppHandle;
use tauri::Emitter;
use tauri::Manager;
use tauri::State;

use crate::commands::state::AppState;
use crate::commands::state::AtomicBoolRefResetGuard;
use crate::commands::state::CachedRealtimeMetrics;
use crate::commands::state::CoreRuntimeInfoDto;
use crate::commands::state::EVENT_CONFIG_UPDATED;
use crate::commands::state::EVENT_TRAFFIC;
use crate::commands::state::InstallTunServiceResultDto;
use crate::commands::state::TrafficEventPayload;
use crate::commands::state::TunServiceStatusDto;
use crate::commands::state::UiAppConfigDto;
use crate::commands::state::UninstallTunServiceResultDto;
use crate::commands::state::routing::{
    AppliedRouting, RoutingUpdate, apply_routing_disk_reload, runtime_yaml_hash,
};
use crate::commands::state::summarize_connections;
use crate::commands::strategy_rank::effective_nodes_for_group_selection;
use crate::commands::strategy_rank::is_valid_group_member;
use crate::commands::strategy_rank::reconcile_group_best_node_in_memory_with_runtime_and_subs_and_groups;
use crate::commands::strategy_rank::sanitize_group_active_node_with_runtime_and_subs_and_groups;
use crate::commands::system_proxy::apply_system_proxy_if_still_enabled;
use crate::commands::system_proxy::can_auto_start_standalone_windivert_for_state;
use crate::commands::system_proxy::clear_system_proxy_if_owned_with_hint;
#[cfg(target_os = "windows")]
use crate::commands::system_proxy::collect_excluded_pids_for_global_preaccel;
use crate::commands::system_proxy::coordinate_global_preaccel_on_tun_transition;
use crate::commands::system_proxy::load_enabled_preaccel_relays;
use crate::commands::system_proxy::maybe_spawn_auto_windivert_download;
#[cfg(target_os = "windows")]
use crate::commands::system_proxy::relaunch_self_with_elevation_flags;
use crate::commands::system_proxy::start_global_preaccel_engine;
use crate::commands::tray_runtime::build_runtime_info_dto;
use crate::commands::tray_runtime::config_may_have_tun;
use crate::commands::tray_runtime::effective_config_for_runtime;
use crate::commands::tray_runtime::effective_tun_enabled;
use crate::commands::tray_runtime::emit_config_updated;
use crate::commands::tray_runtime::emit_groups_updated;
use crate::commands::tray_runtime::format_mihomo_error_for_user;
use crate::commands::tray_runtime::has_enabled_nodes;
use crate::commands::tray_runtime::is_live_tun_active;
use crate::commands::tray_runtime::is_tun_privilege_ready;
use crate::commands::tray_runtime::is_tun_privilege_ready_for_config;
use crate::commands::tray_runtime::sync_tray_and_window_side_effects;
use crate::commands::tray_runtime::tun_needs_admin_error_message;

pub(crate) fn format_third_party_tun_conflict_message(conflict: &ThirdPartyTunConflict) -> String {
    let addr_text = if conflict.ipv4_addrs.is_empty() {
        "默认路由".to_string()
    } else {
        conflict.ipv4_addrs.join(", ")
    };
    format!(
        "检测到第三方虚拟网卡「{}」（{}，网段 {}）正在运行，强行开启会引发地址/路由冲突或断网；请先关闭其他代理软件的虚拟网卡（TUN）后再开启 CatCloud 虚拟网卡",
        conflict.adapter_name, conflict.description, addr_text
    )
}

pub(crate) fn check_third_party_tun_conflict_for_cfg(
    state: &AppState,
    cfg: &AppConfig,
) -> Option<ThirdPartyTunConflict> {
    // Never block when CatCloud's own TUN is already active inside the live core.
    let rt = state.snapshot_runtime();
    if rt.running && rt.tun_active_in_core {
        return None;
    }
    #[cfg(test)]
    {
        let _ = cfg;
        return None;
    }
    #[cfg(not(test))]
    {
        let runtime_yaml = state.paths.runtime_dir.join("runtime.yaml");
        let (own_name_bufs, target_cidr) =
            catcloud_core::core_adapter::config_compiler::resolve_effective_tun_device_and_inet4(
                cfg,
                Some(&runtime_yaml),
            );
        let own_names: Vec<&str> = own_name_bufs.iter().map(String::as_str).collect();
        detect_active_third_party_tun(&own_names, Some(&target_cidr))
    }
}

pub(in crate::commands) fn format_tun_activation_failure_reason(last_error: Option<&str>) -> String {
    let raw = last_error.map(str::trim).unwrap_or_default();
    let lower = raw.to_ascii_lowercase();
    if lower.starts_with("tun activation timed out") {
        return format!(
            "虚拟网卡（TUN）激活超时（疑似系统虚拟网卡驱动阻塞或残留），已自动回滚设置：{}",
            format_mihomo_error_for_user(raw)
        );
    }
    if lower.contains("already exists") || lower.contains("file exists") {
        return "虚拟网卡地址或接口与系统中其他代理软件冲突（The object already exists），已自动回滚；请先关闭第三方代理软件的虚拟网卡后再试".to_string();
    }
    if lower.contains("access is denied") || lower.contains("permission denied") || lower.contains("elevation") {
        return "虚拟网卡因权限不足未能激活，已自动回滚；请检查后台提权服务状态或以管理员身份重启".to_string();
    }
    if !raw.is_empty() {
        return format!(
            "虚拟网卡（TUN）未能成功激活，已自动回滚设置：{}",
            format_mihomo_error_for_user(raw)
        );
    }
    "代理核心已启动，但虚拟网卡（TUN）未能成功激活，已自动回滚设置；请查看运行日志或检查系统网络适配器".to_string()
}

/// Rotate the configured TUN device name to the next clean fallback slot to self-heal
/// Windows Wintun phantom adapter corruption (`CM_PROB_PHANTOM` / `0x1F` / `0xC00002F0`),
/// cycling `CatCloud` -> `CatCloud2` -> `CatCloud3` -> `CatCloud4` -> `CatCloud` (and
/// preserving any custom base prefix while respecting the 32-byte service `yaml_guard` cap).
pub(in crate::commands) fn next_fallback_tun_device_name(current: &str) -> String {
    const MAX_TUN_DEVICE_NAME_BYTES: usize = 32;
    let trimmed = current.trim();
    if trimmed.is_empty() {
        return "CatCloud2".to_string();
    }
    let digits_start = trimmed
        .rfind(|c: char| !c.is_ascii_digit())
        .map(|idx| idx + 1)
        .unwrap_or(0);
    let (raw_base, suffix) = trimmed.split_at(digits_start);
    let base = if raw_base.trim().is_empty() {
        "CatCloud"
    } else {
        raw_base.trim()
    };
    let next_idx: u32 = match suffix.parse::<u32>() {
        Ok(2) => 3,
        Ok(3) => 4,
        Ok(n) if n >= 4 => 1,
        _ => 2,
    };
    let suffix_str = if next_idx <= 1 {
        String::new()
    } else {
        next_idx.to_string()
    };
    let max_base_bytes = MAX_TUN_DEVICE_NAME_BYTES.saturating_sub(suffix_str.len());
    let mut end = base.len().min(max_base_bytes);
    while end > 0 && !base.is_char_boundary(end) {
        end -= 1;
    }
    let safe_base = if end == 0 { "CatCloud" } else { &base[..end] };
    format!("{safe_base}{suffix_str}")
}

/// Decide whether a failed TUN activation should automatically retry once with a rotated
/// fallback device name. Explicitly allows timeout diagnostics (`TUN activation timed out ...`)
/// while excluding explicit elevation/permission failures and third-party address conflicts.
pub(in crate::commands) fn should_retry_tun_with_alternate_device_name(
    eff_tun_enabled: bool,
    tun_active_in_core: bool,
    last_error: Option<&str>,
) -> bool {
    if !eff_tun_enabled || tun_active_in_core {
        return false;
    }
    let lower = last_error.map(str::trim).unwrap_or_default().to_ascii_lowercase();
    if lower.starts_with("tun activation timed out") {
        return true;
    }
    if lower.contains("access is denied")
        || lower.contains("permission denied")
        || lower.contains("elevation")
        || lower.contains("already exists")
        || lower.contains("file exists")
    {
        return false;
    }
    true
}

/// Persist only the rotated `tun.device_name` to disk (loaded fresh from `config.json` so
/// transient in-memory boot overrides like `boot_cfg.system_proxy = false` are never flushed)
/// and update `state.config`, returning the committed `Arc<AppConfig>` without emitting
/// `EVENT_CONFIG_UPDATED` so outer reload transactions can commit & broadcast once.
fn persist_rotated_tun_device_name_returning(
    state: &AppState,
    alt_dev: &str,
) -> Result<Arc<AppConfig>, String> {
    let mut disk_cfg = if state.paths.config_path.is_file() {
        match config::load_or_default(&state.paths) {
            Ok(d) => d,
            Err(err) => {
                let msg = format!("自动换名「{alt_dev}」激活成功，但读取 config.json 失败：{err}");
                state.log_app_event("warning", "虚拟网卡", &msg);
                return Err(msg);
            }
        }
    } else {
        state.clone_config()
    };
    disk_cfg.tun.device_name = alt_dev.to_string();
    match state.persist_non_preaccel_config(&disk_cfg) {
        Ok(arc) => Ok(arc),
        Err(err) => {
            let msg = format!("自动换名「{alt_dev}」激活成功，但写入 config.json 失败：{err}");
            state.log_app_event("warning", "虚拟网卡", &msg);
            Err(msg)
        }
    }
}

/// Persist only the rotated `tun.device_name` to disk (loaded fresh from `config.json` so
/// transient in-memory boot overrides like `boot_cfg.system_proxy = false` are never flushed),
/// update `state.config`, and notify the frontend via `EVENT_CONFIG_UPDATED`.
fn persist_rotated_tun_device_name(
    app: &AppHandle,
    state: &AppState,
    alt_dev: &str,
) -> Option<Arc<AppConfig>> {
    let saved_cfg = persist_rotated_tun_device_name_returning(state, alt_dev).ok()?;
    let _ = app.emit(EVENT_CONFIG_UPDATED, UiAppConfigDto::from(saved_cfg.as_ref()));
    Some(saved_cfg)
}

pub(in crate::commands) fn refresh_node_proxy_name_map(state: &AppState) {
    let cfg = state.snapshot_config();
    let rt = state.snapshot_runtime();
    let Ok((nodes, groups, relays, host_affinities)) = state.storage.lock().map(|db| {
        (
            db.list_nodes().unwrap_or_default(),
            db.list_multi_groups().unwrap_or_default(),
            db.list_preaccel_relays(false).unwrap_or_default(),
            db.list_host_relay_affinities().unwrap_or_default(),
        )
    }) else {
        return;
    };
    let (extra_rules, extra_filters) = state
        .campus_tracker
        .lock()
        .map(|t| {
            (
                t.active_direct_rules().to_vec(),
                t.active_fake_ip_filters().to_vec(),
            )
        })
        .unwrap_or_default();
    let allocated = AllocatedPorts {
        bind_host: if cfg.allow_lan {
            cfg.bind_address.clone()
        } else {
            "127.0.0.1".to_string()
        },
        mixed_port: if rt.running { rt.mixed_port } else { cfg.mixed_port },
        controller_port: if rt.running {
            rt.controller_port
        } else {
            cfg.controller_port
        },
        dns_port: if rt.running {
            rt.dns_listen_port
        } else {
            cfg.dns_listen_port
        },
        shifted: Vec::new(),
    };
    let empty_filter = HashMap::new();
    let input = CompileInput {
        config: &cfg,
        nodes: &nodes,
        groups: &groups,
        relays: &relays,
        controller_secret: "map-sync",
        allocated_ports: &allocated,
        extra_prepend_rules: &extra_rules,
        extra_fake_ip_filters: &extra_filters,
        group_filtered_members: &empty_filter,
    };
    let im_bypass_cidrs = state.snapshot_active_im_bypass_cidrs();
    if let Ok(compiled) = compile_mihomo_config_with_tun_excludes_and_affinities(
        &input,
        Some(&state.paths.runtime_dir),
        &im_bypass_cidrs,
        (!host_affinities.is_empty()).then_some(&host_affinities),
    ) {
        state.set_last_effective_tun_mtu(Some(compiled.stats.effective_tun_mtu));
        state.set_node_proxy_name_map(compiled.node_id_to_proxy_name);
        state.set_compiled_group_ids(Some(
            compiled
                .group_mappings
                .iter()
                .map(|g| g.group_id.clone())
                .collect(),
        ));
    }
}


/// Prewarm the local domestic IM TUN bypass `/24` cache when empty or stale (<= 1.5s bounded).
/// Callers must only invoke this when TUN + domestic IM bypass are actually becoming active so
/// cold idle & system-proxy-only modes maintain strict 0 outbound DoH traffic.
pub(in crate::commands) async fn prewarm_domestic_im_bypass_cache_if_needed(
    state: &AppState,
    cfg: &AppConfig,
) {
    if !is_effective_domestic_im_tun_bypass_enabled(cfg) {
        return;
    }
    let status = read_domestic_im_bypass_cache_status(&state.paths.root_data_dir);
    if !status.stale && !status.cached_cidrs.is_empty() {
        return;
    }
    let fake_ranges = config_fake_ip_ranges(cfg);
    let refreshed = refresh_domestic_im_bypass_cache(
        &state.paths.root_data_dir,
        &state.paths.runtime_dir,
        &fake_ranges,
    )
    .await;
    if refreshed.total_count > 0 {
        state.log_app_event(
            "info",
            "虚拟网卡",
            &format!(
                "QQ / 微信物理网卡绕过网段已同步：共 {} 个 /24（本次解析 {}/{} 域，新增 {} 个）",
                refreshed.total_count,
                refreshed.domains_resolved,
                refreshed.domains_queried,
                refreshed.added_count,
            ),
        );
    }
}

fn is_startup_passive_failover_switch(
    had_auto_failover_origin: bool,
    prev_was_valid_member: bool,
    switch_reason: Option<&str>,
) -> bool {
    if had_auto_failover_origin {
        return true;
    }
    prev_was_valid_member
        && switch_reason.is_some_and(|r| {
            r.contains("测速未通过")
                || r.contains("断流风暴")
                || r.contains("失稳")
                || r.contains("硬性门禁")
                || r.contains("自动切换条件")
        })
}

fn resolve_startup_primary_group_id(
    cfg: &AppConfig,
    groups: &[catcloud_core::models::MultiGroup],
    nodes: &[catcloud_core::models::ProxyNode],
) -> Option<String> {
    if cfg.route_mode != RouteTargetMode::Group {
        return None;
    }
    let chain_only_ids =
        catcloud_core::storage::Storage::chain_only_group_ids(groups, nodes, Some(cfg));
    let is_chain_only = |g: &catcloud_core::models::MultiGroup| {
        !g.independent_routing && chain_only_ids.contains(g.id.trim())
    };
    cfg.active_group_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|aid| {
            groups
                .iter()
                .find(|g| g.id == aid && !is_chain_only(g))
                .map(|g| g.id.clone())
        })
        .or_else(|| {
            groups
                .iter()
                .find(|g| !is_chain_only(g) && !g.independent_routing)
                .or_else(|| groups.iter().find(|g| !is_chain_only(g)))
                .map(|g| g.id.clone())
        })
}

/// Start the managed Mihomo core subprocess (caller must hold `state.core_lifecycle_lock`).
async fn start_core_locked(app: &AppHandle, state: &AppState) -> Result<CoreRuntimeInfoDto, String> {
    if state.shutting_down.load(Ordering::SeqCst) {
        return Err("应用正在退出，已取消启动代理核心".to_string());
    }

    let cfg = state.snapshot_config();
    let extra_candidates = state.extra_binary_candidates();
    let resolution = resolve_mihomo_binary(&cfg, &state.paths, &extra_candidates, false)
        .map_err(|e| {
            let msg = format!("查找代理核心失败：{e}");
            state.log_app_event("error", "核心", &msg);
            msg
        })?;
    let binary_path = resolution.path.ok_or_else(|| {
        let msg = "未找到 Mihomo 代理核心文件，请将内核放入 bin 目录或在设置中指定内核路径".to_string();
        state.log_app_event("error", "核心", &msg);
        msg
    })?;

    let (nodes, groups, relays, host_affinities, startup_switches) = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        let nodes = db.list_nodes().map_err(|e| e.to_string())?;
        let mut groups = db.list_multi_groups().map_err(|e| e.to_string())?;
        let relays = db.list_preaccel_relays(false).map_err(|e| e.to_string())?;
        let host_affinities = db.list_host_relay_affinities().unwrap_or_default();

        let mut startup_switches: Vec<(String, String, String, String, Option<String>, String, bool)> =
            Vec::new();
        // Before compiling runtime YAML, sanitize ghost active_node_id on all groups and
        // reconcile best healthy candidates for the active group & independent-routing groups.
        if !nodes.is_empty() && !groups.is_empty() {
            let node_ids: Vec<String> = nodes.iter().map(|n| n.id.clone()).collect();
            let default_snaps = db
                .get_probe_snapshots_batch(&node_ids, None)
                .unwrap_or_default();
            let primary_gid = resolve_startup_primary_group_id(&cfg, &groups, &nodes);

            let health_pool = state.snapshot_node_health_pool();
            let now = Instant::now();
            let subs = db.list_subscriptions().unwrap_or_default();
            let mut all_groups_live = groups.clone();
            let now_utc = chrono::Utc::now();
            for group in &mut groups {
                let (mut effective_nodes, _) = effective_nodes_for_group_selection(
                    group,
                    &nodes,
                    &subs,
                    &all_groups_live,
                    now_utc,
                );
                let candidate_ids: Vec<String> = effective_nodes
                    .iter()
                    .filter(|n| n.enabled && is_valid_group_member(group, &n.id, &effective_nodes))
                    .map(|n| n.id.clone())
                    .collect();
                if !candidate_ids.is_empty() {
                    let mut unsafe_ids: std::collections::HashSet<String> =
                        std::collections::HashSet::new();
                    let mut probe_group = group.clone();
                    for cid in candidate_ids {
                        probe_group.active_node_id = Some(cid.clone());
                        if validate_group_chain_safety(&nodes, &all_groups_live, &probe_group)
                            .is_err()
                        {
                            unsafe_ids.insert(cid);
                        }
                    }
                    if !unsafe_ids.is_empty() {
                        for node in &mut effective_nodes {
                            if unsafe_ids.contains(&node.id) {
                                node.enabled = false;
                            }
                        }
                    }
                }
                let prev_active = group.active_node_id.clone();
                let prev_state = group.state.clone();
                let prev_was_valid_member = prev_active
                    .as_deref()
                    .is_some_and(|pid| is_valid_group_member(group, pid, &effective_nodes));
                let had_auto_failover_origin = state.group_auto_failover_node(&group.id).is_some();
                let is_target =
                    primary_gid.as_deref() == Some(group.id.as_str()) || group.independent_routing;
                let mut switch_reason: Option<String> = None;
                if let Some(ref probe_id) = group.primary_probe_id {
                    let group_snaps = db
                        .get_probe_snapshots_batch(&node_ids, Some(probe_id.as_str()))
                        .unwrap_or_else(|_| default_snaps.clone());
                    if is_target {
                        if let Some(decision) =
                            reconcile_group_best_node_in_memory_with_runtime_and_subs_and_groups(
                                group,
                                &effective_nodes,
                                &group_snaps,
                                Some(&health_pool),
                                now,
                                Some(&subs),
                                Some(&nodes),
                                Some(&all_groups_live),
                                now_utc,
                            )
                        {
                            switch_reason = Some(decision.reason);
                        }
                    } else {
                        let _ = sanitize_group_active_node_with_runtime_and_subs_and_groups(
                            group,
                            &effective_nodes,
                            &group_snaps,
                            Some(&health_pool),
                            now,
                            Some(&subs),
                            Some(&nodes),
                            Some(&all_groups_live),
                            now_utc,
                        );
                    }
                } else if is_target {
                    if let Some(decision) =
                        reconcile_group_best_node_in_memory_with_runtime_and_subs_and_groups(
                            group,
                            &effective_nodes,
                            &default_snaps,
                            Some(&health_pool),
                            now,
                            Some(&subs),
                            Some(&nodes),
                            Some(&all_groups_live),
                            now_utc,
                        )
                    {
                        switch_reason = Some(decision.reason);
                    }
                } else {
                    let _ = sanitize_group_active_node_with_runtime_and_subs_and_groups(
                        group,
                        &effective_nodes,
                        &default_snaps,
                        Some(&health_pool),
                        now,
                        Some(&subs),
                        Some(&nodes),
                        Some(&all_groups_live),
                        now_utc,
                    );
                }
                if group.active_node_id != prev_active {
                    match db.upsert_multi_group_checked_with_backfill_scope(
                        group,
                        Some(&std::collections::HashSet::new()),
                    ) {
                        Ok(()) => {
                            if let Some(live) =
                                all_groups_live.iter_mut().find(|g| g.id == group.id)
                            {
                                *live = group.clone();
                            }
                            let from_name = prev_active
                                .as_deref()
                                .and_then(|pid| nodes.iter().find(|n| n.id == pid))
                                .map(|n| n.name.clone())
                                .unwrap_or_else(|| "未选".to_string());
                            let to_name = group
                                .active_node_id
                                .as_deref()
                                .and_then(|nid| nodes.iter().find(|n| n.id == nid))
                                .map(|n| n.name.clone())
                                .unwrap_or_else(|| "未选".to_string());
                            let is_passive_failover = is_startup_passive_failover_switch(
                                had_auto_failover_origin,
                                prev_was_valid_member,
                                switch_reason.as_deref(),
                            );
                            startup_switches.push((
                                group.id.clone(),
                                group.name.clone(),
                                from_name,
                                to_name,
                                group.active_node_id.clone(),
                                switch_reason
                                    .unwrap_or_else(|| "启动时按组策略校正最优节点".to_string()),
                                is_passive_failover,
                            ));
                        }
                        Err(err) => {
                            tracing::warn!(
                                group_id = %group.id,
                                group_name = %group.name,
                                candidate_active = ?group.active_node_id,
                                error = %err,
                                "启动核心自动校正分组活动节点未通过链式安全校验或写库失败，已恢复原值"
                            );
                            group.active_node_id = prev_active;
                            group.state = prev_state;
                        }
                    }
                }
            }
            for (_, gname, from_name, to_name, _, reason, _) in &startup_switches {
                state.log_app_event(
                    "info",
                    "节点切换",
                    &format!("启动核心自动校正分组「{gname}」节点：{from_name} -> {to_name}（原因：{reason}）"),
                );
            }
            if !startup_switches.is_empty() {
                emit_groups_updated(app);
            }
        }
        (nodes, groups, relays, host_affinities, startup_switches)
    };
    for (gid, _, _, _, next_id, _, is_passive_failover) in startup_switches {
        if let Some(nid) = next_id {
            if is_passive_failover {
                state.record_group_auto_failover_node(&gid, &nid);
            } else {
                state.record_group_manual_selection(&gid, &nid);
            }
        } else {
            state.clear_group_selection_origin(&gid);
        }
        state.clear_group_auto_switch_into(&gid);
    }
    let (extra_rules, extra_filters) = {
        let tracker = state.campus_tracker.lock().map_err(|e| e.to_string())?;
        (
            tracker.active_direct_rules().to_vec(),
            tracker.active_fake_ip_filters().to_vec(),
        )
    };

    let bind_host = if cfg.allow_lan {
        cfg.bind_address.as_str()
    } else {
        "127.0.0.1"
    };
    let controller_host = if cfg.allow_lan {
        cfg.controller_host.clone()
    } else {
        "127.0.0.1".to_string()
    };
    let allocated = allocate_safe_ports(
        bind_host,
        cfg.mixed_port,
        cfg.controller_port,
        cfg.dns_listen_port,
        cfg.port_guard_auto_shift,
    )
    .map_err(|e| format!("分配本地代理端口失败：{e}"))?;

    let secret = cfg
        .controller_secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(generate_controller_secret);

    let tun_ready = is_tun_privilege_ready(state);
    let mut eff_cfg = effective_config_for_runtime(state, &cfg);
    let mut tun_conflict_degraded_msg: Option<String> = None;
    if eff_cfg.tun.enabled {
        if let Some(conflict) = check_third_party_tun_conflict_for_cfg(state, &cfg) {
            let msg = format_third_party_tun_conflict_message(&conflict);
            state.set_third_party_tun_conflict(Some(msg.clone()));
            if cfg.system_proxy.enabled {
                eff_cfg.tun.enabled = false;
                tun_conflict_degraded_msg = Some(msg.clone());
                state.set_tun_fallback_reason(Some(msg.clone()));
                state.log_app_event(
                    "warning",
                    "虚拟网卡",
                    &format!("启动核心时{msg}，已自动降级仅开启系统代理以保护网络不断连"),
                );
            } else {
                state.log_app_event("warning", "虚拟网卡", &msg);
                crate::commands::emit_runtime_snapshot(app, state);
                return Err(msg);
            }
        }
    }
    let eff_tun = eff_cfg.tun.enabled;
    let tun_need_elev = cfg.tun.enabled && !tun_ready;
    // Resolve / refresh domestic IM TUN bypass `/24` CIDRs only when TUN is actually active
    // and the domestic IM bypass guard is effective (strictly 0 DoH traffic in system-proxy-only
    // or cold-idle states). Bounded to <= 1.5s and gracefully retains existing cache offline.
    let im_bypass_cidrs = if eff_tun && is_effective_domestic_im_tun_bypass_enabled(&eff_cfg) {
        prewarm_domestic_im_bypass_cache_if_needed(state, &eff_cfg).await;
        load_effective_domestic_im_bypass_cidrs_for_config(&state.paths.root_data_dir, &eff_cfg)
    } else {
        Vec::new()
    };
    let empty_filter = HashMap::new();
    let input = CompileInput {
        config: &eff_cfg,
        nodes: &nodes,
        groups: &groups,
        relays: &relays,
        controller_secret: &secret,
        allocated_ports: &allocated,
        extra_prepend_rules: &extra_rules,
        extra_fake_ip_filters: &extra_filters,
        group_filtered_members: &empty_filter,
    };
    let host_affinities_opt = (!host_affinities.is_empty()).then_some(&host_affinities);
    let mut compiled = compile_mihomo_config_with_tun_excludes_and_affinities(
        &input,
        Some(&state.paths.runtime_dir),
        &im_bypass_cidrs,
        host_affinities_opt,
    )
    .map_err(|e| {
        let msg = format_mihomo_error_for_user(&format!("生成代理配置失败：{e}"));
        state.log_app_event("error", "核心", &msg);
        msg
    })?;
    if !tun_ready {
        catcloud_core::core_adapter::enforce_tun_disabled_on_compiled(&mut compiled).map_err(
            |e| {
                let msg = format_mihomo_error_for_user(&format!("非提权模式强制关闭覆写 TUN 失败：{e}"));
                state.log_app_event("error", "核心", &msg);
                msg
            },
        )?;
    }
    if !compiled.validation.ok {
        let fallback_hint =
            catcloud_core::core_adapter::resolve_default_fallback_group_name(&eff_cfg, &groups);
        let summary = catcloud_core::core_adapter::format_static_validation_summary_zh(
            &compiled.validation,
            Some(&fallback_hint),
        );
        let msg = format!("代理配置静态预检未通过：{summary}");
        state.log_app_event("error", "核心", &msg);
        return Err(msg);
    }

    let runtime_yaml = state.hot_reload.runtime_yaml_path();
    if let Some(parent) = runtime_yaml.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("创建运行时配置目录失败：{e}"))?;
    }
    let tmp_yaml = state.paths.runtime_dir.join(format!(
        "runtime.{}.yaml.tmp",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::write(&tmp_yaml, compiled.yaml.as_bytes())
        .map_err(|e| format!("写入临时核心配置失败：{e}"))?;
    verify_config_with_binary(
        &binary_path,
        &state.paths.runtime_dir,
        &tmp_yaml,
        Duration::from_secs(8),
    )
    .await
    .map_err(|e| {
        let _ = std::fs::remove_file(&tmp_yaml);
        let msg = format_mihomo_error_for_user(&e.to_string());
        state.log_app_event("error", "核心", &format!("内核配置预检失败：{msg}"));
        msg
    })?;
    AppPaths::atomic_write(&runtime_yaml, compiled.yaml.as_bytes()).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_yaml);
        format!("写入运行时核心配置失败：{e}")
    })?;
    let _ = std::fs::remove_file(&tmp_yaml);

    let start_req = CoreStartRequest {
        binary_path: binary_path.clone(),
        working_dir: state.paths.runtime_dir.clone(),
        config_path: runtime_yaml.clone(),
        config: eff_cfg.clone(),
        allocated_ports: allocated.clone(),
        controller_host: controller_host.clone(),
        controller_secret: secret.clone(),
        node_count: compiled.stats.total_proxies,
        rule_count: compiled.stats.total_rules,
        active_selections: compiled.active_selections.clone(),
        detach_on_drop: false,
    };

    let routing = state.begin_routing_transition();
    if state.snapshot_runtime().running {
        routing.suppress_planned_closes();
    }
    let mut status = match state.adapter.start(start_req).await {
        Ok(status) => status,
        Err(error) => {
            let live = state.adapter.status().await;
            routing.finish(if live.running {
                RoutingUpdate::Unconfirmed
            } else {
                RoutingUpdate::Stopped
            });
            state.update_cached_runtime(live);
            let msg = format_mihomo_error_for_user(&format!("启动代理核心失败：{error}"));
            state.log_app_event("error", "核心", &msg);
            return Err(msg);
        }
    };

    // Windows Wintun phantom-device self-heal: when an abrupt reboot or rapid stop/start leaves
    // the previous Wintun device node wedged in `CM_PROB_PHANTOM` (`0x1F` / `0xC00002F0`),
    // recreating the same adapter name hangs silently until activation timeout. Compile and
    // verify the rotated config FIRST (before stopping the live core), then swap and retry once.
    if cfg!(target_os = "windows")
        && should_retry_tun_with_alternate_device_name(
            eff_tun,
            status.tun_active_in_core,
            status.last_error.as_deref(),
        )
    {
        let prev_dev_raw = eff_cfg.tun.device_name.trim().to_string();
        let prev_dev_display = if prev_dev_raw.is_empty() {
            "CatCloud".to_string()
        } else {
            prev_dev_raw.clone()
        };
        let alt_dev = next_fallback_tun_device_name(&prev_dev_display);
        if alt_dev != prev_dev_display {
            let mut retry_eff_cfg = eff_cfg.clone();
            retry_eff_cfg.tun.device_name = alt_dev.clone();
            let retry_input = CompileInput {
                config: &retry_eff_cfg,
                nodes: &nodes,
                groups: &groups,
                relays: &relays,
                controller_secret: &secret,
                allocated_ports: &allocated,
                extra_prepend_rules: &extra_rules,
                extra_fake_ip_filters: &extra_filters,
                group_filtered_members: &empty_filter,
            };
            let retry_ok_compiled = compile_mihomo_config_with_tun_excludes_and_affinities(
                &retry_input,
                Some(&state.paths.runtime_dir),
                &im_bypass_cidrs,
                host_affinities_opt,
            )
            .ok()
            .filter(|c| c.validation.ok);
            if let Some(retry_compiled) = retry_ok_compiled {
                let retry_tmp = state.paths.runtime_dir.join(format!(
                    "runtime.{}.yaml.tmp",
                    uuid::Uuid::new_v4().simple()
                ));
                let verified = std::fs::write(&retry_tmp, retry_compiled.yaml.as_bytes()).is_ok()
                    && verify_config_with_binary(
                        &binary_path,
                        &state.paths.runtime_dir,
                        &retry_tmp,
                        Duration::from_secs(8),
                    )
                    .await
                    .is_ok();
                let _ = std::fs::remove_file(&retry_tmp);
                if verified {
                    state.log_app_event(
                        "warning",
                        "虚拟网卡",
                        &format!(
                            "虚拟网卡「{prev_dev_display}」首次激活超时（疑似 Windows Wintun 幽灵设备残留），正在自动换用「{alt_dev}」重试一次…"
                        ),
                    );
                    let initial_tun_error = status.last_error.clone();
                    routing.suppress_planned_closes();
                    let _ = state.adapter.stop().await;
                    if AppPaths::atomic_write(&runtime_yaml, retry_compiled.yaml.as_bytes()).is_ok() {
                        let retry_req = CoreStartRequest {
                            binary_path: binary_path.clone(),
                            working_dir: state.paths.runtime_dir.clone(),
                            config_path: runtime_yaml.clone(),
                            config: retry_eff_cfg.clone(),
                            allocated_ports: allocated.clone(),
                            controller_host: controller_host.clone(),
                            controller_secret: secret.clone(),
                            node_count: retry_compiled.stats.total_proxies,
                            rule_count: retry_compiled.stats.total_rules,
                            active_selections: retry_compiled.active_selections.clone(),
                            detach_on_drop: false,
                        };
                        match state.adapter.start(retry_req).await {
                            Ok(retry_status) if retry_status.running && retry_status.tun_active_in_core => {
                                status = retry_status;
                                compiled = retry_compiled;
                                eff_cfg = retry_eff_cfg;
                                persist_rotated_tun_device_name(app, state, &alt_dev);
                                state.log_app_event(
                                    "info",
                                    "虚拟网卡",
                                    &format!(
                                        "虚拟网卡已自愈：原名称「{prev_dev_display}」疑似 Wintun 幽灵残留，已自动切换并持久化为「{alt_dev}」"
                                    ),
                                );
                            }
                            Ok(retry_status) if retry_status.running => {
                                // Keep disk `runtime.yaml`, `eff_cfg`, and `hot_reload` baseline
                                // strictly aligned with the live retry process (do NOT persist
                                // `alt_dev` to `config.json` since TUN did not activate).
                                status = retry_status;
                                compiled = retry_compiled;
                                eff_cfg = retry_eff_cfg;
                            }
                            other => {
                                let retry_err_text = match other {
                                    Err(err) => Some(err.to_string()),
                                    Ok(st_dead) => st_dead.last_error.or(initial_tun_error.clone()),
                                };
                                let _ = AppPaths::atomic_write(&runtime_yaml, compiled.yaml.as_bytes());
                                // Retry core failed to stay up: if system proxy is configured,
                                // cleanly recover with TUN disabled so we NEVER leave a dead core
                                // behind an active OS system proxy blackhole.
                                let mut recovered = false;
                                if cfg.system_proxy.enabled {
                                    let mut fallback_eff_cfg = eff_cfg.clone();
                                    fallback_eff_cfg.tun.enabled = false;
                                    let fallback_input = CompileInput {
                                        config: &fallback_eff_cfg,
                                        nodes: &nodes,
                                        groups: &groups,
                                        relays: &relays,
                                        controller_secret: &secret,
                                        allocated_ports: &allocated,
                                        extra_prepend_rules: &extra_rules,
                                        extra_fake_ip_filters: &extra_filters,
                                        group_filtered_members: &empty_filter,
                                    };
                                    if let Ok(fb_compiled) = compile_mihomo_config_with_tun_excludes_and_affinities(
                                        &fallback_input,
                                        Some(&state.paths.runtime_dir),
                                        &[],
                                        host_affinities_opt,
                                    ) {
                                        if fb_compiled.validation.ok
                                            && AppPaths::atomic_write(
                                                &runtime_yaml,
                                                fb_compiled.yaml.as_bytes(),
                                            )
                                            .is_ok()
                                        {
                                            let fb_req = CoreStartRequest {
                                                binary_path: binary_path.clone(),
                                                working_dir: state.paths.runtime_dir.clone(),
                                                config_path: runtime_yaml.clone(),
                                                config: fallback_eff_cfg.clone(),
                                                allocated_ports: allocated.clone(),
                                                controller_host: controller_host.clone(),
                                                controller_secret: secret.clone(),
                                                node_count: fb_compiled.stats.total_proxies,
                                                rule_count: fb_compiled.stats.total_rules,
                                                active_selections: fb_compiled
                                                    .active_selections
                                                    .clone(),
                                                detach_on_drop: false,
                                            };
                                            if let Ok(mut fb_status) =
                                                state.adapter.start(fb_req).await
                                            {
                                                if fb_status.running {
                                                    if fb_status.last_error.is_none() {
                                                        fb_status.last_error = retry_err_text
                                                            .clone()
                                                            .or(initial_tun_error.clone());
                                                    }
                                                    status = fb_status;
                                                    compiled = fb_compiled;
                                                    eff_cfg = fallback_eff_cfg;
                                                    recovered = true;
                                                }
                                            }
                                        }
                                    }
                                }
                                if !recovered {
                                    status = state.adapter.status().await;
                                    if status.last_error.is_none() {
                                        status.last_error =
                                            retry_err_text.or(initial_tun_error);
                                    }
                                }
                            }
                        }
                    } else {
                        status = state.adapter.status().await;
                    }
                }
            }
        }
    }

    // When TUN activation failed/timed out yet the core process stayed alive (`status.running &&
    // !status.tun_active_in_core`) with system proxy enabled and `eff_cfg.tun.enabled == true`,
    // immediately stop that core and relaunch a clean non-TUN core so the old Mihomo instance does
    // NOT linger in the background hammering Wintun for ~45s after fallback is reported.
    if status.running
        && eff_tun
        && !status.tun_active_in_core
        && cfg.system_proxy.enabled
        && eff_cfg.tun.enabled
    {
        let initial_tun_error = status.last_error.clone();
        let mut fallback_eff_cfg = eff_cfg.clone();
        fallback_eff_cfg.tun.enabled = false;
        let fallback_input = CompileInput {
            config: &fallback_eff_cfg,
            nodes: &nodes,
            groups: &groups,
            relays: &relays,
            controller_secret: &secret,
            allocated_ports: &allocated,
            extra_prepend_rules: &extra_rules,
            extra_fake_ip_filters: &extra_filters,
            group_filtered_members: &empty_filter,
        };
        if let Ok(fb_compiled) = compile_mihomo_config_with_tun_excludes_and_affinities(
            &fallback_input,
            Some(&state.paths.runtime_dir),
            &[],
            host_affinities_opt,
        ) && fb_compiled.validation.ok
        {
            routing.suppress_planned_closes();
            let _ = state.adapter.stop().await;
            if AppPaths::atomic_write(&runtime_yaml, fb_compiled.yaml.as_bytes()).is_ok() {
                let fb_req = CoreStartRequest {
                    binary_path: binary_path.clone(),
                    working_dir: state.paths.runtime_dir.clone(),
                    config_path: runtime_yaml.clone(),
                    config: fallback_eff_cfg.clone(),
                    allocated_ports: allocated.clone(),
                    controller_host: controller_host.clone(),
                    controller_secret: secret.clone(),
                    node_count: fb_compiled.stats.total_proxies,
                    rule_count: fb_compiled.stats.total_rules,
                    active_selections: fb_compiled.active_selections.clone(),
                    detach_on_drop: false,
                };
                match state.adapter.start(fb_req).await {
                    Ok(mut fb_status) if fb_status.running => {
                        if fb_status.last_error.is_none() {
                            fb_status.last_error = initial_tun_error;
                        }
                        status = fb_status;
                        compiled = fb_compiled;
                        eff_cfg = fallback_eff_cfg;
                        if state.global_preaccel.status().mode == "suspended_for_tun" {
                            let _ = state.global_preaccel.clear_suspended_for_tun().await;
                        }
                    }
                    other => {
                        let mut failed_status = match other {
                            Ok(st_dead) => st_dead,
                            Err(_) => state.adapter.status().await,
                        };
                        if failed_status.last_error.is_none() {
                            failed_status.last_error = initial_tun_error;
                        }
                        status = failed_status;
                    }
                }
            }
        }
    }

    if !status.running {
        state.stop_streams();
        let stopped_rt = state.adapter.status().await;
        routing.finish(if stopped_rt.running {
            RoutingUpdate::Unconfirmed
        } else {
            RoutingUpdate::Stopped
        });
        state.update_cached_runtime(stopped_rt);
        let reason = format_tun_activation_failure_reason(status.last_error.as_deref());
        state.set_tun_fallback_reason(Some(reason.clone()));
        state.set_app_error(reason.clone());
        state.log_app_event("error", "核心", &reason);
        crate::commands::emit_runtime_snapshot(app, state);
        sync_tray_and_window_side_effects(app, state, &cfg);
        return Err(reason);
    }

    let loaded_nodes_count = compiled.stats.total_proxies;
    let loaded_relays_count = compiled.stats.relay_proxies;
    let effective_tun_mtu = compiled.stats.effective_tun_mtu;
    let total_library_nodes = nodes.len();
    state.update_cached_runtime(status.clone());
    state.clear_app_error();
    let real_tun_active = status.running && eff_tun && status.tun_active_in_core;
    let applied_im_cidrs_for_meta = if real_tun_active {
        im_bypass_cidrs.clone()
    } else {
        Vec::new()
    };
    if real_tun_active {
        state.set_active_im_bypass_cidrs(im_bypass_cidrs);
        state.set_tun_fallback_reason(None);
        state.set_third_party_tun_conflict(None);
    } else if eff_tun && !status.tun_active_in_core {
        state.set_active_im_bypass_cidrs(Vec::new());
        let reason = format_tun_activation_failure_reason(status.last_error.as_deref());
        state.set_tun_fallback_reason(Some(reason.clone()));
        state.log_app_event("warning", "虚拟网卡", &reason);
        // Pure-TUN mode with zero system-proxy fallback must NOT leave an idle zombie core running
        // without any traffic takeover: clean up the core immediately and report the activation error.
        if !cfg.system_proxy.enabled {
            state.stop_streams();
            routing.suppress_planned_closes();
            let _ = state.adapter.stop().await;
            let stopped_rt = state.adapter.status().await;
            routing.finish(if stopped_rt.running {
                RoutingUpdate::Unconfirmed
            } else {
                RoutingUpdate::Stopped
            });
            state.update_cached_runtime(stopped_rt);
            if state.global_preaccel.status().mode == "suspended_for_tun" {
                let _ = state.global_preaccel.clear_suspended_for_tun().await;
            }
            state.set_tun_fallback_reason(Some(reason.clone()));
            state.set_app_error(reason.clone());
            crate::commands::emit_runtime_snapshot(app, state);
            sync_tray_and_window_side_effects(app, state, &cfg);
            return Err(reason);
        }
    } else if tun_conflict_degraded_msg.is_some() {
        // Keep the third-party conflict & fallback reason populated above.
    } else if tun_need_elev && cfg.system_proxy.enabled {
        state.set_third_party_tun_conflict(None);
        state.set_tun_fallback_reason(Some(if cfg!(target_os = "windows") {
            "配置已勾选虚拟网卡（TUN），但后台提权服务未就绪且当前非管理员权限，当前仅系统代理生效".to_string()
        } else {
            "配置已勾选虚拟网卡（TUN），但当前非管理员权限，当前仅系统代理生效".to_string()
        }));
    } else {
        state.set_active_im_bypass_cidrs(Vec::new());
        state.set_tun_fallback_reason(None);
        state.set_third_party_tun_conflict(None);
    }
    state.set_last_effective_tun_mtu(Some(effective_tun_mtu));
    let applied_hash = compiled.sha256.clone();
    if real_tun_active {
        let meta = build_applied_tun_route_exclude_meta(
            &applied_hash,
            &eff_cfg,
            &applied_im_cidrs_for_meta,
        );
        let _ = write_applied_tun_route_exclude_meta(&state.paths.runtime_dir, &meta);
    } else {
        remove_applied_tun_route_exclude_meta(&state.paths.runtime_dir);
    }
    let applied_routing = AppliedRouting::from_compiled(&mut compiled, applied_hash);
    state.set_node_proxy_name_map(compiled.node_id_to_proxy_name);
    state.set_compiled_group_ids(Some(
        compiled
            .group_mappings
            .iter()
            .map(|g| g.group_id.clone())
            .collect(),
    ));
    state
        .hot_reload
        .seed_active_state(eff_cfg.clone(), compiled.sha256, allocated.clone(), secret.clone())
        .await;
    routing.finish(RoutingUpdate::NewSession(Some(applied_routing)));
    state.clear_group_backoffs();
    let tun_start_label = if real_tun_active {
        if status.managed_by_service {
            "开启（后台服务模式）"
        } else {
            "开启"
        }
    } else if tun_conflict_degraded_msg.is_some() {
        "未生效（检测到第三方虚拟网卡冲突，已降级仅系统代理）"
    } else if eff_tun && !status.tun_active_in_core {
        "未生效（代理核心虚拟网卡初始化失败）"
    } else if tun_need_elev {
        if cfg!(target_os = "windows") {
            "未生效（需后台提权服务或管理员权限）"
        } else {
            "未生效（需管理员权限）"
        }
    } else {
        "关闭"
    };
    state.log_app_event(
        "info",
        "核心",
        &format!(
            "代理核心已启动（模式 {}，混合端口 {}，已按需加载节点 {} 个（含中转 {} 个，节点库共 {} 个），规则 {} 条，虚拟网卡 {}，国内提速 {}）",
            cfg.proxy_mode.as_str(),
            status.mixed_port,
            loaded_nodes_count,
            loaded_relays_count,
            total_library_nodes,
            status.rule_count,
            tun_start_label,
            if cfg.preaccel.enabled { "开启" } else { "关闭" }
        ),
    );
    if tun_need_elev {
        state.log_app_event(
            "warning",
            "虚拟网卡",
            if cfg!(target_os = "windows") {
                "配置已勾选虚拟网卡（TUN），但后台提权服务未就绪且当前为普通用户权限，虚拟网卡未生效（仅系统代理生效，部分桌面应用/终端可能无法走代理）；请安装后台提权服务或以管理员身份重启"
            } else {
                "配置已勾选虚拟网卡（TUN），但当前为普通用户权限，虚拟网卡未生效（仅系统代理生效，部分桌面应用/终端可能无法走代理）；请点击一键授权或以管理员身份重启"
            },
        );
    }

    // Attach bounded background telemetry streams (`/traffic`, `/memory`, `/logs`).
    state.attach_streams(
        &status.controller_host,
        status.controller_port,
        &secret,
        cfg.log_level.clone(),
    );

    // Re-sync OS system proxy to the actual bound mixed_port under `system_proxy_lock`.
    if let Err(err) = apply_system_proxy_if_still_enabled(state, status.mixed_port) {
        tracing::warn!("核心启动后同步系统代理端口失败：{err}");
    }

    // Coordinate with standalone global pre-acceleration using the SAME launch-time verified TUN
    // state so unprivileged startup or failed service TUN init never falsely pauses the 443 engine.
    let tun_active = real_tun_active;
    if tun_active {
        if cfg.preaccel.enabled {
            let active_relays: Vec<String> = load_enabled_preaccel_relays(state)
                .unwrap_or_default()
                .into_iter()
                .map(|r| r.name)
                .collect();
            let was_running = state.global_preaccel.status().running;
            if was_running || !active_relays.is_empty() {
                let _ = state.global_preaccel.suspend_for_tun(active_relays).await;
                if was_running {
                    state.log_app_event(
                        "info",
                        "国内提速",
                        "虚拟网卡（TUN）已启动接管全机流量，已暂挂独立底层 443 隧道以避免重复占用内存，改由主核心统一提供国内提速",
                    );
                }
            }
        } else if state.global_preaccel.status().running
            || state.global_preaccel.status().mode == "suspended_for_tun"
        {
            let _ = state.global_preaccel.stop().await;
        }
    } else {
        let main_pid = if status.running {
            status.pid.filter(|&p| p > 0)
        } else {
            None
        };
        state.global_preaccel.sync_main_core_pid(main_pid);
        if !state.shutting_down.load(Ordering::SeqCst)
            && can_auto_start_standalone_windivert_for_state(state, &cfg)
            && !tun_active
            && load_enabled_preaccel_relays(state).is_ok_and(|relays| !relays.is_empty())
        {
            if !state.global_preaccel.status().running {
                if let Err(err) = start_global_preaccel_engine(state, &cfg).await {
                    tracing::debug!(
                        "start_core_locked standalone global preaccel sync skipped: {err}"
                    );
                }
            }
            maybe_spawn_auto_windivert_download(app, state, &cfg);
        } else if !cfg.preaccel.wants_standalone_windivert()
            && (state.global_preaccel.status().running
                || state.global_preaccel.status().mode == "suspended_for_tun")
        {
            let _ = state.global_preaccel.stop().await;
        } else if state.global_preaccel.status().mode == "suspended_for_tun" {
            let _ = state.global_preaccel.clear_suspended_for_tun().await;
        }
    }

    state.desired_core_running.store(true, Ordering::SeqCst);
    sync_tray_and_window_side_effects(app, state, &cfg);
    state.wake_account_guard();
    state.clear_direct_only_sub_traffic_backoffs();
    build_runtime_info_dto(state)
}


/// Start the managed Mihomo core subprocess (if not running) and attach background telemetry streams.
pub async fn start_core_internal(
    app: &AppHandle,
    state: &AppState,
) -> Result<CoreRuntimeInfoDto, String> {
    let _lifecycle_guard = state.core_lifecycle_lock.lock().await;
    start_core_locked(app, state).await
}


/// Attempt to seamlessly adopt a live Mihomo core handed off by the previous desktop shell during
/// a zero-downtime portable hot-swap (`core-handoff.json`).
///
/// Returns:
/// - `Ok(Some(info))`: live core adopted with 0 ms traffic interruption, telemetry streams
///   re-attached, and `hot_reload` baseline seeded.
/// - `Ok(None)`: no pending handoff ticket existed.
/// - `Err(msg)`: a ticket existed but adoption failed (caller should fall back to `start_core_internal`).
pub async fn try_adopt_handoff_core_internal(
    app: &AppHandle,
    state: &AppState,
) -> Result<Option<CoreRuntimeInfoDto>, String> {
    let _lifecycle_guard = state.core_lifecycle_lock.lock().await;
    let Some(ticket) =
        catcloud_core::core_adapter::take_core_handoff_ticket(&state.paths.runtime_dir)
    else {
        return Ok(None);
    };

    let cfg = state.snapshot_config();
    let handoff_mode = ticket.mode;
    let next_secret_for_service = cfg
        .controller_secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let routing = state.begin_routing_transition();
    let (mut status, effective_secret) = state
        .adapter
        .adopt_from_handoff(ticket, next_secret_for_service)
        .await
        .map_err(|e| format!("零断流交接认领在跑核心失败：{e}"))?;

    // Rebuild in-memory node/group mappings & `hot_reload` baseline without touching the live
    // core's active TUN state. Preserve `eff_cfg.tun.enabled = true` whenever the adopted live
    // core is genuinely running TUN (even if the installed helper service binary is from the
    // prior shell version), and avoid false unchanged skips when the upgraded shell's compiler
    // produces semantically different YAML than the on-disk `runtime.yaml`.
    let mut eff_cfg = effective_config_for_runtime(state, &cfg);
    let live_tun_preserved = status.running && status.tun_active_in_core;
    if cfg.tun.enabled && live_tun_preserved {
        eff_cfg.tun.enabled = true;
    }
    let sync_allow_tun = is_tun_privilege_ready(state) || live_tun_preserved;
    let allocated = catcloud_core::core_adapter::CoreAllocatedPorts {
        bind_host: status.bind_host.clone(),
        mixed_port: status.mixed_port,
        controller_port: status.controller_port,
        dns_port: status.dns_listen_port,
        shifted: status.shifted_ports.clone(),
    };
    let runtime_yaml_path = state.paths.runtime_dir.join("runtime.yaml");
    let disk_runtime_yaml = std::fs::read_to_string(&runtime_yaml_path).ok();
    let disk_runtime_sha = disk_runtime_yaml
        .as_deref()
        .map(|yaml| runtime_yaml_hash(yaml.as_bytes()))
        .unwrap_or_default();
    let (extra_rules, extra_filters) = state
        .campus_tracker
        .lock()
        .map(|t| {
            (
                t.active_direct_rules().to_vec(),
                t.active_fake_ip_filters().to_vec(),
            )
        })
        .unwrap_or_default();
    let runtime_yaml_path_for_im = state.hot_reload.runtime_yaml_path();
    let disk_im_cidrs =
        load_effective_domestic_im_bypass_cidrs_for_config(&state.paths.root_data_dir, &eff_cfg);
    let live_route_exclude_for_im =
        read_live_tun_route_exclude_from_path(&runtime_yaml_path_for_im);
    let adopted_im_cidrs = adopt_live_im_bypass_cidrs_with_meta(
        &state.paths.runtime_dir,
        &runtime_yaml_path_for_im,
        &eff_cfg,
        &disk_im_cidrs,
        live_route_exclude_for_im.as_deref(),
    );
    state.set_active_im_bypass_cidrs(adopted_im_cidrs.clone());
    let mut compiled_for_diff = None;
    if let Ok((nodes, groups, relays, host_affinities)) = (|| -> Result<_, String> {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        Ok((
            db.list_nodes().map_err(|e| e.to_string())?,
            db.list_multi_groups().map_err(|e| e.to_string())?,
            db.list_preaccel_relays(false).map_err(|e| e.to_string())?,
            db.list_host_relay_affinities().unwrap_or_default(),
        ))
    })() {
        let empty_filter = HashMap::new();
        let compile_input = CompileInput {
            config: &eff_cfg,
            nodes: &nodes,
            groups: &groups,
            relays: &relays,
            controller_secret: &effective_secret,
            allocated_ports: &allocated,
            extra_prepend_rules: &extra_rules,
            extra_fake_ip_filters: &extra_filters,
            group_filtered_members: &empty_filter,
        };
        if let Ok(mut compiled) = compile_mihomo_config_with_tun_excludes_and_affinities(
            &compile_input,
            Some(&state.paths.runtime_dir),
            &adopted_im_cidrs,
            (!host_affinities.is_empty()).then_some(&host_affinities),
        ) {
            if sync_allow_tun
                || catcloud_core::core_adapter::hot_reload::enforce_tun_disabled_on_compiled(
                    &mut compiled,
                ).is_ok()
            {
                compiled_for_diff = Some(compiled);
            }
        }
    }

    // Compare compiled YAML against on-disk `runtime.yaml` ignoring only the ephemeral top-level
    // `secret:` line (which ClaimHandoff rotates on every service handoff) and any UTF-8 BOM so
    // identical shells stay 100% zero-reload while compiler/rule upgrades push an immediate safe L2 sync.
    let strip_top_level_secret = |yaml: &str| -> String {
        yaml.strip_prefix('\u{feff}')
            .unwrap_or(yaml)
            .lines()
            .filter(|line| !line.starts_with("secret:"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let runtime_yaml_semantically_changed = match (
        compiled_for_diff.as_ref().map(|compiled| compiled.yaml.as_str()),
        disk_runtime_yaml.as_deref(),
    ) {
        (Some(new_yaml), Some(old_yaml)) => {
            strip_top_level_secret(new_yaml) != strip_top_level_secret(old_yaml)
        }
        (Some(_), None) => true,
        _ => false,
    };

    // When the upgraded shell's compiled YAML is semantically identical to the on-disk YAML (only
    // differing in the ephemeral rotated `secret:` line), seed `compiled_sha_for_diff` so the next
    // unrelated external sync does not trigger a spurious L2 reload; otherwise seed the actual
    // `disk_runtime_sha` so the immediate L2 sync below (and any retry) never skips as unchanged.
    let seeded_sha = if !runtime_yaml_semantically_changed {
        compiled_for_diff
            .as_ref()
            .map(|compiled| compiled.sha256.clone())
            .unwrap_or_else(|| disk_runtime_sha.clone())
    } else {
        disk_runtime_sha.clone()
    };

    state
        .hot_reload
        .seed_active_state(
            eff_cfg.clone(),
            seeded_sha,
            allocated,
            effective_secret.clone(),
        )
        .await;
    state.clear_group_backoffs();
    state.update_cached_runtime(status.clone());
    let confirmed_runtime_path = status.config_path.as_ref().is_some_and(|path| {
        path == &runtime_yaml_path
            || std::fs::canonicalize(path).ok()
                .zip(std::fs::canonicalize(&runtime_yaml_path).ok())
                .is_some_and(|(live, disk)| live == disk)
    });
    let live_tun_mtu_on_disk =
        catcloud_core::core_adapter::read_live_tun_mtu_from_path(&runtime_yaml_path);
    let routing_matches_live = compiled_for_diff.as_ref().is_some_and(|compiled| {
        compiled.validation.ok
            && (!runtime_yaml_semantically_changed
                || disk_runtime_yaml.as_deref().is_some_and(|yaml| {
                    super::state::routing::matches_applied_routing(
                        compiled,
                        yaml.as_bytes(),
                        &disk_runtime_sha,
                    )
                }))
    });
    let adopted_routing = if status.running && confirmed_runtime_path && routing_matches_live {
        compiled_for_diff.map(|mut compiled| {
            let applied = AppliedRouting::from_compiled(&mut compiled, disk_runtime_sha);
            state.set_last_effective_tun_mtu(
                live_tun_mtu_on_disk.or(Some(compiled.stats.effective_tun_mtu)),
            );
            state.set_node_proxy_name_map(compiled.node_id_to_proxy_name);
            state.set_compiled_group_ids(Some(
                compiled.group_mappings.iter().map(|group| group.group_id.clone()).collect(),
            ));
            applied
        })
    } else {
        None
    };
    routing.finish(if status.running {
        RoutingUpdate::NewSession(adopted_routing)
    } else {
        RoutingUpdate::Stopped
    });
    state.clear_app_error();

    state.attach_streams(
        &status.controller_host,
        status.controller_port,
        &effective_secret,
        cfg.log_level.clone(),
    );

    let mode_label = match handoff_mode {
        catcloud_core::core_adapter::CoreHandoffMode::Service => "后台服务模式",
        catcloud_core::core_adapter::CoreHandoffMode::Local => "桌面直启模式",
    };
    state.log_app_event(
        "info",
        "核心",
        &format!(
            "无感热切交接完成（{mode_label}）：已无缝接管原代理核心（PID {}，混合端口 {}，虚拟网卡 {}），现役网络连接全程未中断",
            status.pid.unwrap_or(0),
            status.mixed_port,
            if status.tun_active_in_core { "开启" } else { "关闭" },
        ),
    );

    // If the upgraded shell's compiler produces a semantically different `runtime.yaml` than the
    // on-disk YAML left by the previous shell version (e.g., new pre-acceleration or rule
    // semantics), push an immediate zero-downtime L2 hot reload (`allow_l3_restart = false`)
    // while strictly preserving live TUN so upgraded rules take effect right away without breaking
    // active connections.
    if runtime_yaml_semantically_changed {
        let (sync_outcome, sync_status) = apply_routing_disk_reload(
            state,
            DiskReloadOptions {
                force: false,
                verify_with_binary: true,
                allow_l3_restart: false,
                allow_tun: sync_allow_tun,
                extra_prepend_rules: extra_rules,
                extra_fake_ip_filters: extra_filters,
                extra_tun_route_exclude_cidrs: adopted_im_cidrs,
                prev_cfg_synthesized_from_runtime: true,
                ..DiskReloadOptions::default()
            },
            &status,
        ).await;
        status = sync_status;
        let latest_after_sync = state.snapshot_config();
        let new_secret = state.adapter.controller_secret().await;
        if sync_outcome.applied {
            if status.running
                && (new_secret != effective_secret || latest_after_sync.log_level != cfg.log_level)
            {
                state.attach_streams(
                    &status.controller_host,
                    status.controller_port,
                    &new_secret,
                    latest_after_sync.log_level.clone(),
                );
            }
            state.log_app_event(
                "info",
                "热重载",
                &format!(
                    "无感热切后检测到新版本运行配置更新，已自动执行零断流热重载（{}，回放分组 {} 个）",
                    format_reload_level_zh(sync_outcome.level),
                    sync_outcome.replayed_groups
                ),
            );
        } else if sync_outcome.rejected {
            let detail = sync_outcome
                .error
                .as_deref()
                .map(format_mihomo_error_for_user)
                .unwrap_or_else(|| "需要重启核心后生效".to_string());
            state.log_app_event(
                "info",
                "热重载",
                &format!("无感热切已保留现役连接，新版本配置变更暂缓自动重载（可按需手动重启核心生效）：{detail}"),
            );
        }
    }
    if status.running && !state.has_applied_routing() {
        state.log_app_event(
            "warning",
            "核心",
            "无感热切后检测到运行态路由拓扑暂未对齐（可能因新旧版本核心路由结构差异且自动重载被 L3 门禁暂缓），建议按需重启核心以完整恢复三层故障归因与跨云保护",
        );
    }

    // Sync standalone global pre-acceleration coordination cleanly against the adopted live TUN
    // state so `suspended_for_tun` stays aligned both when TUN is active and when it is off.
    let latest_cfg = state.snapshot_config();
    let real_tun_active = is_live_tun_active(state, &latest_cfg, &status, status.running);
    if real_tun_active && is_effective_domestic_im_tun_bypass_enabled(&latest_cfg) {
        let cache_status = read_domestic_im_bypass_cache_status(&state.paths.root_data_dir);
        if cache_status.stale || cache_status.cached_cidrs.is_empty() {
            let data_dir = state.paths.root_data_dir.clone();
            let runtime_dir = state.paths.runtime_dir.clone();
            let fake_range = latest_cfg.dns.fake_ip_range.clone();
            let app_logger = Arc::clone(&state.app_logger);
            tauri::async_runtime::spawn(async move {
                let fake_ranges: Vec<&str> = if fake_range.trim().is_empty() {
                    Vec::new()
                } else {
                    vec![fake_range.trim()]
                };
                let refreshed =
                    refresh_domestic_im_bypass_cache(&data_dir, &runtime_dir, &fake_ranges).await;
                if refreshed.total_count > 0 {
                    app_logger.append_line(
                        "info",
                        "虚拟网卡",
                        &format!(
                            "热切后后台已预热 QQ / 微信物理绕过网段缓存（{} 个 /24，下次重载或点击「刷新绕过网段」即生效）",
                            refreshed.total_count
                        ),
                    );
                }
            });
        }
    }
    if real_tun_active {
        if latest_cfg.preaccel.enabled {
            let active_relays: Vec<String> = load_enabled_preaccel_relays(state)
                .unwrap_or_default()
                .into_iter()
                .map(|r| r.name)
                .collect();
            if !active_relays.is_empty() || state.global_preaccel.status().running {
                let _ = state.global_preaccel.suspend_for_tun(active_relays).await;
            }
        } else if state.global_preaccel.status().running
            || state.global_preaccel.status().mode == "suspended_for_tun"
        {
            let _ = state.global_preaccel.stop().await;
        }
    } else {
        state
            .global_preaccel
            .sync_main_core_pid(status.pid.filter(|&p| p > 0));
        if !state.shutting_down.load(Ordering::SeqCst)
            && can_auto_start_standalone_windivert_for_state(state, &latest_cfg)
            && load_enabled_preaccel_relays(state).is_ok_and(|relays| !relays.is_empty())
            && !state.global_preaccel.status().running
        {
            let _ = start_global_preaccel_engine(state, &latest_cfg).await;
        } else if state.global_preaccel.status().mode == "suspended_for_tun" {
            let _ = state.global_preaccel.clear_suspended_for_tun().await;
        }
    }

    state.desired_core_running.store(true, Ordering::SeqCst);
    crate::commands::emit_runtime_snapshot(app, state);
    sync_tray_and_window_side_effects(app, state, &latest_cfg);
    state.wake_account_guard();
    state.clear_direct_only_sub_traffic_backoffs();
    Ok(Some(build_runtime_info_dto(state)?))
}


/// Stop managed core temporarily for a restart WITHOUT clearing persisted system_proxy/tun toggles.
/// Caller must hold `state.core_lifecycle_lock`.
async fn stop_core_for_restart_locked(state: &AppState) -> Result<(), String> {
    state.cancel_in_flight_account_guard();
    state.wake_account_guard();
    let cfg = state.snapshot_config();
    let may_have_tun = config_may_have_tun(state, &cfg);
    let routing = state.begin_routing_transition();
    routing.suppress_planned_closes();
    if may_have_tun && state.adapter.has_live_controller().await {
        let _ = state.adapter.disable_tun_gracefully().await;
    }
    state.stop_streams();
    let stopped = state.adapter.stop().await;
    routing.finish(if stopped.is_ok() || !state.adapter.status().await.running {
        RoutingUpdate::Stopped
    } else {
        RoutingUpdate::Unconfirmed
    });
    stopped.map_err(|e| format!("停止旧代理核心失败：{e}"))?;
    state.global_preaccel.sync_main_core_pid(None);
    if state.global_preaccel.status().mode == "suspended_for_tun" {
        let _ = state.global_preaccel.clear_suspended_for_tun().await;
    }
    // Clear only the in-memory transient health pool; SQLite `node_instability_events`
    // (24h session-storm / total-outage history) is intentionally preserved across restarts.
    state.clear_node_health_pool();
    state.clear_group_backoffs();
    state.telemetry.clear_traffic();
    state.set_node_proxy_name_map(HashMap::new());
    state.set_compiled_group_ids(None);
    state.set_last_effective_tun_mtu(None);
    state.set_active_im_bypass_cidrs(Vec::new());
    state.hot_reload.reset_active_state().await;
    let status = state.adapter.status().await;
    state.update_cached_runtime(status);
    if let Ok(mut m) = state.cached_metrics.write() {
        *m = CachedRealtimeMetrics::default();
    }
    Ok(())
}


/// Stop managed core cleanly (caller must hold `state.core_lifecycle_lock`):
/// 1. Flip in-memory `system_proxy.enabled` / `tun.enabled` to false immediately so ProxyGuard
///    cannot re-enable system proxy concurrently.
/// 2. Clear OS system proxy under `system_proxy_lock` (only when owned by CatCloud).
/// 3. Persist updated `config.json`.
/// 4. Gracefully disable TUN and stop the core subprocess.
/// 5. Only hand off to standalone WinDivert when `allow_standalone_handoff` is true,
///    `cfg.preaccel.wants_standalone_windivert()` is true, and on Windows the process is elevated
///    (never silently spawning orphan WinDivert or `local_socks5` on rollback / uninstall / unprivileged stop).
pub(in crate::commands) async fn stop_core_locked(
    app: &AppHandle,
    state: &AppState,
    clear_tun_intent: bool,
    allow_standalone_handoff: bool,
) -> Result<CoreRuntimeInfoDto, String> {
    // Disarm crash auto-restart before tearing down the core so intentional stops can never be
    // misclassified as unexpected crashes by `core_supervisor`.
    state.desired_core_running.store(false, Ordering::SeqCst);
    let old_cfg = state.snapshot_config();
    let was_sys_proxy_enabled = old_cfg.system_proxy.enabled;
    let may_have_tun = config_may_have_tun(state, &old_cfg);
    let mut cfg = (*old_cfg).clone();
    let flags_changed = cfg.system_proxy.enabled || (clear_tun_intent && cfg.tun.enabled);

    let save_err = if flags_changed {
        cfg.system_proxy.enabled = false;
        if clear_tun_intent {
            cfg.tun.enabled = false;
        }
        match state.persist_non_preaccel_config(&cfg) {
            Ok(_) => None,
            Err(err) => {
                // Keep in-memory proxy/TUN flags cleared even if disk save fails, while
                // preserving the latest in-memory `preaccel` section rather than clobbering it.
                if let Ok(mut guard) = state.config.write() {
                    let mut next_mem = (**guard).clone();
                    next_mem.system_proxy.enabled = false;
                    if clear_tun_intent {
                        next_mem.tun.enabled = false;
                    }
                    *guard = Arc::new(next_mem);
                }
                Some(err)
            }
        }
    } else {
        None
    };

    let mut clear_proxy_err: Option<String> = None;
    if let Err(first_err) = clear_system_proxy_if_owned_with_hint(state, was_sys_proxy_enabled) {
        tracing::warn!("停止核心前首次清除系统代理失败，将在 150ms 后重试：{first_err}");
        tokio::time::sleep(Duration::from_millis(150)).await;
        if let Err(retry_err) =
            clear_system_proxy_if_owned_with_hint(state, was_sys_proxy_enabled)
        {
            state.log_app_event(
                "error",
                "系统代理",
                &format!(
                    "停止核心前清除操作系统代理失败（已重试 1 次），请检查系统代理设置：{retry_err}"
                ),
            );
            clear_proxy_err = Some(retry_err);
        }
    }

    let routing = state.begin_routing_transition();
    routing.suppress_planned_closes();
    if may_have_tun && state.adapter.has_live_controller().await {
        let _ = state.adapter.disable_tun_gracefully().await;
    }

    state.cancel_in_flight_account_guard();
    state.stop_streams();
    let stopped = state.adapter.stop().await;
    routing.finish(if stopped.is_ok() || !state.adapter.status().await.running {
        RoutingUpdate::Stopped
    } else {
        RoutingUpdate::Unconfirmed
    });
    stopped.map_err(|e| {
        let msg = format!("停止代理核心失败：{e}");
        state.log_app_event("error", "核心", &msg);
        msg
    })?;
    state.wake_account_guard();
    state.global_preaccel.sync_main_core_pid(None);
    if state.global_preaccel.status().mode == "suspended_for_tun" {
        let _ = state.global_preaccel.clear_suspended_for_tun().await;
    }
    // Clear only the in-memory transient health pool; SQLite `node_instability_events`
    // (24h session-storm / total-outage history) is intentionally preserved across restarts.
    state.clear_node_health_pool();
    state.clear_group_backoffs();
    state.telemetry.clear_traffic();
    state.set_node_proxy_name_map(HashMap::new());
    state.set_compiled_group_ids(None);
    state.set_last_effective_tun_mtu(None);
    state.set_active_im_bypass_cidrs(Vec::new());
    state.set_tun_fallback_reason(None);
    state.set_third_party_tun_conflict(None);
    let mut status = state.adapter.status().await;
    if let Some(ref proxy_err) = clear_proxy_err {
        if !state.shutting_down.load(Ordering::SeqCst) {
            status.last_error = Some(format!("停止核心后清除系统代理失败：{proxy_err}"));
        }
    }
    state.update_cached_runtime(status);
    if let Ok(mut m) = state.cached_metrics.write() {
        *m = CachedRealtimeMetrics::default();
    }
    let _ = app.emit(
        EVENT_TRAFFIC,
        TrafficEventPayload {
            up_bps: 0,
            down_bps: 0,
            up_total_bytes: 0,
            down_total_bytes: 0,
            active_connections: 0,
            tunnel_connections: 0,
            core_memory_mb: 0.0,
            timestamp_ms: Utc::now().timestamp_millis(),
        },
    );
    if let Some(ref proxy_err) = clear_proxy_err {
        state.log_app_event(
            "warning",
            "核心",
            &format!("代理核心已停止，但自动清除系统代理失败，请检查系统代理设置：{proxy_err}"),
        );
    } else {
        state.log_app_event("info", "核心", "代理核心已停止，系统代理与虚拟网卡状态已复位");
    }

    // Only keep/resume the lightweight standalone 443 tunnel on intentional normal stops when the
    // user explicitly enabled standalone WinDivert (and on Windows when elevated, preventing
    // silent orphan local_socks5 spawns during rollbacks, uninstalls, or unprivileged stops).
    let live_cfg = state.snapshot_config();
    if !allow_standalone_handoff {
        let global_st = state.global_preaccel.status();
        if global_st.running || global_st.mode == "suspended_for_tun" {
            let _ = state.global_preaccel.stop().await;
        }
    } else if !state.shutting_down.load(Ordering::SeqCst)
        && can_auto_start_standalone_windivert_for_state(state, &live_cfg)
        && load_enabled_preaccel_relays(state).is_ok_and(|relays| !relays.is_empty())
    {
        if let Some(conflict) = check_third_party_tun_conflict_for_cfg(state, &live_cfg) {
            state.log_app_event(
                "warning",
                "国内提速",
                &format!(
                    "检测到第三方虚拟网卡「{}」正在运行，独立底层国内提速接棒时请留意是否需要在「国内提速 → 高级设置」中将其客户端进程加入排除列表或关闭底层透明加速",
                    conflict.adapter_name
                ),
            );
        }
        if !state.global_preaccel.status().running {
            match start_global_preaccel_engine(state, &live_cfg).await {
                Ok(global_st) => {
                    state.log_app_event(
                        "info",
                        "国内提速",
                        &format!(
                            "主代理核心已停止，已自动保持独立底层国内提速接棒（模式：{}）",
                            global_st.mode
                        ),
                    );
                }
                Err(err) => {
                    state.log_app_event(
                        "warning",
                        "国内提速",
                        &format!("主核心停止后自动切回独立底层国内提速失败：{err}"),
                    );
                }
            }
        }
        maybe_spawn_auto_windivert_download(app, state, &live_cfg);
    } else if state.global_preaccel.status().mode == "suspended_for_tun" {
        // Core is now stopped and standalone WinDivert did not auto-start (e.g. unprivileged GUI
        // without upgraded helper service, standalone disabled, or zero relays): clear stale
        // `suspended_for_tun` so tray/UI never falsely displays an active proxy or stuck stop button.
        let _ = state.global_preaccel.clear_suspended_for_tun().await;
    }

    let final_cfg = state.snapshot_config();
    sync_tray_and_window_side_effects(app, state, &final_cfg);
    let _ = app.emit(EVENT_CONFIG_UPDATED, UiAppConfigDto::from(final_cfg.as_ref()));
    if let Some(err) = save_err {
        return Err(format!("保存配置失败：{err}"));
    }
    build_runtime_info_dto(state)
}


/// Stop managed core cleanly, gracefully tearing down TUN and OS system proxy to prevent
/// blackholing host internet access.
pub async fn stop_core_internal(
    app: &AppHandle,
    state: &AppState,
) -> Result<CoreRuntimeInfoDto, String> {
    let _lifecycle_guard = state.core_lifecycle_lock.lock().await;
    stop_core_locked(app, state, true, true).await
}


/// Stop managed core when disabling system proxy under unprivileged mode while preserving
/// any persisted `tun.enabled` user intent on disk.
pub(in crate::commands) async fn stop_core_preserving_tun_intent_internal(
    app: &AppHandle,
    state: &AppState,
) -> Result<CoreRuntimeInfoDto, String> {
    let _lifecycle_guard = state.core_lifecycle_lock.lock().await;
    stop_core_locked(app, state, false, true).await
}


/// Stop managed core during failure rollbacks, service uninstall transitions, or empty-node
/// shutdowns WITHOUT ever spawning standalone WinDivert or an orphan `local_socks5` engine.
pub(in crate::commands) async fn stop_core_for_rollback_internal(
    app: &AppHandle,
    state: &AppState,
    clear_tun_intent: bool,
) -> Result<CoreRuntimeInfoDto, String> {
    let _lifecycle_guard = state.core_lifecycle_lock.lock().await;
    stop_core_locked(app, state, clear_tun_intent, false).await
}


/// Atomically disable OS system proxy and TUN virtual NIC, persist both flags as `false`, and
/// terminate the main `mihomo` core with zero port/memory/connection residue (while keeping the
/// lightweight standalone 443 pre-acceleration tunnel active if the unified switch is enabled).
/// Captures `(was_sys_proxy, was_eff_tun)` in transient memory so `enable_proxy_power` can
/// symmetrically restore the user's prior takeover combination without ever persisting auto-start.
pub async fn disable_all_proxy_and_stop_core_internal(
    app: &AppHandle,
    state: &AppState,
) -> Result<CoreRuntimeInfoDto, String> {
    let _cfg_guard = state.config_transition_lock.lock().await;
    let old_cfg = state.snapshot_config();
    let sys_proxy_was_on = old_cfg.system_proxy.enabled;
    let eff_tun_was_on = effective_tun_enabled(state, &old_cfg);
    state.record_power_off_takeover_memory(sys_proxy_was_on, eff_tun_was_on);
    let _lifecycle_guard = state.core_lifecycle_lock.lock().await;
    stop_core_locked(app, state, true, true).await
}


pub(in crate::commands) fn format_reload_level_zh(level: ReloadLevel) -> &'static str {
    match level {
        ReloadLevel::L1Rest => "毫秒级热切换（L1）",
        ReloadLevel::L2HotReload => "热重载（L2）",
        ReloadLevel::L3CoreRestart => "核心轻量重启",
    }
}


/// Reload core configuration from disk via `HotReloadCoordinator` when running, allowing callers
/// to explicitly control whether L3 subprocess restarts are permitted (e.g., cross-process live
/// hot-reload defaults `allow_l3_restart = false` to protect active TUN/long-lived connections).
/// Acquires `core_lifecycle_lock` and re-checks shutdown/live-controller state so an in-flight
/// reload can never resurrect the core after `stop_core`.
pub async fn trigger_reload_if_running_with_options(
    app: &AppHandle,
    state: &AppState,
    force: bool,
    allow_l3_restart: bool,
) -> Option<ReloadOutcome> {
    trigger_reload_if_running_with_force_close(app, state, force, allow_l3_restart, false).await
}

/// Internal variant of `trigger_reload_if_running_with_options` that optionally enforces
/// `ForceCloseOld` connection teardown when an external / cross-process L2 disk reload switches
/// a multi-group's active outbound (e.g., `cli group switch`), without interfering with in-app
/// `select_group_node_core` callers that manage `close_old` and `closed_connections` themselves.
pub(in crate::commands) async fn trigger_reload_if_running_with_force_close(
    app: &AppHandle,
    state: &AppState,
    force: bool,
    allow_l3_restart: bool,
    close_switched_force_close_groups: bool,
) -> Option<ReloadOutcome> {
    trigger_reload_if_running_impl(
        app,
        state,
        force,
        allow_l3_restart,
        close_switched_force_close_groups,
        false,
        None,
    )
    .await
}

/// Full reload pipeline supporting explicit IM TUN bypass snapshot refresh and an explicit
/// `target_cfg` override (used when callers like cross-process disk hot-reload validate and
/// apply `next_cfg` before committing it into `state.config`).
///
/// Crucially, when `refresh_im_bypass_snapshot == false` (all routine L2 operations such as node
/// switches, rule edits, subscription updates, or preaccel changes), this function strictly pins
/// `state.snapshot_active_im_bypass_cidrs()` so background cache updates NEVER escalate a routine
/// L2 hot reload into an unexpected L3 core restart.
pub(in crate::commands) async fn trigger_reload_if_running_impl(
    app: &AppHandle,
    state: &AppState,
    force: bool,
    allow_l3_restart: bool,
    close_switched_force_close_groups: bool,
    refresh_im_bypass_snapshot: bool,
    target_cfg: Option<&AppConfig>,
) -> Option<ReloadOutcome> {
    trigger_reload_if_running_with_relay_route_refresh(
        app,
        state,
        force,
        allow_l3_restart,
        close_switched_force_close_groups,
        refresh_im_bypass_snapshot,
        false,
        target_cfg,
    )
    .await
}

/// Result of executing a live hot reload together with the authoritative effective configuration
/// (including any Windows Wintun device-name rotation self-heal) and observed config generation.
#[derive(Debug, Clone)]
pub(in crate::commands) struct ReloadWithEffectiveConfig {
    pub outcome: ReloadOutcome,
    pub effective_cfg: AppConfig,
    pub config_generation: u64,
    pub rotated_tun_device_name: Option<String>,
    pub rotated_persist_failed: bool,
}

#[derive(Debug, Clone)]
struct TunRotationRetryOutcome {
    outcome: ReloadOutcome,
    status: CoreRuntimeStatus,
    effective_cfg: AppConfig,
    rotated_tun_device_name: Option<String>,
    rotated_persist_failed: bool,
}

/// Pure coordinator for the Windows Wintun fallback device-name rotation retry during live L3
/// reload: pre-persists `alt_dev`, executes the retry reload, re-persists on confirmed activation
/// (preserving the live rotated effective config even if secondary persistence fails), and rolls
/// disk back to `orig_disk_cfg` whenever retry fails or TUN stays inactive.
#[allow(clippy::too_many_arguments)]
async fn execute_tun_rotation_retry_step<FPersist, FFinalPersist, FRetry, Fut>(
    initial_outcome: ReloadOutcome,
    initial_status: CoreRuntimeStatus,
    orig_disk_cfg: &AppConfig,
    alt_dev: &str,
    mut persist_cfg: FPersist,
    mut persist_final_rotated: FFinalPersist,
    run_retry: FRetry,
) -> TunRotationRetryOutcome
where
    FPersist: FnMut(&AppConfig) -> Result<AppConfig, String>,
    FFinalPersist: FnMut(&str) -> Result<AppConfig, String>,
    FRetry: FnOnce() -> Fut,
    Fut: std::future::Future<Output = (ReloadOutcome, CoreRuntimeStatus)>,
{
    let mut normalized_orig = orig_disk_cfg.clone();
    normalized_orig.preaccel.reconcile_unified_enabled();
    let mut rotated_disk_cfg = normalized_orig.clone();
    rotated_disk_cfg.tun.device_name = alt_dev.to_string();

    let Ok(pre_retry_saved) = persist_cfg(&rotated_disk_cfg) else {
        return TunRotationRetryOutcome {
            outcome: initial_outcome,
            status: initial_status,
            effective_cfg: normalized_orig,
            rotated_tun_device_name: None,
            rotated_persist_failed: true,
        };
    };

    let (retry_outcome, retry_status) = run_retry().await;
    if retry_outcome.applied && retry_status.running && retry_status.tun_active_in_core {
        let (mut final_cfg, persist_failed) = match persist_final_rotated(alt_dev) {
            Ok(saved) => (saved, false),
            Err(_) => (pre_retry_saved, true),
        };
        final_cfg.preaccel.reconcile_unified_enabled();
        TunRotationRetryOutcome {
            outcome: retry_outcome,
            status: retry_status,
            effective_cfg: final_cfg,
            rotated_tun_device_name: Some(alt_dev.to_string()),
            rotated_persist_failed: persist_failed,
        }
    } else {
        let _ = persist_cfg(&normalized_orig);
        let final_outcome = if retry_outcome.applied {
            retry_outcome
        } else {
            initial_outcome
        };
        TunRotationRetryOutcome {
            outcome: final_outcome,
            status: retry_status,
            effective_cfg: normalized_orig,
            rotated_tun_device_name: None,
            rotated_persist_failed: false,
        }
    }
}

/// Outer transaction finalizer for `reload_core_config`:
/// - On `outcome.rejected`, restores memory strictly to `prev_cfg`, formats the error, syncs tray
///   side effects to `prev_cfg`, and emits zero `EVENT_CONFIG_UPDATED` events.
/// - On success, commits the reload's authoritative `effective_cfg` (preserving any rotated TUN
///   device name instead of overwriting it with the pre-reload `disk_cfg`), bumps config
///   generation, reconciles selection origins, emits `EVENT_CONFIG_UPDATED` once, and syncs tray.
fn finalize_reload_core_config_transition<FCommit, FBumpGen, FReconcile, FEmit, FSync>(
    prev_cfg: &Arc<AppConfig>,
    reload_res: ReloadWithEffectiveConfig,
    commit_memory: FCommit,
    bump_generation: FBumpGen,
    reconcile_after_commit: FReconcile,
    emit_event: FEmit,
    sync_tray: FSync,
) -> ReloadOutcome
where
    FCommit: FnOnce(Arc<AppConfig>),
    FBumpGen: FnOnce() -> u64,
    FReconcile: FnOnce(),
    FEmit: FnOnce(&AppConfig),
    FSync: FnOnce(&AppConfig),
{
    let mut outcome = reload_res.outcome;
    if outcome.rejected {
        commit_memory(Arc::clone(prev_cfg));
        if let Some(err) = outcome.error.take() {
            outcome.error = Some(format_mihomo_error_for_user(&err));
        }
        sync_tray(prev_cfg.as_ref());
        return outcome;
    }

    let mut final_cfg = reload_res.effective_cfg;
    final_cfg.preaccel.reconcile_unified_enabled();
    commit_memory(Arc::new(final_cfg.clone()));
    let next_gen = bump_generation();
    tracing::debug!(
        prev_gen = reload_res.config_generation,
        next_gen,
        rotated_tun = ?reload_res.rotated_tun_device_name,
        rotated_persist_failed = reload_res.rotated_persist_failed,
        tun_device_name = %final_cfg.tun.device_name,
        "reload_core_config committed effective configuration"
    );
    reconcile_after_commit();
    emit_event(&final_cfg);
    sync_tray(&final_cfg);
    outcome
}

/// Extended reload pipeline that additionally lets explicit external L3 reload callers (e.g.
/// `catcloud config reload --allow-restart`) flush deferred domestic-relay
/// `tun.route-exclude-address` updates without disturbing default zero-downtime L2 behavior for
/// in-app relay edits or non-restart CLI reloads.
#[allow(clippy::too_many_arguments)]
pub(in crate::commands) async fn trigger_reload_if_running_with_relay_route_refresh(
    app: &AppHandle,
    state: &AppState,
    force: bool,
    allow_l3_restart: bool,
    close_switched_force_close_groups: bool,
    refresh_im_bypass_snapshot: bool,
    refresh_relay_route_exclude: bool,
    target_cfg: Option<&AppConfig>,
) -> Option<ReloadOutcome> {
    trigger_reload_if_running_core(
        app,
        state,
        force,
        allow_l3_restart,
        close_switched_force_close_groups,
        refresh_im_bypass_snapshot,
        refresh_relay_route_exclude,
        target_cfg,
        false,
    )
    .await
    .map(|res| res.outcome)
}

#[allow(clippy::too_many_arguments)]
async fn trigger_reload_if_running_core(
    app: &AppHandle,
    state: &AppState,
    force: bool,
    allow_l3_restart: bool,
    close_switched_force_close_groups: bool,
    refresh_im_bypass_snapshot: bool,
    refresh_relay_route_exclude: bool,
    target_cfg: Option<&AppConfig>,
    defer_config_commit_and_emit_to_caller: bool,
) -> Option<ReloadWithEffectiveConfig> {
    let _lifecycle_guard = state.core_lifecycle_lock.lock().await;
    if state.shutting_down.load(Ordering::SeqCst) {
        return None;
    }
    if !state.adapter.has_live_controller().await {
        let status = state.adapter.status().await;
        if !status.running {
            state.begin_routing_transition().finish(RoutingUpdate::Stopped);
        }
        return None;
    }
    let prev_status = state.adapter.status().await;
    let prev_secret = state.adapter.controller_secret().await;
    let prev_log_level = state
        .last_log_level
        .read()
        .map(|g| g.clone())
        .unwrap_or_else(|_| state.snapshot_config().log_level.clone());

    let (extra_rules, extra_filters) = state
        .campus_tracker
        .lock()
        .map(|t| {
            (
                t.active_direct_rules().to_vec(),
                t.active_fake_ip_filters().to_vec(),
            )
        })
        .unwrap_or_default();

    // Snapshot previous live group selections for `ForceCloseOld` multi-groups BEFORE applying an
    // external L2 hot reload (e.g., triggered by `cli group switch` or cross-process disk reload)
    // so that stale long-lived HTTP/2 connections pinned to the old node are cleanly closed.
    let mut prev_force_close_selections: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    if close_switched_force_close_groups {
        let (_, topology) = state.routing_snapshot();
        let force_close_groups: Vec<String> = state
            .storage
            .lock()
            .ok()
            .and_then(|db| db.list_multi_groups().ok())
            .unwrap_or_default()
            .into_iter()
            .filter(|g| matches!(g.switch_mode, catcloud_core::models::SwitchMode::ForceCloseOld))
            .map(|g| {
                if let Some(name) = topology.group_names.get(&g.id) {
                    return name.clone();
                }
                let trimmed = g.name.trim();
                if trimmed.is_empty() {
                    g.id.trim().to_string()
                } else {
                    trimmed.to_string()
                }
            })
            .filter(|n| !n.is_empty())
            .collect();
        if !force_close_groups.is_empty() {
            let fallback_map = state.adapter.active_selections_snapshot().await;
            for gname in &force_close_groups {
                let live_now = state
                    .adapter
                    .get_group_selected_proxy(gname)
                    .await
                    .ok()
                    .flatten();
                if let Some(prev_target) = live_now.or_else(|| fallback_map.get(gname).cloned()) {
                    prev_force_close_selections.insert(gname.clone(), prev_target);
                }
            }
        }
    }

    // Preserve live TUN whenever the running core already has TUN active so an L2 reload
    // (e.g., node switch after a zero-downtime shell hot-swap) never silently tears down Wintun.
    let live_tun_preserved = prev_status.running && prev_status.tun_active_in_core;
    let effective_target_cfg = target_cfg
        .cloned()
        .unwrap_or_else(|| (*state.snapshot_config()).clone());
    let prev_im_cidrs = state.snapshot_active_im_bypass_cidrs();
    let im_effective_in_target = effective_target_cfg.tun.enabled
        && is_effective_domestic_im_tun_bypass_enabled(&effective_target_cfg);
    let reload_im_cidrs = if !im_effective_in_target {
        Vec::new()
    } else if refresh_im_bypass_snapshot {
        load_effective_domestic_im_bypass_cidrs_for_config(
            &state.paths.root_data_dir,
            &effective_target_cfg,
        )
    } else {
        prev_im_cidrs.clone()
    };
    let allow_tun_reload =
        is_tun_privilege_ready_for_config(state, &effective_target_cfg) || live_tun_preserved;
    let (mut outcome, mut status) = apply_routing_disk_reload(
        state,
        DiskReloadOptions {
            force,
            verify_with_binary: true,
            allow_l3_restart,
            allow_tun: allow_tun_reload,
            extra_prepend_rules: extra_rules.clone(),
            extra_fake_ip_filters: extra_filters.clone(),
            extra_tun_route_exclude_cidrs: reload_im_cidrs.clone(),
            defer_relay_route_exclude_l3: !(refresh_im_bypass_snapshot
                || (allow_l3_restart && refresh_relay_route_exclude)),
            ..DiskReloadOptions::default()
        },
        &prev_status,
    ).await;

    // Windows Wintun phantom-device self-heal on live L3 TUN enable (e.g. toggling TUN on
    // from Home/Tray/Settings/Hotkey while the core is already running in system-proxy mode).
    let mut effective_applied_cfg = effective_target_cfg.clone();
    let mut rotated_tun_device_name: Option<String> = None;
    let mut rotated_persist_failed = false;
    if cfg!(target_os = "windows")
        && outcome.applied
        && outcome.level == ReloadLevel::L3CoreRestart
        && allow_l3_restart
        && allow_tun_reload
        && effective_target_cfg.tun.enabled
        && status.running
        && should_retry_tun_with_alternate_device_name(
            true,
            status.tun_active_in_core,
            status.last_error.as_deref(),
        )
    {
        let prev_dev_raw = effective_target_cfg.tun.device_name.trim().to_string();
        let prev_dev_display = if prev_dev_raw.is_empty() {
            "CatCloud".to_string()
        } else {
            prev_dev_raw.clone()
        };
        let alt_dev = next_fallback_tun_device_name(&prev_dev_display);
        if alt_dev != prev_dev_display {
            let orig_disk_cfg =
                config::load_or_default(&state.paths).unwrap_or_else(|_| effective_target_cfg.clone());
            let status_for_retry = status.clone();
            let reload_im_for_retry = reload_im_cidrs.clone();
            let prev_dev_for_log = prev_dev_display.clone();
            let alt_dev_for_log = alt_dev.clone();
            let rotated = execute_tun_rotation_retry_step(
                outcome,
                status,
                &orig_disk_cfg,
                &alt_dev,
                |candidate_cfg| {
                    state
                        .persist_non_preaccel_config(candidate_cfg)
                        .map(|arc| (*arc).clone())
                        .map_err(|e| e.to_string())
                },
                |dev_name| {
                    persist_rotated_tun_device_name_returning(state, dev_name)
                        .map(|arc| (*arc).clone())
                },
                move || async move {
                    state.log_app_event(
                        "warning",
                        "虚拟网卡",
                        &format!(
                            "运行态开启虚拟网卡「{prev_dev_for_log}」首次激活超时（疑似 Windows Wintun 幽灵设备残留），正在自动换用「{alt_dev_for_log}」重试一次…"
                        ),
                    );
                    apply_routing_disk_reload(
                        state,
                        DiskReloadOptions {
                            force: true,
                            verify_with_binary: true,
                            allow_l3_restart: true,
                            allow_tun: allow_tun_reload,
                            extra_prepend_rules: extra_rules,
                            extra_fake_ip_filters: extra_filters,
                            extra_tun_route_exclude_cidrs: reload_im_for_retry,
                            ..DiskReloadOptions::default()
                        },
                        &status_for_retry,
                    )
                    .await
                },
            )
            .await;
            outcome = rotated.outcome;
            status = rotated.status;
            effective_applied_cfg = rotated.effective_cfg;
            rotated_tun_device_name = rotated.rotated_tun_device_name;
            rotated_persist_failed = rotated.rotated_persist_failed;
            if let Some(ref healed_dev) = rotated_tun_device_name {
                if !defer_config_commit_and_emit_to_caller {
                    let _ = app.emit(
                        EVENT_CONFIG_UPDATED,
                        UiAppConfigDto::from(&effective_applied_cfg),
                    );
                }
                if rotated_persist_failed {
                    state.log_app_event(
                        "warning",
                        "虚拟网卡",
                        &format!(
                            "运行态虚拟网卡已自愈切换为「{healed_dev}」（原名称「{prev_dev_display}」疑似 Wintun 幽灵残留），但二次回读/写盘校验失败，已保留运行态换名配置"
                        ),
                    );
                } else {
                    state.log_app_event(
                        "info",
                        "虚拟网卡",
                        &format!(
                            "运行态虚拟网卡已自愈：原名称「{prev_dev_display}」疑似 Wintun 幽灵残留，已自动切换并持久化为「{healed_dev}」"
                        ),
                    );
                }
            }
        }
    }

    let new_secret = state.adapter.controller_secret().await;
    state.update_cached_runtime(status.clone());
    let cfg = state.snapshot_config();

    if outcome.applied {
        if !status.running || !status.tun_active_in_core || !im_effective_in_target {
            state.set_active_im_bypass_cidrs(Vec::new());
        } else if refresh_im_bypass_snapshot {
            state.set_active_im_bypass_cidrs(reload_im_cidrs);
        }
        state.clear_app_error();
        state.log_app_event(
            "info",
            "热重载",
            &format!(
                "配置热重载成功（级别：{}，回放分组 {} 个）",
                format_reload_level_zh(outcome.level),
                outcome.replayed_groups
            ),
        );
        if outcome.level == ReloadLevel::L2HotReload
            && status.running
            && !prev_force_close_selections.is_empty()
        {
            let next_map = state.adapter.active_selections_snapshot().await;
            for (gname, prev_target) in &prev_force_close_selections {
                let next_target = state
                    .adapter
                    .get_group_selected_proxy(gname)
                    .await
                    .ok()
                    .flatten()
                    .or_else(|| next_map.get(gname).cloned());
                if let Some(next_name) = next_target {
                    if next_name != *prev_target {
                        state.reset_session_storm_for_group(gname);
                        state.suppress_planned_closes();
                        let closed = state
                            .adapter
                            .close_connections_for_group_or_node(
                                Some(gname.as_str()),
                                Some(prev_target.as_str()),
                            )
                            .await
                            .unwrap_or(0);
                        state.log_app_event(
                            "info",
                            "热重载",
                            &format!(
                                "分组「{gname}」热重载切换节点「{prev_target}」→「{next_name}」，已按强制断旧连策略清理 {closed} 条旧连接"
                            ),
                        );
                    }
                }
            }
        }
    } else if outcome.rejected {
        let detail = outcome
            .error
            .as_deref()
            .map(format_mihomo_error_for_user)
            .unwrap_or_else(|| "未知原因".to_string());
        state.log_app_event(
            "error",
            "热重载",
            &format!("配置热重载被拒绝，已保留原运行配置：{detail}"),
        );
    }

    let endpoint_changed = prev_status.controller_host != status.controller_host
        || prev_status.controller_port != status.controller_port;
    let secret_changed = prev_secret != new_secret;
    let target_log_level = if outcome.applied {
        effective_applied_cfg.log_level.clone()
    } else {
        cfg.log_level.clone()
    };
    let log_level_changed = prev_log_level != target_log_level;
    let is_l3_restart = outcome.level == ReloadLevel::L3CoreRestart;
    let restored_core = outcome.rejected
        && is_l3_restart
        && (prev_status.pid != status.pid || prev_status.started_at != status.started_at);

    if status.running
        && (restored_core
            || outcome.applied && (is_l3_restart || endpoint_changed || secret_changed || log_level_changed))
    {
        state.attach_streams(
            &status.controller_host,
            status.controller_port,
            &new_secret,
            target_log_level,
        );
    }

    // Re-sync OS system proxy after L3 core restart under `system_proxy_lock`.
    if outcome.applied && is_l3_restart && status.running {
        if let Err(err) = apply_system_proxy_if_still_enabled(state, status.mixed_port) {
            tracing::warn!("核心轻量重启后同步系统代理端口失败：{err}");
        }
    }

    // Keep WinDivert main-core PID exclusion in sync across L3 restarts or unexpected exits.
    if (is_l3_restart || !status.running) && state.global_preaccel.status().running {
        let main_pid = if status.running {
            status.pid.filter(|&p| p > 0)
        } else {
            None
        };
        state.global_preaccel.sync_main_core_pid(main_pid);
    }

    if !defer_config_commit_and_emit_to_caller {
        let tray_cfg = if outcome.applied {
            &effective_applied_cfg
        } else {
            cfg.as_ref()
        };
        sync_tray_and_window_side_effects(app, state, tray_cfg);
    }
    Some(ReloadWithEffectiveConfig {
        outcome,
        effective_cfg: effective_applied_cfg,
        config_generation: state.config_generation(),
        rotated_tun_device_name,
        rotated_persist_failed,
    })
}


/// Reload core configuration from disk via `HotReloadCoordinator` when running (allowing L3 core
/// restarts by default for explicit in-app operations).
pub async fn trigger_reload_if_running(
    app: &AppHandle,
    state: &AppState,
    force: bool,
) -> Option<ReloadOutcome> {
    trigger_reload_if_running_with_options(app, state, force, true).await
}


/// Apply system proxy state safely:
/// - Turning ON checks for enabled nodes, auto-starts the core when stopped, validates reload,
///   and rolls back `config.json` on any failure so Windows is never left with a dead proxy.
/// - Turning OFF updates in-memory config first, clears owned OS proxy under `system_proxy_lock`,
///   and stops the main core cleanly when TUN is also disabled (zero port/memory/connection residue).
pub async fn apply_system_proxy_internal(
    app: &AppHandle,
    state: &AppState,
    enabled: bool,
) -> Result<bool, String> {
    let _cfg_guard = state.config_transition_lock.lock().await;
    let old_cfg = state.snapshot_config();
    let old_sys_proxy_enabled = old_cfg.system_proxy.enabled;
    let old_rt = state.snapshot_runtime();
    let was_core_running = old_rt.running || state.adapter.has_live_controller().await;
    let was_tun_active = is_live_tun_active(state, &old_cfg, &old_rt, was_core_running);

    if !enabled {
        let was_enabled = old_sys_proxy_enabled;
        let mut cfg = (*old_cfg).clone();
        cfg.system_proxy.enabled = false;
        if let Err(err) = clear_system_proxy_if_owned_with_hint(state, was_enabled) {
            return Err(err);
        }
        state
            .persist_non_preaccel_config(&cfg)
            .map_err(|e| format!("保存系统代理状态失败：{e}"))?;

        let latest_before_stop = state.snapshot_config();
        let now_rt = state.snapshot_runtime();
        let now_core_running = now_rt.running || state.adapter.has_live_controller().await;
        let latest_eff_tun = effective_tun_enabled(state, &latest_before_stop)
            || is_live_tun_active(state, &latest_before_stop, &now_rt, now_core_running);
        if !latest_before_stop.system_proxy.enabled && !latest_eff_tun && now_core_running {
            stop_core_preserving_tun_intent_internal(app, state).await?;
            state.log_app_event(
                "info",
                "系统代理",
                "已关闭系统代理并停止主代理核心（已释放监听端口与内存）",
            );
            return Ok(false);
        }

        let now_tun_active =
            is_live_tun_active(state, &latest_before_stop, &now_rt, now_core_running);
        coordinate_global_preaccel_on_tun_transition(
            app,
            state,
            &latest_before_stop,
            was_tun_active,
            now_tun_active,
            "系统代理",
        )
        .await;
        state.log_app_event("info", "系统代理", "已关闭系统代理");
        let latest_cfg = state.snapshot_config();
        sync_tray_and_window_side_effects(app, state, &latest_cfg);
        let _ = app.emit(EVENT_CONFIG_UPDATED, UiAppConfigDto::from(&latest_cfg));
        return Ok(false);
    }

    // 1. Refuse turning ON system proxy when no enabled proxy nodes exist.
    if !has_enabled_nodes(state)? {
        return Err("暂无可用节点，请先导入订阅".to_string());
    }

    // 2. Re-read disk config so external Agent edits take effect on toggle ON.
    let mut disk_cfg = config::load_or_default(&state.paths)
        .map_err(|e| format!("读取配置文件失败：{e}"))?;
    disk_cfg.preaccel.reconcile_unified_enabled();

    let mut started_core_here = false;
    let mut cfg = disk_cfg.clone();
    if !state.adapter.has_live_controller().await {
        // Boot core first WITHOUT dirty-writing `system_proxy.enabled = true` to disk.
        let mut boot_cfg = disk_cfg.clone();
        boot_cfg.system_proxy.enabled = false;
        if let Ok(mut guard) = state.config.write() {
            *guard = Arc::new(boot_cfg);
        }
        if let Err(err) = start_core_internal(app, state).await {
            let mut rollback = state.clone_config();
            rollback.system_proxy.enabled = old_sys_proxy_enabled;
            if let Ok(mut guard) = state.config.write() {
                *guard = Arc::new(rollback.clone());
            }
            sync_tray_and_window_side_effects(app, state, &rollback);
            return Err(format!("开启系统代理前启动核心失败：{err}"));
        }
        started_core_here = true;
        cfg = state.clone_config();
        cfg.system_proxy.enabled = true;
        if let Err(e) = state.persist_non_preaccel_config(&cfg) {
            let mut rollback = state.clone_config();
            rollback.system_proxy.enabled = old_sys_proxy_enabled;
            if let Ok(mut guard) = state.config.write() {
                *guard = Arc::new(rollback.clone());
            }
            if started_core_here
                && !rollback.system_proxy.enabled
                && !effective_tun_enabled(state, &rollback)
            {
                if let Err(stop_err) = stop_core_for_rollback_internal(app, state, false).await {
                    tracing::warn!("保存系统代理配置失败回滚后停止新拉起核心异常：{stop_err}");
                }
            }
            let latest = state.snapshot_config();
            sync_tray_and_window_side_effects(app, state, &latest);
            return Err(format!("保存系统代理配置失败：{e}"));
        }
    } else {
        cfg.system_proxy.enabled = true;
        state
            .persist_non_preaccel_config(&cfg)
            .map_err(|e| format!("保存系统代理配置失败：{e}"))?;
        // Pass `force = false` so SHA-256 deduplication skips redundant Mihomo reloads when the
        // core is already running and only the OS system proxy toggle changed, while still picking
        // up any external disk/SQLite changes cleanly.
        if let Some(outcome) = trigger_reload_if_running(app, state, false).await {
            if outcome.rejected {
                let mut rollback = state.clone_config();
                rollback.system_proxy.enabled = old_sys_proxy_enabled;
                let _ = state.persist_non_preaccel_config(&rollback);
                sync_tray_and_window_side_effects(app, state, &rollback);
                let raw_err = outcome
                    .error
                    .unwrap_or_else(|| "配置预检未通过，已保持原配置运行".to_string());
                return Err(format_mihomo_error_for_user(&raw_err));
            }
        }
    }

    // 3. Apply WinINet system proxy under `system_proxy_lock` using live mixed_port; rollback on failure.
    let effective_port = {
        let rt = state.snapshot_runtime();
        if rt.running { rt.mixed_port } else { cfg.mixed_port }
    };
    match apply_system_proxy_if_still_enabled(state, effective_port) {
        Ok(true) => {}
        Ok(false) => {
            // Concurrent stop_core or shutdown disabled system proxy while we were enabling.
            let latest = state.snapshot_config();
            if started_core_here
                && !latest.system_proxy.enabled
                && !effective_tun_enabled(state, &latest)
            {
                if let Err(stop_err) = stop_core_for_rollback_internal(app, state, false).await {
                    tracing::warn!("系统代理取消后停止新拉起核心异常：{stop_err}");
                }
            }
            let latest = state.snapshot_config();
            sync_tray_and_window_side_effects(app, state, &latest);
            let _ = app.emit(EVENT_CONFIG_UPDATED, UiAppConfigDto::from(&latest));
            return Ok(false);
        }
        Err(err) => {
            let mut rollback = state.clone_config();
            rollback.system_proxy.enabled = old_sys_proxy_enabled;
            let _ = state.persist_non_preaccel_config(&rollback);
            if started_core_here
                && !rollback.system_proxy.enabled
                && !effective_tun_enabled(state, &rollback)
            {
                // Lock order: already holding outer `config_transition_lock` -> inner `core_lifecycle_lock`.
                if let Err(stop_err) = stop_core_for_rollback_internal(app, state, false).await {
                    tracing::warn!("写入操作系统代理失败回滚后停止新拉起核心异常：{stop_err}");
                }
            }
            state.log_app_event(
                "error",
                "系统代理",
                &format!("写入操作系统代理失败，已回滚配置：{err}"),
            );
            let latest = state.snapshot_config();
            sync_tray_and_window_side_effects(app, state, &latest);
            let _ = app.emit(EVENT_CONFIG_UPDATED, UiAppConfigDto::from(&latest));
            return Err(err);
        }
    }

    let latest_cfg = state.snapshot_config();
    let now_rt = state.snapshot_runtime();
    let now_core_running = now_rt.running || state.adapter.has_live_controller().await;
    let now_tun_active = is_live_tun_active(state, &latest_cfg, &now_rt, now_core_running);
    coordinate_global_preaccel_on_tun_transition(
        app,
        state,
        &latest_cfg,
        was_tun_active,
        now_tun_active,
        "系统代理",
    )
    .await;

    state.clear_power_off_takeover_memory();
    state.log_app_event(
        "info",
        "系统代理",
        &format!("已开启系统代理（127.0.0.1:{effective_port}）"),
    );
    let latest_cfg = state.snapshot_config();
    sync_tray_and_window_side_effects(app, state, &latest_cfg);
    let _ = app.emit(EVENT_CONFIG_UPDATED, UiAppConfigDto::from(&latest_cfg));
    Ok(true)
}


/// Bounded stepped retry delays (seconds) before inspecting Go heap after switching `Global -> Rule`.
/// At most 3 attempts (`8s`, `30s`, `90s`), ensuring active proxy flows defer reclaim safely
/// without looping indefinitely or leaking background tasks.
pub(in crate::commands) const HEAP_RECLAIM_RETRY_DELAYS_SECS: [u64; 3] = [8, 30, 90];

/// Strictly skip L3 heap-reclaim restart whenever any active proxied stream exists (excluding
/// `Inner` tunnels, `DIRECT` apps such as QQ, and `REJECT` flows), protecting low-connection
/// long-lived AI/Codex SSE sessions from forced disconnects.
const HEAP_RECLAIM_MAX_PROXIED_CONNS: usize = 0;

/// Sliding window (10 s) for heap-reclaim idle throughput guard.
pub(in crate::commands) const HEAP_RECLAIM_HIGH_THROUGHPUT_WINDOW_MS: i64 = 10_000;

/// Combined upload + download throughput ceiling (`8 KiB/s`) below which core is considered idle.
pub(in crate::commands) const HEAP_RECLAIM_MAX_TOTAL_BPS: u64 = 8 * 1024;

/// Minimum cooldown between consecutive automatic heap-reclaim restarts (10 minutes).
const HEAP_RECLAIM_COOLDOWN_SECS: u64 = 10 * 60;

/// Floor memory threshold in MiB below which Go heap reclaim is skipped.
const HEAP_RECLAIM_MIN_MEMORY_MB: f64 = 90.0;


#[derive(Debug, Clone, Copy, PartialEq)]
pub(in crate::commands) struct HeapReclaimCheckInput {
    pub(in crate::commands) gen_matches: bool,
    pub(in crate::commands) is_rule_mode: bool,
    pub(in crate::commands) core_running: bool,
    pub(in crate::commands) tun_enabled: bool,
    pub(in crate::commands) proxied_connections: usize,
    pub(in crate::commands) direct_connections: usize,
    pub(in crate::commands) traffic_telemetry_fresh: bool,
    pub(in crate::commands) total_bytes_per_sec: u64,
    pub(in crate::commands) probing_active: bool,
    pub(in crate::commands) memory_mb: f64,
    pub(in crate::commands) budget_mb: f64,
    pub(in crate::commands) cooldown_elapsed: bool,
}


/// Compute peak combined (`up + down`) throughput in B/s across the cached real-time rate and
/// recent `/traffic` ticks inside `window_ms` of `now_ms`, together with whether at least one
/// fresh `/traffic` sample was observed in that window.
pub(in crate::commands) fn resolve_recent_peak_total_bps_with_freshness(
    cached: &CachedRealtimeMetrics,
    recent_ticks: &[TrafficTick],
    now_ms: i64,
    window_ms: i64,
) -> (u64, bool) {
    let mut peak = cached.up_bps.saturating_add(cached.down_bps);
    let mut has_fresh_tick = false;
    let cutoff_ms = now_ms.saturating_sub(window_ms.max(0));
    let upper_ms = now_ms.saturating_add(5_000);
    for tick in recent_ticks {
        if tick.timestamp_ms >= cutoff_ms && tick.timestamp_ms <= upper_ms {
            has_fresh_tick = true;
            peak = peak.max(tick.up.saturating_add(tick.down));
        }
    }
    (peak, has_fresh_tick)
}


/// Compute peak combined (`up + down`) throughput in B/s across the cached real-time rate and
/// recent `/traffic` ticks inside `window_ms` of `now_ms`.
#[cfg_attr(not(test), allow(dead_code))]
pub(in crate::commands) fn resolve_recent_peak_total_bps(
    cached: &CachedRealtimeMetrics,
    recent_ticks: &[TrafficTick],
    now_ms: i64,
    window_ms: i64,
) -> u64 {
    resolve_recent_peak_total_bps_with_freshness(cached, recent_ticks, now_ms, window_ms).0
}


/// Pure guardrail evaluator for `Global -> Rule` delayed Go heap reclaim.
/// Returns `Ok(threshold_mb)` only when every safety invariant passes, including zero active
/// proxied connections (`proxied_connections == 0`), idle total throughput (`< 8 KiB/s`), and
/// fresh `/traffic` telemetry whenever `DIRECT` connections are present.
pub(in crate::commands) fn evaluate_heap_reclaim_guard(input: &HeapReclaimCheckInput) -> Result<f64, &'static str> {
    if !input.gen_matches {
        return Err("config_generation_changed");
    }
    if !input.is_rule_mode || !input.core_running {
        return Err("not_rule_or_core_stopped");
    }
    if input.tun_enabled {
        return Err("tun_active");
    }
    let threshold_mb = (input.budget_mb * 1.5).max(HEAP_RECLAIM_MIN_MEMORY_MB);
    if !input.memory_mb.is_finite() || input.memory_mb <= threshold_mb {
        return Err("memory_within_budget");
    }
    if !input.cooldown_elapsed {
        return Err("cooldown_active");
    }
    if input.proxied_connections > HEAP_RECLAIM_MAX_PROXIED_CONNS {
        return Err("active_proxied_connections");
    }
    if input.total_bytes_per_sec >= HEAP_RECLAIM_MAX_TOTAL_BPS {
        return Err("throughput_above_idle_threshold");
    }
    if input.direct_connections > 0 && !input.traffic_telemetry_fresh {
        return Err("traffic_telemetry_stale_with_direct_connections");
    }
    if input.probing_active {
        return Err("probing_active");
    }
    Ok(threshold_mb)
}


/// Return `true` if a heap-reclaim skip reason is transient and worth retrying on the next
/// bounded backoff step (`[8s, 30s, 90s]`).
pub(in crate::commands) fn is_heap_reclaim_reason_deferrable(reason: &str) -> bool {
    matches!(
        reason,
        "active_proxied_connections"
            | "throughput_above_idle_threshold"
            | "traffic_telemetry_stale_with_direct_connections"
            | "probing_active"
    )
}


/// Sleep for `delay_secs` while aborting promptly if the app shuts down or `config_generation`
/// advances past `expected_gen`.
async fn wait_heap_reclaim_delay(app: &AppHandle, expected_gen: u64, delay_secs: u64) -> bool {
    let deadline = Instant::now() + Duration::from_secs(delay_secs);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return true;
        }
        tokio::time::sleep(remaining.min(Duration::from_secs(2))).await;
        let Some(st) = app.try_state::<AppState>() else {
            return false;
        };
        if st.shutting_down.load(Ordering::SeqCst) || st.config_generation() != expected_gen {
            return false;
        }
    }
}


pub(in crate::commands) fn schedule_global_to_rule_heap_reclaim(app: &AppHandle, expected_gen: u64) {
    let app_h = app.clone();
    tauri::async_runtime::spawn(async move {
        let total_attempts = HEAP_RECLAIM_RETRY_DELAYS_SECS.len();
        for (attempt_idx, &delay_secs) in HEAP_RECLAIM_RETRY_DELAYS_SECS.iter().enumerate() {
            if !wait_heap_reclaim_delay(&app_h, expected_gen, delay_secs).await {
                return;
            }

            let Some(st) = app_h.try_state::<AppState>() else {
                return;
            };
            if st.shutting_down.load(Ordering::SeqCst) || st.config_generation() != expected_gen {
                return;
            }

            // Never block or contend with active user config transitions; guard is dropped before
            // sleeping for any subsequent retry tier.
            let Ok(_cfg_guard) = st.config_transition_lock.try_lock() else {
                tracing::debug!(
                    attempt = attempt_idx + 1,
                    total_attempts,
                    "Global -> Rule delayed Go heap reclaim deferred: config transition busy"
                );
                continue;
            };
            if st.shutting_down.load(Ordering::SeqCst) || st.config_generation() != expected_gen {
                return;
            }

            let cfg = st.snapshot_config();
            let core_running =
                st.snapshot_runtime().running && st.adapter.has_live_controller().await;
            if cfg.proxy_mode != ProxyMode::Rule || !core_running {
                return;
            }

            let live_snap = tokio::time::timeout(
                Duration::from_millis(1000),
                st.adapter.list_connections(),
            )
            .await
            .ok()
            .and_then(|res| res.ok());
            // Never assume zero proxied streams when `/connections` snapshot is unavailable
            // (cached metrics may be stale when the GUI window is minimized).
            let Some(snap) = live_snap else {
                tracing::debug!(
                    attempt = attempt_idx + 1,
                    total_attempts,
                    "Global -> Rule delayed Go heap reclaim deferred: live /connections unavailable"
                );
                continue;
            };

            let cached = st
                .cached_metrics
                .read()
                .map(|m| *m)
                .unwrap_or_default();
            let summary = summarize_connections(&snap.connections);
            let mem_bytes = if snap.memory > 0 {
                snap.memory
            } else {
                cached.core_mem_bytes
            };

            let recent_ticks = st.telemetry.traffic_snapshot();
            let now_ms = Utc::now().timestamp_millis();
            let (total_bytes_per_sec, traffic_telemetry_fresh) =
                resolve_recent_peak_total_bps_with_freshness(
                    &cached,
                    &recent_ticks,
                    now_ms,
                    HEAP_RECLAIM_HIGH_THROUGHPUT_WINDOW_MS,
                );
            let rt = st.snapshot_runtime();
            let budget_mb = cfg
                .core_runtime
                .memory_tier
                .resolve_mib(rt.node_count, rt.rule_count) as f64;
            let memory_mb = (mem_bytes as f64) / (1024.0 * 1024.0);
            let cooldown_elapsed = st
                .last_heap_reclaim_at
                .lock()
                .ok()
                .and_then(|g| *g)
                .is_none_or(|last| last.elapsed() >= Duration::from_secs(HEAP_RECLAIM_COOLDOWN_SECS));

            let check = HeapReclaimCheckInput {
                gen_matches: st.config_generation() == expected_gen,
                is_rule_mode: cfg.proxy_mode == ProxyMode::Rule,
                core_running,
                tun_enabled: effective_tun_enabled(&st, &cfg)
                    || is_live_tun_active(&st, &cfg, &rt, core_running),
                proxied_connections: summary.proxied_connections,
                direct_connections: summary.direct_connections,
                traffic_telemetry_fresh,
                total_bytes_per_sec,
                probing_active: st.probe_running.load(Ordering::SeqCst),
                memory_mb,
                budget_mb,
                cooldown_elapsed,
            };

            let threshold_mb = match evaluate_heap_reclaim_guard(&check) {
                Ok(threshold) => threshold,
                Err(reason) => {
                    let deferrable = is_heap_reclaim_reason_deferrable(reason);
                    let has_next = attempt_idx + 1 < total_attempts;
                    tracing::debug!(
                        reason,
                        attempt = attempt_idx + 1,
                        total_attempts,
                        deferred = deferrable && has_next,
                        memory_mb,
                        budget_mb,
                        proxied_connections = summary.proxied_connections,
                        direct_connections = summary.direct_connections,
                        app_connections = summary.app_connections,
                        traffic_telemetry_fresh,
                        total_bytes_per_sec,
                        "Global -> Rule delayed Go heap reclaim skipped"
                    );
                    if deferrable && has_next {
                        continue;
                    }
                    return;
                }
            };

            if let Ok(mut guard) = st.last_heap_reclaim_at.lock() {
                *guard = Some(Instant::now());
            }
            st.log_app_event(
                "info",
                "内存",
                &format!(
                    "从全局模式切回规则分流后核心内存偏高（{memory_mb:.1} MiB > 阈值 {threshold_mb:.1} MiB，当前无活跃代理流，直连 {} 条，总速率 {} B/s），正在执行核心轻量重启以回收 Go 堆内存",
                    summary.direct_connections, total_bytes_per_sec
                ),
            );

            match restart_core_locked(&app_h, &st).await {
                Ok(_) => {
                    st.log_app_event(
                        "info",
                        "内存",
                        "已完成核心轻量重启并回收 Go 堆内存（代理与规则分流状态保持正常）",
                    );
                }
                Err(err) => {
                    st.log_app_event(
                        "warning",
                        "内存",
                        &format!("延迟内存回收触发核心轻量重启未成功，已自动回滚保护：{err}"),
                    );
                }
            }
            return;
        }
    });
}


#[tauri::command]
pub async fn start_core(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<CoreRuntimeInfoDto, String> {
    // Strictly uphold lock ordering: outer `config_transition_lock` -> inner `core_lifecycle_lock`.
    let _cfg_guard = state.config_transition_lock.lock().await;
    start_core_internal(&app, &state).await
}


#[tauri::command]
pub async fn stop_core(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<CoreRuntimeInfoDto, String> {
    let _cfg_guard = state.config_transition_lock.lock().await;
    stop_core_internal(&app, &state).await
}


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::commands) struct PowerOnTakeoverPlan {
    pub(in crate::commands) enable_sys_proxy: bool,
    pub(in crate::commands) enable_tun: bool,
    pub(in crate::commands) degraded_from_tun_due_to_privilege: bool,
}


pub(in crate::commands) fn resolve_power_on_takeover_plan(
    memory: Option<(bool, bool)>,
    tun_privilege_ready: bool,
) -> PowerOnTakeoverPlan {
    let (mem_sys, mem_tun) = memory.unwrap_or((true, false));
    if mem_tun {
        if tun_privilege_ready {
            PowerOnTakeoverPlan {
                enable_sys_proxy: mem_sys,
                enable_tun: true,
                degraded_from_tun_due_to_privilege: false,
            }
        } else {
            PowerOnTakeoverPlan {
                enable_sys_proxy: true,
                enable_tun: false,
                degraded_from_tun_due_to_privilege: true,
            }
        }
    } else {
        PowerOnTakeoverPlan {
            enable_sys_proxy: true,
            enable_tun: false,
            degraded_from_tun_due_to_privilege: false,
        }
    }
}


/// Resolve effective takeover intent for `enable_proxy_power`:
/// 1. Explicit transient memory captured by `disable_all_proxy_and_stop_core` wins;
/// 2. Otherwise, if persisted config already expresses an active takeover intent
///    (e.g., cold boot `auto-start` racing with an early main-power click while
///    `config.json` still has `tun.enabled = true`), honor that intent instead of
///    silently overwriting TUN to `false`;
/// 3. Fall back to `None` (default system-proxy-only) only when both flags are off.
pub(in crate::commands) fn resolve_effective_power_on_memory(
    saved_memory: Option<(bool, bool)>,
    cfg_sys_proxy: bool,
    cfg_tun: bool,
) -> Option<(bool, bool)> {
    saved_memory.or_else(|| {
        if cfg_sys_proxy || cfg_tun {
            Some((cfg_sys_proxy, cfg_tun))
        } else {
            None
        }
    })
}


/// Return `true` when `enable_proxy_power_internal` is called while the managed core is
/// already running with an effective takeover (system proxy and/or live/effective TUN).
/// Treating this as an idempotent no-op prevents cold-boot races or double-clicks from
/// downgrading an already-active Service+TUN core into user-mode system proxy.
pub(in crate::commands) fn should_idempotently_keep_live_proxy_on_power_on(
    was_core_running: bool,
    cfg_sys_proxy: bool,
    was_tun_active: bool,
    old_eff_tun: bool,
) -> bool {
    was_core_running && (cfg_sys_proxy || was_tun_active || old_eff_tun)
}


/// Atomically power ON the main proxy core and restore the prior `(system_proxy, tun)` takeover
/// combination captured before power-off (honoring already-active takeover on cold-boot races,
/// defaulting to `(true, false)` only when both flags and transient memory are empty, and safely
/// degrading TUN to system proxy if administrator/service privileges are unavailable).
pub async fn enable_proxy_power_internal(
    app: &AppHandle,
    state: &AppState,
) -> Result<CoreRuntimeInfoDto, String> {
    let _cfg_guard = state.config_transition_lock.lock().await;
    if !has_enabled_nodes(state)? {
        return Err("暂无可用节点，请先导入订阅".to_string());
    }

    let old_cfg = state.snapshot_config();
    let old_rt = state.snapshot_runtime();
    let was_core_running = old_rt.running || state.adapter.has_live_controller().await;
    let was_tun_active = is_live_tun_active(state, &old_cfg, &old_rt, was_core_running);
    let old_eff_tun = effective_tun_enabled(state, &old_cfg);

    if should_idempotently_keep_live_proxy_on_power_on(
        was_core_running,
        old_cfg.system_proxy.enabled,
        was_tun_active,
        old_eff_tun,
    ) {
        state.clear_power_off_takeover_memory();
        if old_cfg.system_proxy.enabled {
            let effective_port = if old_rt.running && old_rt.mixed_port > 0 {
                old_rt.mixed_port
            } else {
                old_cfg.mixed_port
            };
            if let Err(err) = apply_system_proxy_if_still_enabled(state, effective_port) {
                tracing::warn!("幂等确认已运行代理的系统代理状态失败：{err}");
            }
        }
        sync_tray_and_window_side_effects(app, state, &old_cfg);
        emit_config_updated(app, &old_cfg);
        return build_runtime_info_dto(state);
    }

    let saved_memory = state.take_power_off_takeover_memory();
    let effective_memory = resolve_effective_power_on_memory(
        saved_memory,
        old_cfg.system_proxy.enabled,
        old_cfg.tun.enabled,
    );
    #[cfg(target_os = "windows")]
    if effective_memory.is_some_and(|(_, want_tun)| want_tun)
        && old_cfg.tun.service_mode
        && !is_tun_privilege_ready(state)
    {
        let _ = state.refresh_tun_service_snapshot_async(false).await;
    }
    let tun_ready = is_tun_privilege_ready(state);
    let mut plan = resolve_power_on_takeover_plan(effective_memory, tun_ready);

    let mut degraded_from_tun_due_to_conflict: Option<String> = None;
    if plan.enable_tun {
        if let Some(conflict) = check_third_party_tun_conflict_for_cfg(state, &old_cfg) {
            let msg = format_third_party_tun_conflict_message(&conflict);
            plan.enable_tun = false;
            plan.enable_sys_proxy = true;
            degraded_from_tun_due_to_conflict = Some(msg.clone());
            state.set_third_party_tun_conflict(Some(msg.clone()));
            state.set_tun_fallback_reason(Some(msg));
        }
    }

    let mut next_cfg = (*old_cfg).clone();
    next_cfg.system_proxy.enabled = plan.enable_sys_proxy;
    next_cfg.tun.enabled = plan.enable_tun;

    let mut started_core_here = false;
    let mut reloaded_tun_on_running_core = false;
    if !state.adapter.has_live_controller().await {
        // Boot core without dirty-writing `system_proxy.enabled = true` to disk first.
        let mut boot_cfg = next_cfg.clone();
        boot_cfg.system_proxy.enabled = false;
        if let Ok(mut guard) = state.config.write() {
            *guard = Arc::new(boot_cfg);
        }
        if let Err(err) = start_core_internal(app, state).await {
            if let Ok(mut guard) = state.config.write() {
                *guard = Arc::clone(&old_cfg);
            }
            state.restore_power_off_takeover_memory(saved_memory);
            sync_tray_and_window_side_effects(app, state, &old_cfg);
            return Err(format!("开启代理核心失败：{err}"));
        }
        started_core_here = true;
        let mut persisted_cfg = state.clone_config();
        persisted_cfg.system_proxy.enabled = plan.enable_sys_proxy;
        persisted_cfg.tun.enabled = plan.enable_tun;
        if let Err(e) = state.persist_non_preaccel_config(&persisted_cfg) {
            if let Ok(mut guard) = state.config.write() {
                *guard = Arc::clone(&old_cfg);
            }
            if !old_cfg.system_proxy.enabled && !effective_tun_enabled(state, &old_cfg) {
                let _ = stop_core_for_rollback_internal(app, state, false).await;
            }
            state.restore_power_off_takeover_memory(saved_memory);
            sync_tray_and_window_side_effects(app, state, &old_cfg);
            return Err(format!("保存代理开启状态失败：{e}"));
        }
    } else {
        let mut pre_suspended_global_preaccel = false;
        if !was_tun_active && next_cfg.tun.enabled && state.global_preaccel.status().running {
            let active_relays: Vec<String> = load_enabled_preaccel_relays(state)
                .unwrap_or_default()
                .into_iter()
                .map(|r| r.name)
                .collect();
            let _ = state.global_preaccel.suspend_for_tun(active_relays).await;
            pre_suspended_global_preaccel = true;
        }
        if let Err(e) = state.persist_non_preaccel_config(&next_cfg) {
            if pre_suspended_global_preaccel
                && !state.shutting_down.load(Ordering::SeqCst)
                && can_auto_start_standalone_windivert_for_state(state, &old_cfg)
            {
                let _ = start_global_preaccel_engine(state, &old_cfg).await;
            }
            state.restore_power_off_takeover_memory(saved_memory);
            return Err(format!("保存代理开启状态失败：{e}"));
        }
        if old_cfg.tun.enabled != next_cfg.tun.enabled {
            if let Some(outcome) = trigger_reload_if_running(app, state, true).await {
                if outcome.rejected {
                    let _ = state.persist_non_preaccel_config(&old_cfg);
                    if pre_suspended_global_preaccel
                        && !state.shutting_down.load(Ordering::SeqCst)
                        && can_auto_start_standalone_windivert_for_state(state, &old_cfg)
                    {
                        let _ = start_global_preaccel_engine(state, &old_cfg).await;
                    }
                    state.restore_power_off_takeover_memory(saved_memory);
                    sync_tray_and_window_side_effects(app, state, &old_cfg);
                    let detail = outcome
                        .error
                        .as_deref()
                        .map(format_mihomo_error_for_user)
                        .unwrap_or_else(|| "配置重载未通过，已保持原状态".to_string());
                    return Err(detail);
                }
            }
            reloaded_tun_on_running_core = true;
        }
    }

    if plan.enable_sys_proxy {
        let effective_port = {
            let rt = state.snapshot_runtime();
            if rt.running {
                rt.mixed_port
            } else {
                next_cfg.mixed_port
            }
        };
        if let Err(err) = apply_system_proxy_if_still_enabled(state, effective_port) {
            let _ = state.persist_non_preaccel_config(&old_cfg);
            if started_core_here
                && !old_cfg.system_proxy.enabled
                && !effective_tun_enabled(state, &old_cfg)
            {
                let _ = stop_core_for_rollback_internal(app, state, false).await;
            } else if !started_core_here && reloaded_tun_on_running_core {
                if next_cfg.tun.enabled
                    && !old_cfg.tun.enabled
                    && state.adapter.has_live_controller().await
                {
                    let _ = state.adapter.disable_tun_gracefully().await;
                }
                let _ = trigger_reload_if_running(app, state, true).await;
            }
            state.restore_power_off_takeover_memory(saved_memory);
            sync_tray_and_window_side_effects(app, state, &old_cfg);
            emit_config_updated(app, &old_cfg);
            return Err(err);
        }
    } else if old_cfg.system_proxy.enabled {
        let _ = clear_system_proxy_if_owned_with_hint(state, true);
    }

    let latest_cfg = state.snapshot_config();
    let now_rt = state.snapshot_runtime();
    let now_core_running = now_rt.running || state.adapter.has_live_controller().await;
    let now_tun_active = is_live_tun_active(state, &latest_cfg, &now_rt, now_core_running);
    if let Some(ref msg) = degraded_from_tun_due_to_conflict {
        state.set_third_party_tun_conflict(Some(msg.clone()));
        state.set_tun_fallback_reason(Some(msg.clone()));
    }
    coordinate_global_preaccel_on_tun_transition(
        app,
        state,
        &latest_cfg,
        was_tun_active,
        now_tun_active,
        "代理总开关",
    )
    .await;

    if let Some(ref msg) = degraded_from_tun_due_to_conflict {
        state.log_app_event(
            "warning",
            "虚拟网卡",
            &format!("上次关闭前为虚拟网卡（TUN）模式，但{msg}，已自动降级为系统代理开启"),
        );
    } else if plan.degraded_from_tun_due_to_privilege {
        state.log_app_event(
            "warning",
            "虚拟网卡",
            if cfg!(target_os = "windows") {
                "上次关闭前为虚拟网卡（TUN）模式，但当前后台提权服务未就绪且非管理员权限，已自动降级为系统代理开启；如需恢复虚拟网卡请安装后台提权服务或以管理员身份重启"
            } else {
                "上次关闭前为虚拟网卡（TUN）模式，但当前非管理员权限，已自动降级为系统代理开启；如需恢复虚拟网卡请点击「以管理员重启」"
            },
        );
    } else {
        let mode_desc = match (plan.enable_sys_proxy, plan.enable_tun) {
            (true, true) => "系统代理 + 虚拟网卡（TUN）",
            (false, true) => "虚拟网卡（TUN）",
            _ => "系统代理",
        };
        state.log_app_event("info", "核心", &format!("已通过总开关一键开启代理（{mode_desc}）"));
    }

    let final_cfg = state.snapshot_config();
    sync_tray_and_window_side_effects(app, state, &final_cfg);
    emit_config_updated(app, &final_cfg);
    let mut dto = build_runtime_info_dto(state)?;
    if plan.degraded_from_tun_due_to_privilege || degraded_from_tun_due_to_conflict.is_some() {
        dto.power_on_tun_degraded = true;
    }
    Ok(dto)
}


#[tauri::command]
pub async fn disable_all_proxy_and_stop_core(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<CoreRuntimeInfoDto, String> {
    disable_all_proxy_and_stop_core_internal(&app, &state).await
}


#[tauri::command]
pub async fn enable_proxy_power(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<CoreRuntimeInfoDto, String> {
    enable_proxy_power_internal(&app, &state).await
}


#[tauri::command]
pub fn consume_pending_nav(state: State<'_, AppState>) -> Result<Option<String>, String> {
    Ok(state.take_pending_nav())
}


/// Restart managed core cleanly. Caller MUST already hold outer `state.config_transition_lock`.
/// Internally acquires inner `state.core_lifecycle_lock` to preserve strict lock ordering.
async fn restart_core_locked(
    app: &AppHandle,
    state: &AppState,
) -> Result<CoreRuntimeInfoDto, String> {
    let _lifecycle_guard = state.core_lifecycle_lock.lock().await;
    stop_core_for_restart_locked(state).await?;
    match start_core_locked(app, state).await {
        Ok(dto) => Ok(dto),
        Err(err) => {
            // If restart fails, flip in-memory flags first, then clear owned OS proxy & save
            // so ProxyGuard cannot race back to `ProxyEnable=1` and host internet is never blackholed.
            let mut cfg = state.clone_config();
            let was_sys_proxy_enabled = cfg.system_proxy.enabled;
            let clear_tun = effective_tun_enabled(state, &cfg);
            let flags_changed = cfg.system_proxy.enabled || clear_tun;
            if flags_changed {
                cfg.system_proxy.enabled = false;
                if clear_tun {
                    cfg.tun.enabled = false;
                }
                if state.persist_non_preaccel_config(&cfg).is_err()
                    && let Ok(mut guard) = state.config.write()
                {
                    let mut next_mem = (**guard).clone();
                    next_mem.system_proxy.enabled = false;
                    if clear_tun {
                        next_mem.tun.enabled = false;
                    }
                    *guard = Arc::new(next_mem);
                }
            }
            let _ = clear_system_proxy_if_owned_with_hint(state, was_sys_proxy_enabled);
            if state.global_preaccel.status().mode == "suspended_for_tun" {
                let _ = state.global_preaccel.clear_suspended_for_tun().await;
            }
            let latest_cfg = state.snapshot_config();
            sync_tray_and_window_side_effects(app, state, &latest_cfg);
            state.log_app_event(
                "error",
                "核心",
                &format!("重启代理核心失败，已自动回滚代理开关：{err}"),
            );
            Err(err)
        }
    }
}


#[tauri::command]
pub async fn restart_core(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<CoreRuntimeInfoDto, String> {
    let _cfg_guard = state.config_transition_lock.lock().await;
    restart_core_locked(&app, &state).await
}


#[tauri::command]
pub async fn reload_core_config(
    app: AppHandle,
    state: State<'_, AppState>,
    force_disk_reload: Option<bool>,
) -> Result<ReloadOutcome, String> {
    let _cfg_guard = state.config_transition_lock.lock().await;
    let force = force_disk_reload.unwrap_or(true);
    let prev_cfg = state.snapshot_config();
    let mut disk_cfg = config::load_or_default(&state.paths).map_err(|e| e.to_string())?;
    disk_cfg.preaccel.reconcile_unified_enabled();

    if let Some(reload_res) = trigger_reload_if_running_core(
        &app,
        &state,
        force,
        true,
        true,
        false,
        false,
        Some(&disk_cfg),
        true,
    )
    .await
    {
        let outcome = finalize_reload_core_config_transition(
            &prev_cfg,
            reload_res,
            |cfg_arc| {
                if let Ok(mut guard) = state.config.write() {
                    *guard = cfg_arc;
                }
            },
            || state.bump_config_generation(),
            || {
                let groups = state
                    .storage
                    .lock()
                    .ok()
                    .and_then(|db| db.list_multi_groups().ok())
                    .unwrap_or_default();
                state.reconcile_group_selection_origins_after_external_reload(&groups);
            },
            |final_cfg| emit_config_updated(&app, final_cfg),
            |tray_cfg| sync_tray_and_window_side_effects(&app, &state, tray_cfg),
        );
        return Ok(outcome);
    }

    // Core is stopped: still validate & compile candidate YAML so agents get real pre-flight feedback.
    let offline_im_cidrs =
        load_effective_domestic_im_bypass_cidrs_for_config(&state.paths.root_data_dir, &disk_cfg);
    let mut outcome = {
        let _lifecycle_guard = state.core_lifecycle_lock.lock().await;
        state
            .hot_reload
            .apply_disk_reload(DiskReloadOptions {
                force,
                verify_with_binary: true,
                allow_l3_restart: false,
                allow_tun: is_tun_privilege_ready_for_config(&state, &disk_cfg),
                extra_tun_route_exclude_cidrs: offline_im_cidrs,
                ..DiskReloadOptions::default()
            })
            .await
    };
    if outcome.rejected {
        if let Ok(mut guard) = state.config.write() {
            *guard = Arc::clone(&prev_cfg);
        }
        if let Some(err) = outcome.error.take() {
            let formatted = format_mihomo_error_for_user(&err);
            state.log_app_event("warning", "热重载", &format!("离线配置预检未通过：{formatted}"));
            outcome.error = Some(formatted);
        }
        sync_tray_and_window_side_effects(&app, &state, &prev_cfg);
        return Ok(outcome);
    }

    if let Ok(mut guard) = state.config.write() {
        *guard = Arc::new(disk_cfg.clone());
    }
    let groups = state
        .storage
        .lock()
        .ok()
        .and_then(|db| db.list_multi_groups().ok())
        .unwrap_or_default();
    state.reconcile_group_selection_origins_after_external_reload(&groups);
    emit_config_updated(&app, &disk_cfg);
    sync_tray_and_window_side_effects(&app, &state, &disk_cfg);
    Ok(outcome)
}


#[tauri::command]
pub async fn set_proxy_mode(
    app: AppHandle,
    state: State<'_, AppState>,
    mode: ProxyMode,
) -> Result<ProxyMode, String> {
    let _cfg_guard = state.config_transition_lock.lock().await;
    let prev_cfg = state.snapshot_config();
    let prev_mode = prev_cfg.proxy_mode.clone();
    let mut cfg = (*prev_cfg).clone();
    cfg.proxy_mode = mode.clone();
    state
        .persist_non_preaccel_config(&cfg)
        .map_err(|e| e.to_string())?;
    if let Some(outcome) = trigger_reload_if_running(&app, &state, false).await {
        if outcome.rejected {
            let mut rollback_cfg = state.clone_config();
            rollback_cfg.proxy_mode = prev_mode;
            let _ = state.persist_non_preaccel_config(&rollback_cfg);
            sync_tray_and_window_side_effects(&app, &state, &rollback_cfg);
            let _ = app.emit(EVENT_CONFIG_UPDATED, UiAppConfigDto::from(&rollback_cfg));
            let detail = outcome
                .error
                .as_deref()
                .map(format_mihomo_error_for_user)
                .unwrap_or_else(|| "未知原因".to_string());
            return Err(format!("切换代理模式为 {} 失败：{detail}", mode.as_str()));
        }
    }
    let next_gen = state.bump_config_generation();
    if prev_mode == ProxyMode::Global
        && mode == ProxyMode::Rule
        && (state.snapshot_runtime().running || state.adapter.has_live_controller().await)
    {
        schedule_global_to_rule_heap_reclaim(&app, next_gen);
    }
    if mode == ProxyMode::Direct {
        state.cancel_in_flight_account_guard();
    }
    state.wake_account_guard();
    state.log_app_event(
        "info",
        "模式",
        &format!("代理模式已切换为 {}", mode.as_str()),
    );
    let latest_cfg = state.snapshot_config();
    sync_tray_and_window_side_effects(&app, &state, &latest_cfg);
    let _ = app.emit(EVENT_CONFIG_UPDATED, UiAppConfigDto::from(&latest_cfg));
    Ok(mode)
}


#[tauri::command]
pub async fn set_system_proxy(
    app: AppHandle,
    state: State<'_, AppState>,
    enabled: bool,
) -> Result<bool, String> {
    apply_system_proxy_internal(&app, &state, enabled).await
}


/// Enable or disable TUN virtual NIC mode safely:
/// - Enabling checks administrator elevation first (`NEEDS_ADMIN:...` without dirty writes),
///   auto-starts or L3-reloads the core, and rolls back `config.json` on any failure.
/// - Disabling calls `disable_tun_gracefully()` before saving; if system proxy is also disabled,
///   stops the main core directly with zero port/memory/connection residue instead of reloading.
pub async fn set_tun_enabled_internal(
    app: &AppHandle,
    state: &AppState,
    enabled: bool,
) -> Result<bool, String> {
    let _cfg_guard = state.config_transition_lock.lock().await;
    let old_cfg = state.snapshot_config();
    let old_tun_enabled = old_cfg.tun.enabled;
    let old_rt = state.snapshot_runtime();
    let was_core_running = old_rt.running || state.adapter.has_live_controller().await;
    let was_tun_active = is_live_tun_active(state, &old_cfg, &old_rt, was_core_running);

    if enabled {
        if !is_tun_privilege_ready(state) {
            let _ = state.refresh_tun_service_snapshot_async(true).await;
        }
        if !is_tun_privilege_ready(state) {
            state.log_app_event(
                "warning",
                "虚拟网卡",
                if cfg!(target_os = "linux") {
                    "尝试开启虚拟网卡（TUN）但 Mihomo 内核尚未授予 cap_net_admin 权限，需执行 setcap 授权"
                } else if cfg!(target_os = "macos") {
                    "尝试开启虚拟网卡（TUN）但当前非管理员权限，请通过管理员终端启动应用或完成系统授权后再启用"
                } else {
                    "尝试开启虚拟网卡（TUN）但后台提权服务未就绪且当前非管理员权限，需安装一次性后台提权服务或临时以管理员身份重启"
                },
            );
            return Err(tun_needs_admin_error_message());
        }

        if !has_enabled_nodes(state)? {
            return Err("暂无可用节点，请先导入订阅".to_string());
        }

        if let Some(conflict) = check_third_party_tun_conflict_for_cfg(state, &old_cfg) {
            let msg = format_third_party_tun_conflict_message(&conflict);
            state.set_third_party_tun_conflict(Some(msg.clone()));
            state.log_app_event("warning", "虚拟网卡", &msg);
            crate::commands::emit_runtime_snapshot(app, state);
            return Err(msg);
        }

        let mut cfg = (*old_cfg).clone();
        cfg.tun.enabled = true;
        state
            .persist_non_preaccel_config(&cfg)
            .map_err(|e| format!("保存虚拟网卡配置失败：{e}"))?;

        if !state.adapter.has_live_controller().await {
            if let Err(err) = start_core_internal(app, state).await {
                let mut rollback = state.clone_config();
                rollback.tun.enabled = old_tun_enabled;
                let _ = state.persist_non_preaccel_config(&rollback);
                state.log_app_event(
                    "error",
                    "虚拟网卡",
                    &format!("开启虚拟网卡并启动核心失败，已回滚：{err}"),
                );
                sync_tray_and_window_side_effects(app, state, &rollback);
                return Err(format!("开启虚拟网卡并启动代理核心失败：{err}"));
            }
        } else {
            if is_effective_domestic_im_tun_bypass_enabled(&cfg) {
                prewarm_domestic_im_bypass_cache_if_needed(state, &cfg).await;
            }
            let reload_res = trigger_reload_if_running_impl(
                app,
                state,
                true,
                true,
                false,
                true,
                Some(&cfg),
            )
            .await;
            let failed_detail = match reload_res {
                Some(outcome) if outcome.rejected => Some(
                    outcome
                        .error
                        .as_deref()
                        .map(format_mihomo_error_for_user)
                        .unwrap_or_else(|| "虚拟网卡配置重载未通过，已保持原状态".to_string()),
                ),
                None => Some("代理核心未响应，无法启用虚拟网卡".to_string()),
                _ => {
                    if !state.adapter.has_live_controller().await {
                        Some("核心重启以启用虚拟网卡后意外退出，请检查权限或 Wintun 组件".to_string())
                    } else {
                        None
                    }
                }
            };
            if let Some(detail) = failed_detail {
                let mut rollback = state.clone_config();
                rollback.tun.enabled = old_tun_enabled;
                let _ = state.persist_non_preaccel_config(&rollback);
                state.log_app_event(
                    "error",
                    "虚拟网卡",
                    &format!("开启虚拟网卡失败，已回滚配置：{detail}"),
                );
                sync_tray_and_window_side_effects(app, state, &rollback);
                return Err(detail);
            }
        }

        let live_after_enable = state.adapter.status().await;
        state.update_cached_runtime(live_after_enable.clone());
        if live_after_enable.running && !live_after_enable.tun_active_in_core {
            // Live core explicitly failed to activate TUN: always roll `tun.enabled` back to
            // `false` (even when `old_tun_enabled` was previously `true`, e.g. after startup
            // conflict degradation) so the rollback reload never re-enables a broken TUN.
            let mut rollback = state.clone_config();
            rollback.tun.enabled = false;
            let _ = state.persist_non_preaccel_config(&rollback);
            let detail =
                format_tun_activation_failure_reason(live_after_enable.last_error.as_deref());
            state.set_tun_fallback_reason(Some(detail.clone()));
            state.set_app_error(detail.clone());
            state.log_app_event("error", "虚拟网卡", &detail);
            // Eliminate split-brain (config rolled back while a late Wintun interface still lingers):
            // stop core cleanly when system proxy is off, or explicitly disable TUN & reload live core
            // when system proxy remains enabled.
            if !rollback.system_proxy.enabled {
                let _ = stop_core_for_rollback_internal(app, state, true).await;
            } else if state.adapter.has_live_controller().await {
                let _ = state.adapter.disable_tun_gracefully().await;
                let _ = trigger_reload_if_running(app, state, true).await;
                if state.global_preaccel.status().mode == "suspended_for_tun" {
                    let _ = state.global_preaccel.clear_suspended_for_tun().await;
                }
            }
            // Restore fallback reason / app error in case stop_core_locked cleared them, and
            // re-read the committed config snapshot so tray/UI never receive stale state.
            state.set_tun_fallback_reason(Some(detail.clone()));
            state.set_app_error(detail.clone());
            let final_rollback = state.snapshot_config();
            crate::commands::emit_runtime_snapshot(app, state);
            sync_tray_and_window_side_effects(app, state, &final_rollback);
            let _ = app.emit(EVENT_CONFIG_UPDATED, UiAppConfigDto::from(&final_rollback));
            return Err(detail);
        }

        state.set_tun_fallback_reason(None);
        state.set_third_party_tun_conflict(None);
        let latest_cfg = state.snapshot_config();
        let now_core_running =
            live_after_enable.running || state.adapter.has_live_controller().await;
        let now_tun_active =
            is_live_tun_active(state, &latest_cfg, &live_after_enable, now_core_running);
        coordinate_global_preaccel_on_tun_transition(
            app,
            state,
            &latest_cfg,
            was_tun_active,
            now_tun_active,
            "虚拟网卡（TUN）",
        )
        .await;

        state.clear_power_off_takeover_memory();
        state.log_app_event(
            "info",
            "虚拟网卡",
            &format!(
                "已开启虚拟网卡（TUN 协议栈：{}）",
                latest_cfg.tun.stack_mode.as_str()
            ),
        );
        let latest_cfg = state.snapshot_config();
        sync_tray_and_window_side_effects(app, state, &latest_cfg);
        let _ = app.emit(EVENT_CONFIG_UPDATED, UiAppConfigDto::from(&latest_cfg));
        return Ok(true);
    }

    // Explicit manual TUN disable clears any pending power-off TUN recovery memory and fallback notices.
    state.clear_power_off_takeover_memory();
    state.set_tun_fallback_reason(None);
    state.set_third_party_tun_conflict(None);

    // Disabling TUN: gracefully release Wintun adapter & OS routes first (only if actually active), then save.
    if was_tun_active && state.adapter.has_live_controller().await {
        let _ = state.adapter.disable_tun_gracefully().await;
    }

    let mut cfg = state.clone_config();
    cfg.tun.enabled = false;
    state
        .persist_non_preaccel_config(&cfg)
        .map_err(|e| format!("保存虚拟网卡配置失败：{e}"))?;

    // Re-read latest config before deciding whether to stop the main core.
    let latest_before_stop = state.snapshot_config();
    if !latest_before_stop.system_proxy.enabled && !latest_before_stop.tun.enabled {
        let now_core_running =
            state.snapshot_runtime().running || state.adapter.has_live_controller().await;
        if now_core_running {
            stop_core_internal(app, state).await?;
            state.log_app_event(
                "info",
                "虚拟网卡",
                "已关闭虚拟网卡（TUN）并停止主代理核心（已释放监听端口与内存）",
            );
            return Ok(false);
        }
        coordinate_global_preaccel_on_tun_transition(
            app,
            state,
            &latest_before_stop,
            was_tun_active,
            false,
            "虚拟网卡（TUN）",
        )
        .await;
        state.log_app_event("info", "虚拟网卡", "已关闭虚拟网卡（TUN）");
        let latest_cfg = state.snapshot_config();
        sync_tray_and_window_side_effects(app, state, &latest_cfg);
        let _ = app.emit(EVENT_CONFIG_UPDATED, UiAppConfigDto::from(&latest_cfg));
        return Ok(false);
    }

    if was_tun_active {
        if let Some(outcome) = trigger_reload_if_running(app, state, true).await {
            if outcome.rejected {
                let detail = outcome
                    .error
                    .as_deref()
                    .map(format_mihomo_error_for_user)
                    .unwrap_or_else(|| "关闭虚拟网卡时重载核心失败".to_string());
                state.log_app_event("error", "虚拟网卡", &format!("关闭虚拟网卡重载失败：{detail}"));
                return Err(detail);
            }
        }
    }

    let latest_cfg = state.snapshot_config();
    let now_rt = state.snapshot_runtime();
    let now_core_running = now_rt.running || state.adapter.has_live_controller().await;
    let now_tun_active = is_live_tun_active(state, &latest_cfg, &now_rt, now_core_running);
    coordinate_global_preaccel_on_tun_transition(
        app,
        state,
        &latest_cfg,
        was_tun_active,
        now_tun_active,
        "虚拟网卡（TUN）",
    )
    .await;

    state.log_app_event("info", "虚拟网卡", "已关闭虚拟网卡（TUN）");
    let latest_cfg = state.snapshot_config();
    sync_tray_and_window_side_effects(app, state, &latest_cfg);
    let _ = app.emit(EVENT_CONFIG_UPDATED, UiAppConfigDto::from(&latest_cfg));
    Ok(false)
}


#[tauri::command]
pub async fn set_tun_enabled(
    app: AppHandle,
    state: State<'_, AppState>,
    enabled: bool,
) -> Result<bool, String> {
    set_tun_enabled_internal(&app, &state, enabled).await
}


#[tauri::command]
pub async fn relaunch_as_admin(
    app: AppHandle,
    state: State<'_, AppState>,
    enable_tun: Option<bool>,
) -> Result<bool, String> {
    let want_tun = enable_tun.unwrap_or(true);

    #[cfg(target_os = "linux")]
    {
        // On Linux, grant minimal `cap_net_admin,cap_net_bind_service` strictly to the Mihomo
        // binary via `pkexec setcap` instead of running the entire GUI process as root.
        let cfg = state.snapshot_config();
        let extra = state.extra_binary_candidates();
        let resolution = resolve_mihomo_binary(&cfg, &state.paths, &extra, false)
            .map_err(|e| format!("查找代理核心失败：{e}"))?;
        let binary_path = resolution.path.ok_or_else(|| {
            "未找到 Mihomo 代理核心文件，请先将内核放入 bin 目录或在设置中指定路径".to_string()
        })?;
        let bin_for_cap = binary_path.clone();
        let granted = tokio::task::spawn_blocking(move || {
            catcloud_core::platform::linux::grant_mihomo_tun_capability(&bin_for_cap)
        })
        .await
        .map_err(|e| format!("Linux TUN 授权任务异常中止：{e}"))?
        .map_err(|e| format!("为代理核心授予 Linux TUN 网络权限失败：{e}"))?;

        if !granted {
            state.log_app_event("warning", "提权", "用户取消了 Linux TUN 核心网络权限授权");
            return Ok(false);
        }

        state.log_app_event(
            "info",
            "提权",
            &format!(
                "已为代理核心授予 Linux TUN 网络权限（{}），桌面界面保持普通用户运行",
                binary_path.display()
            ),
        );

        if want_tun && has_enabled_nodes(&state).unwrap_or(false) {
            if let Err(err) = set_tun_enabled_internal(&app, &state, true).await {
                state.log_app_event(
                    "warning",
                    "虚拟网卡",
                    &format!("Linux 核心已获授权，但自动开启虚拟网卡失败：{err}"),
                );
                let latest_cfg = state.snapshot_config();
                sync_tray_and_window_side_effects(&app, &state, &latest_cfg);
                let _ = app.emit(EVENT_CONFIG_UPDATED, UiAppConfigDto::from(&latest_cfg));
                return Err(err);
            }
        }

        let latest_cfg = state.snapshot_config();
        sync_tray_and_window_side_effects(&app, &state, &latest_cfg);
        let _ = app.emit(EVENT_CONFIG_UPDATED, UiAppConfigDto::from(&latest_cfg));
        Ok(true)
    }

    #[cfg(target_os = "macos")]
    {
        let _ = (&app, &state, want_tun);
        Err(
            "macOS 暂不支持一键弹窗提权重启，请通过管理员终端启动猫猫云梯或在完成后续系统授权后启用虚拟网卡（TUN）"
                .to_string(),
        )
    }

    #[cfg(target_os = "windows")]
    {
        relaunch_self_with_elevation_flags(&app, &state, want_tun, false).await
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = (&app, &state, want_tun);
        Err("当前系统暂不支持一键管理员提权重启，请以具备网络管理权限的账户启动应用".to_string())
    }
}


#[tauri::command]
pub async fn get_tun_service_status(
    state: State<'_, AppState>,
) -> Result<TunServiceStatusDto, String> {
    let snap = state.refresh_tun_service_snapshot_async(true).await;
    Ok(TunServiceStatusDto::from(&snap))
}


#[tauri::command]
pub async fn install_tun_service(
    app: AppHandle,
    state: State<'_, AppState>,
    enable_tun: bool,
) -> Result<InstallTunServiceResultDto, String> {
    let Some(_op_guard) = AtomicBoolRefResetGuard::try_acquire(&state.tun_service_op_in_progress)
    else {
        return Err("后台提权服务操作正在进行中，请等待当前授权窗口完成后再试".to_string());
    };

    #[cfg(not(target_os = "windows"))]
    {
        let _ = (&app, enable_tun);
        Err("Windows 后台提权服务仅支持 Windows 平台".to_string())
    }

    #[cfg(target_os = "windows")]
    {
        // Probe current service status off-thread WITHOUT holding `config_transition_lock`
        // or `core_lifecycle_lock` so UI/runtime reads remain responsive while awaiting UAC.
        let prev_rt = state.snapshot_runtime();
        let prev_cfg = state.snapshot_config();
        let prev_core_running = prev_rt.running || state.adapter.has_live_controller().await;
        let had_service_core_running = prev_core_running && prev_rt.managed_by_service;
        let had_live_tun = is_live_tun_active(&state, &prev_cfg, &prev_rt, prev_core_running);

        let current_snap = state.refresh_tun_service_snapshot_async(true).await;
        let need_install_or_upgrade = current_snap.status != TunServiceStatus::Running
            || (cfg!(all(target_os = "windows", not(target_arch = "aarch64")))
                && !current_snap.supports_global_preaccel);
        if need_install_or_upgrade {
            let exe_dir = std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(std::path::Path::to_path_buf));
            let service_exe = if current_snap.status == TunServiceStatus::ServiceOutdated
                || !current_snap.supports_global_preaccel
            {
                resolve_bundled_helper_service_binary(exe_dir.as_deref())
            } else {
                resolve_bundled_helper_service_binary(exe_dir.as_deref())
                    .or_else(|| resolve_helper_service_binary(&state.paths, exe_dir.as_deref()))
            }
            .ok_or_else(|| {
                let msg = "未找到随包分发的后台提权服务程序（catcloud-service.exe），请改用「以管理员身份重启」或重新下载完整安装包".to_string();
                state.log_app_event("error", "后台服务", &msg);
                msg
            })?;

            let cfg_snap = state.snapshot_config();
            let extra_candidates = state.extra_binary_candidates();
            let mihomo_exe = resolve_mihomo_binary_with_exe_dir(
                &cfg_snap,
                &state.paths,
                exe_dir.as_deref(),
                &extra_candidates,
                false,
            )
            .map_err(|e| format!("查找代理核心失败：{e}"))?
            .path
            .ok_or_else(|| {
                let msg = "未找到 Mihomo 代理核心文件，请先将内核放入 bin 目录或在设置中指定路径"
                    .to_string();
                state.log_app_event("error", "后台服务", &msg);
                msg
            })?;

            let is_core_sync = current_snap.status == TunServiceStatus::CoreMismatch
                && current_snap.supports_global_preaccel;
            let svc_exe_for_uac = service_exe.clone();
            let mihomo_for_uac = mihomo_exe.clone();
            let uac_ok = tokio::task::spawn_blocking(move || {
                if is_core_sync {
                    sync_tun_service_core_elevated(&svc_exe_for_uac, &mihomo_for_uac)
                } else {
                    install_or_upgrade_tun_service_elevated(&svc_exe_for_uac, &mihomo_for_uac)
                }
            })
            .await
            .map_err(|e| format!("后台提权服务授权任务异常中止：{e}"))?
            .map_err(|e| {
                let action = if is_core_sync {
                    "同步后台服务核心"
                } else {
                    "安装或更新后台提权服务"
                };
                let msg = format!("{action}失败：{e}");
                state.log_app_event("error", "后台服务", &msg);
                msg
            })?;

            if !uac_ok {
                let final_snap = state.refresh_tun_service_snapshot_async(true).await;
                state.log_app_event("warning", "后台服务", "用户取消了后台提权服务 UAC 授权");
                let latest_cfg = state.snapshot_config();
                sync_tray_and_window_side_effects(&app, &state, &latest_cfg);
                let runtime = build_runtime_info_dto(&state)?;
                return Ok(InstallTunServiceResultDto {
                    installed: false,
                    cancelled: true,
                    tun_enabled: runtime.tun_enabled,
                    tun_error: None,
                    service_status: TunServiceStatusDto::from(&final_snap),
                    runtime,
                });
            }

            // Bounded <= 1.5s readiness wait until SCM + Named Pipe Ping confirm `Running`.
            let wait_deadline = Instant::now() + Duration::from_millis(1500);
            let mut verified_snap = state.refresh_tun_service_snapshot_async(true).await;
            while !verified_snap.is_ready() && Instant::now() < wait_deadline {
                tokio::time::sleep(Duration::from_millis(150)).await;
                verified_snap = state.refresh_tun_service_snapshot_async(true).await;
            }
            if !verified_snap.is_ready() {
                let detail = verified_snap
                    .detail
                    .clone()
                    .unwrap_or_else(|| verified_snap.status.as_wire_str().to_string());
                let msg = format!("后台提权服务已完成授权，但服务暂未进入就绪状态：{detail}");
                state.log_app_event("error", "后台服务", &msg);
                return Err(msg);
            }
        }

        // Persist `cfg.tun.service_mode = true` under short config lock, then release before
        // calling `set_tun_enabled_internal` (which acquires `config_transition_lock` itself).
        {
            let _cfg_guard = state.config_transition_lock.lock().await;
            let mut cfg = state.clone_config();
            if !cfg.tun.service_mode {
                cfg.tun.service_mode = true;
                state
                    .persist_non_preaccel_config(&cfg)
                    .map_err(|e| format!("保存后台提权服务模式配置失败：{e}"))?;
            }
        }

        let mut tun_error: Option<String> = None;
        if enable_tun {
            if let Err(err) = set_tun_enabled_internal(&app, &state, true).await {
                state.log_app_event(
                    "warning",
                    "虚拟网卡",
                    &format!("后台提权服务已就绪，但立即开启虚拟网卡失败：{err}"),
                );
                tun_error = Some(err);
            }
        } else if had_service_core_running && !state.adapter.has_live_controller().await {
            // Upgrading an older helper service stops its hosted core; restore it seamlessly
            // without requiring manual user intervention.
            let _cfg_guard = state.config_transition_lock.lock().await;
            if let Err(err) = start_core_internal(&app, &state).await {
                state.log_app_event(
                    "warning",
                    "后台服务",
                    &format!("后台提权服务升级后自动恢复主代理核心失败：{err}"),
                );
            } else {
                state.log_app_event(
                    "info",
                    "后台服务",
                    "后台提权服务升级完成，已自动无缝恢复主代理核心运行",
                );
            }
        } else if !had_live_tun {
            // When upgrading while main TUN is inactive and standalone domestic pre-acceleration is
            // wanted, immediately activate or hot-upgrade WinDivert via the upgraded service.
            let _cfg_guard = state.config_transition_lock.lock().await;
            let latest_cfg = state.snapshot_config();
            let latest_rt = state.snapshot_runtime();
            let core_running_now = latest_rt.running || state.adapter.has_live_controller().await;
            let tun_active_now = is_live_tun_active(&state, &latest_cfg, &latest_rt, core_running_now);
            let upgraded_snap = state.refresh_tun_service_snapshot_async(true).await;
            if !tun_active_now
                && upgraded_snap.can_host_global_preaccel()
                && latest_cfg.preaccel.wants_standalone_windivert()
            {
                if let Ok(relays) = load_enabled_preaccel_relays(&state) {
                    if !relays.is_empty() {
                        let cur_global = state.snapshot_global_preaccel();
                        if cur_global.running && !cur_global.is_windivert_active {
                            let excluded_pids = collect_excluded_pids_for_global_preaccel(&state);
                            match state
                                .global_preaccel
                                .upgrade_to_windivert_in_place(&latest_cfg, &relays, &excluded_pids)
                                .await
                            {
                                Ok(upgraded_gp) => {
                                    crate::commands::system_proxy::log_global_preaccel_verify_status(
                                        &state,
                                        "升级后台服务后原地激活独立底层提速",
                                        &upgraded_gp,
                                    );
                                }
                                Err(err) => {
                                    state.log_app_event(
                                        "warning",
                                        "国内提速",
                                        &format!("升级后台服务后原地激活底层提速失败：{err}"),
                                    );
                                }
                            }
                        } else if !cur_global.running {
                            if let Err(err) =
                                start_global_preaccel_engine(&state, &latest_cfg).await
                            {
                                state.log_app_event(
                                    "warning",
                                    "国内提速",
                                    &format!("升级后台服务后自动启动底层提速失败：{err}"),
                                );
                            }
                        }
                        maybe_spawn_auto_windivert_download(&app, &state, &latest_cfg);
                    }
                }
            }
        }

        if tun_error.is_none() {
            state.clear_app_error();
        }
        let final_snap = state.refresh_tun_service_snapshot_async(true).await;
        let live = state.adapter.status().await;
        state.update_cached_runtime(live);
        let latest_cfg = state.snapshot_config();
        sync_tray_and_window_side_effects(&app, &state, &latest_cfg);
        let _ = app.emit(EVENT_CONFIG_UPDATED, UiAppConfigDto::from(&latest_cfg));
        let runtime = build_runtime_info_dto(&state)?;
        let tun_enabled_now = runtime.tun_enabled;
        state.log_app_event(
            "info",
            "后台服务",
            &format!(
                "Windows 后台提权服务已就绪（版本：{}，虚拟网卡：{}）",
                final_snap.service_version.as_deref().unwrap_or("未知"),
                if tun_enabled_now { "已开启" } else { "未开启" }
            ),
        );

        Ok(InstallTunServiceResultDto {
            installed: true,
            cancelled: false,
            tun_enabled: tun_enabled_now,
            tun_error,
            service_status: TunServiceStatusDto::from(&final_snap),
            runtime,
        })
    }
}


#[tauri::command]
pub async fn uninstall_tun_service(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<UninstallTunServiceResultDto, String> {
    let Some(_op_guard) = AtomicBoolRefResetGuard::try_acquire(&state.tun_service_op_in_progress)
    else {
        return Err("后台提权服务操作正在进行中，请等待当前授权窗口完成后再试".to_string());
    };

    #[cfg(not(target_os = "windows"))]
    {
        let _ = &app;
        Err("Windows 后台提权服务仅支持 Windows 平台".to_string())
    }

    #[cfg(target_os = "windows")]
    {
        let current_snap = state.refresh_tun_service_snapshot_async(true).await;
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(std::path::Path::to_path_buf));
        let is_elevated = catcloud_core::platform::default_platform()
            .capabilities()
            .is_elevated;

        // If the service is already absent from SCM, normalize local config flags idempotently.
        let service_exe = if current_snap.status == TunServiceStatus::NotInstalled {
            None
        } else {
            Some(
                resolve_helper_service_binary(&state.paths, exe_dir.as_deref()).ok_or_else(
                    || {
                        let msg =
                            "未找到后台提权服务卸载程序（catcloud-service.exe），请检查安装目录或服务目录"
                                .to_string();
                        state.log_app_event("error", "后台服务", &msg);
                        msg
                    },
                )?,
            )
        };

        let service_managed_running_before = state.adapter.has_managed_service_process()
            || state.snapshot_runtime().managed_by_service;
        let system_proxy_enabled_before = state.snapshot_config().system_proxy.enabled;

        // Invoke UAC uninstall FIRST before touching running TUN/core or mutating `config.json`:
        // if the user clicks Cancel on UAC, active connectivity and config stay 100% untouched.
        // Once UAC is approved, `catcloud-service.exe --uninstall` gracefully stops the service
        // and its managed core to release all file locks.
        if let Some(svc_exe) = service_exe {
            let svc_exe_clone = svc_exe.clone();
            let uac_ok =
                tokio::task::spawn_blocking(move || uninstall_tun_service_elevated(&svc_exe_clone))
                    .await
                    .map_err(|e| format!("后台提权服务卸载任务异常中止：{e}"))?
                    .map_err(|e| {
                        let msg = format!("卸载后台提权服务失败：{e}");
                        state.log_app_event("error", "后台服务", &msg);
                        msg
                    })?;

            if !uac_ok {
                let final_snap = state.refresh_tun_service_snapshot_async(true).await;
                let live = state.adapter.status().await;
                state.update_cached_runtime(live);
                let latest_cfg = state.snapshot_config();
                sync_tray_and_window_side_effects(&app, &state, &latest_cfg);
                let _ = app.emit(EVENT_CONFIG_UPDATED, UiAppConfigDto::from(&latest_cfg));
                state.log_app_event("warning", "后台服务", "用户取消了后台提权服务卸载授权");
                let runtime = build_runtime_info_dto(&state)?;
                return Ok(UninstallTunServiceResultDto {
                    uninstalled: false,
                    cancelled: true,
                    service_status: TunServiceStatusDto::from(&final_snap),
                    runtime,
                });
            }

            let wait_deadline = Instant::now() + Duration::from_millis(1500);
            let mut verified_snap = state.refresh_tun_service_snapshot_async(true).await;
            while verified_snap.status != TunServiceStatus::NotInstalled
                && Instant::now() < wait_deadline
            {
                tokio::time::sleep(Duration::from_millis(150)).await;
                verified_snap = state.refresh_tun_service_snapshot_async(true).await;
            }
        }

        {
            let _cfg_guard = state.config_transition_lock.lock().await;
            let mut cfg = state.clone_config();
            let mut changed = false;
            if cfg.tun.service_mode {
                cfg.tun.service_mode = false;
                changed = true;
            }
            if !is_elevated && cfg.tun.enabled {
                cfg.tun.enabled = false;
                changed = true;
            }
            if changed {
                state
                    .persist_non_preaccel_config(&cfg)
                    .map_err(|e| format!("保存后台提权服务卸载状态失败：{e}"))?;
            }

            // Reconcile local core runtime after the service has been uninstalled:
            // clean stale runtime-controller metadata, and seamlessly resume a local unprivileged
            // core if system proxy was enabled so the user does not lose proxy connectivity.
            if service_managed_running_before || state.adapter.has_managed_service_process() {
                catcloud_core::core_adapter::remove_runtime_controller_meta(
                    &state.paths.runtime_dir,
                );
                // Hold `core_lifecycle_lock` continuously across stop + restart so the lock
                // contract of `start_core_locked` is upheld and concurrent reloads cannot race.
                let _lifecycle_guard = state.core_lifecycle_lock.lock().await;
                let _ = stop_core_locked(&app, &state, true, false).await;
                if system_proxy_enabled_before {
                    // Restore persisted `system_proxy.enabled = true` cleared by `stop_core_locked`
                    // so `start_core_locked` cleanly re-applies the OS system proxy.
                    let mut restored_cfg = state.clone_config();
                    restored_cfg.system_proxy.enabled = true;
                    let _ = state.persist_non_preaccel_config(&restored_cfg);
                    if let Err(err) = start_core_locked(&app, &state).await {
                        state.log_app_event(
                            "warning",
                            "后台服务",
                            &format!("卸载后台服务后恢复本地系统代理核心失败：{err}"),
                        );
                    }
                }
            }
        }

            state.clear_app_error();
        let final_snap = state.refresh_tun_service_snapshot_async(true).await;
        #[cfg(all(target_os = "windows", not(target_arch = "aarch64")))]
        if !catcloud_core::platform::default_platform()
            .capabilities()
            .is_elevated
            && state.global_preaccel.status().running
        {
            // Helper service was uninstalled while unprivileged GUI was hosting standalone
            // WinDivert through it: immediately stop & clear stale service cache so UI never
            // displays a false-green WinDivert badge.
            let _ = state.global_preaccel.stop().await;
        }
        let live = state.adapter.status().await;
        state.update_cached_runtime(live);
        let latest_cfg = state.snapshot_config();
        sync_tray_and_window_side_effects(&app, &state, &latest_cfg);
        let _ = app.emit(EVENT_CONFIG_UPDATED, UiAppConfigDto::from(&latest_cfg));
        state.log_app_event("info", "后台服务", "已卸载 Windows 后台提权服务并恢复普通用户模式");
        let runtime = build_runtime_info_dto(&state)?;

        Ok(UninstallTunServiceResultDto {
            uninstalled: true,
            cancelled: false,
            service_status: TunServiceStatusDto::from(&final_snap),
            runtime,
        })
    }
}


#[tauri::command]
pub fn dismiss_app_error(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<CoreRuntimeInfoDto, String> {
    state.clear_app_error();
    super::emit_runtime_snapshot(&app, &state);
    build_runtime_info_dto(&state)
}


#[tauri::command]
pub fn launch_uwp_loopback() -> Result<serde_json::Value, String> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let output = std::process::Command::new("CheckNetIsolation.exe")
            .args(["LoopbackExempt", "-s"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| e.to_string())?;
        let text = String::from_utf8_lossy(&output.stdout).to_string();
        let exempt_count = text.lines().filter(|l| l.contains("Name:")).count();
        Ok(serde_json::json!({
            "supported": true,
            "launched": output.status.success(),
            "exempt_count": exempt_count,
            "message": format!("已检查 Windows 应用本地回环放行状态（当前已放行 {exempt_count} 项）")
        }))
    }
    #[cfg(not(target_os = "windows"))]
    {
        Ok(serde_json::json!({
            "supported": false,
            "launched": false,
            "message": "应用本地回环放行仅支持 Windows 系统"
        }))
    }
}


#[tauri::command]
pub async fn hot_swap_core(
    app: AppHandle,
    state: State<'_, AppState>,
    binary_path: String,
) -> Result<serde_json::Value, String> {
    let trimmed = binary_path.trim();
    let candidate = PathBuf::from(trimmed);
    if !candidate.is_file() {
        return Err(format!("所选内核文件不存在：{trimmed}"));
    }
    let sha256 = compute_file_sha256(&candidate).map_err(|e| e.to_string())?;
    let _cfg_guard = state.config_transition_lock.lock().await;
    let old_cfg = state.snapshot_config();
    let was_sys_proxy_enabled = old_cfg.system_proxy.enabled;
    let mut cfg = (*old_cfg).clone();
    cfg.core_runtime.custom_binary_path = Some(candidate.display().to_string());
    state
        .persist_non_preaccel_config(&cfg)
        .map_err(|e| e.to_string())?;

    // Force-refresh Windows helper service snapshot immediately so a stale service-side
    // `mihomo.exe` reports `core_mismatch` before restarting the core (preventing a
    // downgraded TUN failure from collaterally clearing an active OS system proxy).
    let svc_snap = state.refresh_tun_service_snapshot_async(true).await;

    let version = if state.adapter.has_live_controller().await {
        let _lifecycle_guard = state.core_lifecycle_lock.lock().await;
        stop_core_for_restart_locked(&state).await?;
        match start_core_locked(&app, &state).await {
            Ok(rt) => rt.core_version,
            Err(err) => {
                // Roll back `custom_binary_path` and attempt to recover the prior core so
                // an active OS system proxy is preserved rather than collaterally disabled.
                let _ = state.persist_non_preaccel_config(&old_cfg);
                let _ = state.refresh_tun_service_snapshot_async(true).await;
                if let Err(recover_err) = start_core_locked(&app, &state).await {
                    let mut fallback_cfg = (*old_cfg).clone();
                    let clear_tun = effective_tun_enabled(&state, &fallback_cfg);
                    if fallback_cfg.system_proxy.enabled || clear_tun {
                        fallback_cfg.system_proxy.enabled = false;
                        if clear_tun {
                            fallback_cfg.tun.enabled = false;
                        }
                        if state.persist_non_preaccel_config(&fallback_cfg).is_err()
                            && let Ok(mut guard) = state.config.write()
                        {
                            let mut next_mem = (**guard).clone();
                            next_mem.system_proxy.enabled = false;
                            if clear_tun {
                                next_mem.tun.enabled = false;
                            }
                            *guard = Arc::new(next_mem);
                        }
                        let _ =
                            clear_system_proxy_if_owned_with_hint(&state, was_sys_proxy_enabled);
                    }
                    if state.global_preaccel.status().mode == "suspended_for_tun" {
                        let _ = state.global_preaccel.clear_suspended_for_tun().await;
                    }
                    let latest_cfg = state.snapshot_config();
                    sync_tray_and_window_side_effects(&app, &state, &latest_cfg);
                    let _ = app.emit(
                        EVENT_CONFIG_UPDATED,
                        UiAppConfigDto::from(latest_cfg.as_ref()),
                    );
                    state.log_app_event(
                        "error",
                        "核心",
                        &format!(
                            "切换代理核心失败（{err}），回滚旧内核也未成功（{recover_err}），已自动复位代理开关以保护网络"
                        ),
                    );
                } else {
                    sync_tray_and_window_side_effects(&app, &state, &old_cfg);
                    let _ = app.emit(EVENT_CONFIG_UPDATED, UiAppConfigDto::from(&old_cfg));
                    state.log_app_event(
                        "warning",
                        "核心",
                        &format!("切换新代理核心失败，已自动回滚至原内核并保留系统代理：{err}"),
                    );
                }
                return Err(err);
            }
        }
    } else {
        let latest = state.snapshot_config();
        sync_tray_and_window_side_effects(&app, &state, &latest);
        "已配置".to_string()
    };

    if svc_snap.status.as_wire_str() == "core_mismatch" {
        state.log_app_event(
            "warning",
            "后台服务",
            "已切换代理核心文件，后台提权服务托管的旧内核待同步（core_mismatch）；请在设置中一键同步服务内核以恢复免提权虚拟网卡",
        );
    }
    let latest_cfg = state.snapshot_config();
    let _ = app.emit(EVENT_CONFIG_UPDATED, UiAppConfigDto::from(&latest_cfg));
    Ok(serde_json::json!({
        "ok": true,
        "version": version,
        "sha256": sha256,
        "binary_path": candidate.display().to_string(),
        "tun_service_status": svc_snap.status.as_wire_str(),
        "message": "代理核心文件已更新"
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use catcloud_core::models::{ChainDialerTarget, MultiGroup, ProxyNode};

    #[test]
    fn startup_primary_group_skips_single_mode_and_excludes_chain_only_and_independent() {
        let front = MultiGroup {
            id: "g-front".into(),
            name: "香港前置".into(),
            independent_routing: false,
            ..Default::default()
        };
        let bolivia = MultiGroup {
            id: "grp-bolivia".into(),
            name: "玻利维亚独立组".into(),
            independent_routing: true,
            ..Default::default()
        };
        let main_biz = MultiGroup {
            id: "g-main".into(),
            name: "主力路线".into(),
            independent_routing: false,
            ..Default::default()
        };
        let landing = ProxyNode {
            id: "n-landing".into(),
            name: "落地节点".into(),
            enabled: true,
            chain_dialer: Some(ChainDialerTarget::Group {
                group_id: "g-front".into(),
            }),
            ..Default::default()
        };
        let groups = vec![front, bolivia, main_biz];
        let nodes = vec![landing];

        // Single mode MUST NOT select any primary_gid.
        let mut single_cfg = AppConfig::default();
        single_cfg.route_mode = RouteTargetMode::Single;
        single_cfg.active_group_id = Some("g-main".into());
        assert_eq!(resolve_startup_primary_group_id(&single_cfg, &groups, &nodes), None);

        // Group mode with missing active_group_id skips chain_only front AND independent_routing group.
        let mut group_cfg = AppConfig::default();
        group_cfg.route_mode = RouteTargetMode::Group;
        group_cfg.active_group_id = None;
        assert_eq!(
            resolve_startup_primary_group_id(&group_cfg, &groups, &nodes).as_deref(),
            Some("g-main")
        );

        // Passive failover provenance helper preserves AutoFailover on existing origin or gate/health escape.
        assert!(is_startup_passive_failover_switch(true, false, None));
        assert!(is_startup_passive_failover_switch(
            false,
            true,
            Some("当前节点未满足本组硬性门禁条件，已自动切换至达标最优节点")
        ));
        assert!(is_startup_passive_failover_switch(
            false,
            true,
            Some("当前节点测速未通过，已自动切换至组内最优健康节点")
        ));
        assert!(!is_startup_passive_failover_switch(
            false,
            false,
            Some("原节点已不在本组或已停用，已自动切换至最优候选节点")
        ));
    }

    fn make_reload_outcome(applied: bool, rejected: bool, level: ReloadLevel, error: Option<&str>) -> ReloadOutcome {
        ReloadOutcome {
            applied,
            level,
            skipped_unchanged: false,
            rejected,
            config_hash: Some("hash-test".to_string()),
            replayed_groups: 1,
            shifted_ports: Vec::new(),
            warnings: Vec::new(),
            error: error.map(str::to_string),
            applied_at: "2026-12-24T12:00:00Z".to_string(),
        }
    }

    #[tokio::test]
    async fn p1_07_tun_rotation_reload_commits_rotated_device_name_once_and_handles_persist_failure_and_reject() {
        // 1. Windows TUN device-name rotation succeeds:
        //    initial disk/candidate = "CatCloud", retry succeeds with "CatCloud2".
        //    Disk, memory, single broadcast event, tray sync, and outcome MUST all reflect "CatCloud2".
        let mut prev_mem_cfg = AppConfig::default();
        prev_mem_cfg.tun.enabled = false;
        prev_mem_cfg.tun.device_name = "CatCloud".to_string();
        let prev_cfg_arc = Arc::new(prev_mem_cfg);

        let mut initial_disk_cfg = AppConfig::default();
        initial_disk_cfg.tun.enabled = true;
        initial_disk_cfg.tun.device_name = "CatCloud".to_string();

        let disk_slot = std::sync::Mutex::new(initial_disk_cfg.clone());
        let initial_outcome = make_reload_outcome(true, false, ReloadLevel::L3CoreRestart, None);
        let initial_status = CoreRuntimeStatus {
            running: true,
            tun_active_in_core: false,
            last_error: Some("TUN activation timed out".to_string()),
            ..Default::default()
        };

        let rotated = execute_tun_rotation_retry_step(
            initial_outcome,
            initial_status,
            &initial_disk_cfg,
            "CatCloud2",
            |cfg| {
                *disk_slot.lock().unwrap() = cfg.clone();
                Ok(cfg.clone())
            },
            |dev_name| {
                let mut guard = disk_slot.lock().unwrap();
                guard.tun.device_name = dev_name.to_string();
                Ok(guard.clone())
            },
            || async {
                (
                    make_reload_outcome(true, false, ReloadLevel::L3CoreRestart, None),
                    CoreRuntimeStatus {
                        running: true,
                        tun_active_in_core: true,
                        ..Default::default()
                    },
                )
            },
        )
        .await;

        assert_eq!(disk_slot.lock().unwrap().tun.device_name, "CatCloud2");
        assert_eq!(rotated.effective_cfg.tun.device_name, "CatCloud2");
        assert_eq!(rotated.rotated_tun_device_name.as_deref(), Some("CatCloud2"));
        assert!(!rotated.rotated_persist_failed);

        let mut memory_cfg = Arc::clone(&prev_cfg_arc);
        let mut config_gen = 10u64;
        let mut emitted_device_names: Vec<String> = Vec::new();
        let mut tray_device_names: Vec<String> = Vec::new();
        let mut reconciled = false;

        let final_outcome = finalize_reload_core_config_transition(
            &prev_cfg_arc,
            ReloadWithEffectiveConfig {
                outcome: rotated.outcome,
                effective_cfg: rotated.effective_cfg,
                config_generation: config_gen,
                rotated_tun_device_name: rotated.rotated_tun_device_name,
                rotated_persist_failed: rotated.rotated_persist_failed,
            },
            |next| memory_cfg = next,
            || {
                config_gen += 1;
                config_gen
            },
            || reconciled = true,
            |cfg| emitted_device_names.push(cfg.tun.device_name.clone()),
            |cfg| tray_device_names.push(cfg.tun.device_name.clone()),
        );

        assert!(final_outcome.applied && !final_outcome.rejected);
        assert_eq!(memory_cfg.tun.device_name, "CatCloud2");
        assert_eq!(disk_slot.lock().unwrap().tun.device_name, "CatCloud2");
        assert_eq!(emitted_device_names, vec!["CatCloud2".to_string()]);
        assert_eq!(tray_device_names, vec!["CatCloud2".to_string()]);
        assert_eq!(config_gen, 11);
        assert!(reconciled);

        // 2. Secondary persistence failure after live rotation succeeded:
        //    live core already activated "CatCloud2" and pre-retry write succeeded, so memory &
        //    single emitted event MUST still reflect "CatCloud2" (never revert to stale "CatCloud")
        //    while surfacing `rotated_persist_failed == true`.
        let disk_slot_fail = std::sync::Mutex::new(initial_disk_cfg.clone());
        let rotated_persist_err = execute_tun_rotation_retry_step(
            make_reload_outcome(true, false, ReloadLevel::L3CoreRestart, None),
            CoreRuntimeStatus {
                running: true,
                tun_active_in_core: false,
                last_error: Some("TUN activation timed out".to_string()),
                ..Default::default()
            },
            &initial_disk_cfg,
            "CatCloud2",
            |cfg| {
                *disk_slot_fail.lock().unwrap() = cfg.clone();
                Ok(cfg.clone())
            },
            |_dev_name| Err("simulated config.json write lock error".to_string()),
            || async {
                (
                    make_reload_outcome(true, false, ReloadLevel::L3CoreRestart, None),
                    CoreRuntimeStatus {
                        running: true,
                        tun_active_in_core: true,
                        ..Default::default()
                    },
                )
            },
        )
        .await;
        assert!(rotated_persist_err.rotated_persist_failed);
        assert_eq!(rotated_persist_err.effective_cfg.tun.device_name, "CatCloud2");
        assert_eq!(disk_slot_fail.lock().unwrap().tun.device_name, "CatCloud2");

        let mut mem_after_persist_err = Arc::clone(&prev_cfg_arc);
        let mut emitted_after_persist_err: Vec<String> = Vec::new();
        let outcome_persist_err = finalize_reload_core_config_transition(
            &prev_cfg_arc,
            ReloadWithEffectiveConfig {
                outcome: rotated_persist_err.outcome,
                effective_cfg: rotated_persist_err.effective_cfg,
                config_generation: 20,
                rotated_tun_device_name: rotated_persist_err.rotated_tun_device_name,
                rotated_persist_failed: rotated_persist_err.rotated_persist_failed,
            },
            |next| mem_after_persist_err = next,
            || 21,
            || {},
            |cfg| emitted_after_persist_err.push(cfg.tun.device_name.clone()),
            |_| {},
        );
        assert!(outcome_persist_err.applied && !outcome_persist_err.rejected);
        assert_eq!(mem_after_persist_err.tun.device_name, "CatCloud2");
        assert_eq!(emitted_after_persist_err, vec!["CatCloud2".to_string()]);

        // 3. Normal rejected reload path:
        //    memory MUST roll back strictly to `prev_cfg`, zero `EVENT_CONFIG_UPDATED` events are
        //    emitted, tray syncs with `prev_cfg`, and outcome preserves `rejected == true`.
        let mut candidate_cfg = initial_disk_cfg.clone();
        candidate_cfg.tun.device_name = "CatCloud3".to_string();
        let mut mem_rejected = Arc::new(candidate_cfg.clone());
        let mut emitted_rejected: Vec<String> = Vec::new();
        let mut tray_rejected: Vec<String> = Vec::new();
        let mut bumped_rejected = false;
        let mut reconciled_rejected = false;

        let rej_outcome = finalize_reload_core_config_transition(
            &prev_cfg_arc,
            ReloadWithEffectiveConfig {
                outcome: make_reload_outcome(
                    false,
                    true,
                    ReloadLevel::L2HotReload,
                    Some("invalid proxy syntax"),
                ),
                effective_cfg: candidate_cfg,
                config_generation: 30,
                rotated_tun_device_name: None,
                rotated_persist_failed: false,
            },
            |next| mem_rejected = next,
            || {
                bumped_rejected = true;
                31
            },
            || reconciled_rejected = true,
            |cfg| emitted_rejected.push(cfg.tun.device_name.clone()),
            |cfg| tray_rejected.push(cfg.tun.device_name.clone()),
        );

        assert!(rej_outcome.rejected && !rej_outcome.applied);
        assert!(rej_outcome.error.is_some());
        assert_eq!(mem_rejected.tun.device_name, "CatCloud");
        assert!(!mem_rejected.tun.enabled);
        assert!(emitted_rejected.is_empty());
        assert_eq!(tray_rejected, vec!["CatCloud".to_string()]);
        assert!(!bumped_rejected);
        assert!(!reconciled_rejected);
    }
}

