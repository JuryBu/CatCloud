use std::collections::HashMap;
use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;
use std::time::Instant;
use catcloud_core::core_adapter::binary_resolver::resolve_mihomo_binary;
use catcloud_core::models::MultiGroup;
use catcloud_core::models::PreAccelRelay;
use catcloud_core::models::ProbeDefinition;
use catcloud_core::models::ProxyNode;
use catcloud_core::models::RouteTargetMode;
use catcloud_core::models::is_info_proxy_node;
use catcloud_core::models::is_ipv6_only_node;
use catcloud_core::models::pick_smart_default_node_id;
use catcloud_core::preaccel::campus::CampusPortalState;
use catcloud_core::preaccel::campus::probe_campus_portal_with_fallback;
use catcloud_core::preaccel::generator::{
    RELAY_HIGH_LATENCY_DEGRADED_MS, RelayBatchSpeedObservation,
    evaluate_relay_batch_reference_health, is_likely_upstream_http_status_error,
    is_relay_observation_individually_dead,
};
use catcloud_core::probe::DEFAULT_READY_TIMEOUT;
use catcloud_core::probe::IsolatedProbeCore;
use catcloud_core::probe::RelayDualSpeedPorts;
use catcloud_core::probe::ThroughputProbeConfig;
use catcloud_core::probe::build_isolated_http_client;
use catcloud_core::probe::run_download_probe_with_config;
use catcloud_core::probe::run_latency_probe;
use catcloud_core::probe::run_upload_probe_with_config;
use catcloud_core::storage::{RELAY_FAILED_SPEED_SENTINEL_MBPS, is_relay_failed_speed_sentinel};
use chrono::Utc;
use serde::Deserialize;
use serde::Serialize;
use tauri::AppHandle;
use tauri::State;

pub(crate) use catcloud_core::preaccel::relay_probe::measure_relay_real_rtt_ms;
#[cfg_attr(not(test), allow(unused_imports))]
pub(in crate::commands) use catcloud_core::preaccel::relay_probe::{
    format_tcp_host_port, relay_allows_plain_fallback, relay_is_udp_quic_protocol,
    relay_uses_tls_probe, resolve_relay_probe_sni_or_host, select_stable_relay_rtt_ms,
};

use crate::commands::core_lifecycle::trigger_reload_if_running;
use crate::commands::preaccel::ctrl::{
    RelayBatchFailoverContext, maybe_auto_failover_degraded_preaccel_relay,
    maybe_auto_failover_degraded_preaccel_relay_with_batch,
};
use crate::commands::state::AppState;
use crate::commands::strategy_rank::resolve_valid_group_active_node;
use crate::commands::tray_runtime::ProbeRunningGuard;
use crate::commands::tray_runtime::emit_relays_updated;
use crate::commands::tray_runtime::format_mihomo_error_for_user;
use crate::commands::tray_runtime::sync_tray_and_window_side_effects;
use crate::pool_maintenance::{
    RELAY_DEGRADED_SPEED_THRESHOLD_MBPS, RELAY_DOWN_COLLAPSE_IMMEDIATE_MBPS,
};

#[tauri::command]
pub async fn test_preaccel_relays(
    app: AppHandle,
    state: State<'_, AppState>,
    relay_ids: Option<Vec<String>>,
) -> Result<serde_json::Value, String> {
    const MAX_RELAY_PROBE_CONCURRENCY: usize = 6;

    let relays_with_meta: Vec<(
        PreAccelRelay,
        catcloud_core::storage::PreAccelRelayDialIdentity,
        (u64, u64),
    )> = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        let all = db.list_preaccel_relays(false).map_err(|e| e.to_string())?;
        let filtered: Vec<PreAccelRelay> = if let Some(ids) = relay_ids {
            all.into_iter().filter(|r| ids.contains(&r.id)).collect()
        } else {
            all
        };
        filtered
            .into_iter()
            .map(|r| {
                let ident = catcloud_core::storage::PreAccelRelayDialIdentity::from_relay(&r);
                let row_ver = state.snapshot_relay_health_row_version(&r.id);
                (r, ident, row_ver)
            })
            .collect()
    };

    let total_count = relays_with_meta.len();
    let semaphore = Arc::new(tokio::sync::Semaphore::new(MAX_RELAY_PROBE_CONCURRENCY));
    let mut join_set = tokio::task::JoinSet::new();

    for (idx, (relay, ident, row_ver)) in relays_with_meta.into_iter().enumerate() {
        let sem = Arc::clone(&semaphore);
        join_set.spawn(async move {
            let _permit = sem.acquire_owned().await.ok();
            let probe_res = measure_relay_real_rtt_ms(&relay).await;
            (idx, relay, ident, row_ver, probe_res)
        });
    }

    let mut ordered_outcomes: Vec<(
        usize,
        PreAccelRelay,
        catcloud_core::storage::PreAccelRelayDialIdentity,
        (u64, u64),
        Result<f64, String>,
    )> = Vec::with_capacity(total_count);
    while let Some(joined) = join_set.join_next().await {
        if let Ok(item) = joined {
            ordered_outcomes.push(item);
        }
    }
    ordered_outcomes.sort_by_key(|(idx, _, _, _, _)| *idx);

    let mut results = Vec::with_capacity(total_count);
    let mut ok_count = 0usize;
    let mut ok_updates: Vec<(
        String,
        catcloud_core::storage::PreAccelRelayDialIdentity,
        (u64, u64),
        f64,
    )> = Vec::new();
    let mut failed_updates: Vec<(
        String,
        catcloud_core::storage::PreAccelRelayDialIdentity,
        (u64, u64),
    )> = Vec::new();
    for (_idx, relay, ident, row_ver, probe_res) in ordered_outcomes {
        match probe_res {
            Ok(ms) if ms.is_finite() && ms > 0.0 => {
                ok_count += 1;
                let rounded = ((ms * 10.0).round() / 10.0).max(0.1);
                ok_updates.push((relay.id.clone(), ident, row_ver, rounded));
                results.push(serde_json::json!({
                    "relay_id": relay.id,
                    "ok": true,
                    "latency_ms": rounded,
                    "error": null
                }));
            }
            Ok(_) => {
                failed_updates.push((relay.id.clone(), ident, row_ver));
                results.push(serde_json::json!({
                    "relay_id": relay.id,
                    "ok": false,
                    "latency_ms": null,
                    "error": "未测得有效的端到端延迟"
                }));
            }
            Err(err) => {
                failed_updates.push((relay.id.clone(), ident, row_ver));
                results.push(serde_json::json!({
                    "relay_id": relay.id,
                    "ok": false,
                    "latency_ms": null,
                    "error": err
                }));
            }
        }
    }
    let mut any_probe_committed = false;
    if !ok_updates.is_empty() || !failed_updates.is_empty() {
        let mut committed_failed: Vec<(String, String)> = Vec::new();
        if let Ok(db) = state.storage.lock() {
            for (relay_id, ident, exp_row_ver, rounded) in &ok_updates {
                if state.snapshot_relay_health_row_version(relay_id) != *exp_row_ver {
                    continue;
                }
                if let Ok((true, cleared_sentinel)) = db
                    .update_preaccel_probe_rtt_recovered_if_endpoint_matches(
                        relay_id, ident, *rounded,
                    )
                {
                    any_probe_committed = true;
                    if cleared_sentinel {
                        state.reset_relay_low_down_streak(relay_id);
                    }
                    // Only advance throughput row version when a failed `0.0` sentinel was
                    // actually cleared, avoiding spurious throughput conflicts on healthy RTT runs.
                    state.bump_relay_health_row_version(relay_id, cleared_sentinel, true);
                }
            }
            for (relay_id, ident, exp_row_ver) in &failed_updates {
                if state.snapshot_relay_health_row_version(relay_id) != *exp_row_ver {
                    continue;
                }
                if matches!(
                    db.mark_preaccel_relay_probe_failed_if_dial_identity_matches(
                        relay_id, ident, None,
                    ),
                    Ok(true)
                ) {
                    any_probe_committed = true;
                    committed_failed.push((relay_id.clone(), ident.fingerprint()));
                    state.reset_relay_low_down_streak(relay_id);
                    // `None` clears `last_probe_ms = NULL`, touching BOTH throughput and RTT axes.
                    state.bump_relay_health_row_version(relay_id, true, true);
                }
            }
        }
        for (relay_id, fp) in committed_failed {
            state.remove_relay_from_batch_soft_hold_if_endpoint_matches(&relay_id, &fp);
        }
        if any_probe_committed {
            emit_relays_updated(&app);
        }
    }
    state.log_app_event(
        if ok_count == total_count { "info" } else { "warning" },
        "国内提速",
        &format!("国内中转真实 RTT 测速完成：可用 {ok_count}/{total_count}"),
    );
    if any_probe_committed {
        let _ = maybe_auto_failover_degraded_preaccel_relay(&app, &state, "延迟测速").await;
    }
    Ok(serde_json::Value::Array(results))
}


#[derive(Debug, Clone, Serialize, Deserialize)]
pub(in crate::commands) struct PreAccelSideSpeedDto {
    pub(in crate::commands) ok: bool,
    pub(in crate::commands) latency_ms: Option<f64>,
    pub(in crate::commands) up_mbps: Option<f64>,
    pub(in crate::commands) down_mbps: Option<f64>,
    pub(in crate::commands) error: Option<String>,
}


pub(crate) fn is_info_placeholder_node(node: &ProxyNode) -> bool {
    if is_info_proxy_node(node) {
        return true;
    }
    const HINTS: &[&str] = &[
        "剩余流量",
        "剩餘流量",
        "过期时间",
        "過期時間",
        "到期",
        "套餐",
        "官网",
        "官網",
        "重置",
        "距离下次",
        "更新订阅",
    ];
    HINTS.iter().any(|h| node.name.contains(h))
}


fn is_preferred_comparison_region(region_code: &str) -> bool {
    matches!(
        region_code.trim().to_ascii_uppercase().as_str(),
        "TW" | "HK" | "SG" | "JP" | "US" | "KR"
    )
}


pub(crate) fn is_obscure_high_multiplier_node(node: &ProxyNode) -> bool {
    node.multiplier.is_finite()
        && node.multiplier >= 3.0 - 1e-9
        && !is_preferred_comparison_region(&node.region_code)
}


fn resolve_homepage_node<'a>(
    groups: &'a [MultiGroup],
    nodes: &'a [ProxyNode],
    route_mode: RouteTargetMode,
    active_single_node_id: Option<&str>,
    active_group_id: Option<&str>,
) -> Option<&'a ProxyNode> {
    if route_mode == RouteTargetMode::Single {
        if let Some(node) = active_single_node_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|nid| nodes.iter().find(|n| n.id == nid))
        {
            return Some(node);
        }
    }

    let stored_chain_only =
        catcloud_core::storage::Storage::chain_only_group_ids(groups, nodes, None);
    let primary_group = if route_mode == RouteTargetMode::Group {
        active_group_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|gid| {
                groups.iter().find(|g| {
                    g.id == gid && (g.independent_routing || !stored_chain_only.contains(&g.id))
                })
            })
    } else {
        None
    };

    match primary_group {
        Some(g) => resolve_valid_group_active_node(g, nodes),
        None => pick_smart_default_node_id(nodes, None)
            .and_then(|id| nodes.iter().find(|n| n.id == id))
            .or_else(|| nodes.iter().find(|n| n.enabled))
            .or_else(|| nodes.first()),
    }
}


fn pick_smart_from_refs<'a>(candidates: &[&'a ProxyNode]) -> Option<&'a ProxyNode> {
    if candidates.is_empty() {
        return None;
    }
    let owned: Vec<ProxyNode> = candidates.iter().map(|n| (*n).clone()).collect();
    pick_smart_default_node_id(&owned, None)
        .and_then(|best_id| candidates.iter().copied().find(|n| n.id == best_id))
}


pub(crate) fn select_comparison_overseas_node(
    groups: &[MultiGroup],
    nodes: &[ProxyNode],
    route_mode: RouteTargetMode,
    active_single_node_id: Option<&str>,
    active_group_id: Option<&str>,
    requested_node_id: Option<&str>,
    relay_supports_ipv6: bool,
) -> Result<(ProxyNode, Option<String>), String> {
    if let Some(nid) = requested_node_id.map(str::trim).filter(|s| !s.is_empty()) {
        let node = nodes
            .iter()
            .find(|n| n.id == nid)
            .cloned()
            .ok_or_else(|| "未找到指定的海外节点，请刷新节点列表后重试".to_string())?;
        if node.is_udp_only_transport() {
            return Err(
                "所选海外节点为纯 UDP 协议（Hysteria2/TUIC/WireGuard），暂不支持走国内 TCP 中转对比，请改选 VLESS/Trojan/SS/VMess 节点"
                    .to_string(),
            );
        }
        if node.has_effective_chain_dialer() {
            return Err(
                "所选节点已配置链式前置接力，不能作为国内中转端到端对比测速的直接参考节点，请改选未绑前置的海外节点"
                    .to_string(),
            );
        }
        return Ok((node, None));
    }

    let is_ipv6_incompatible = |n: &ProxyNode| -> bool {
        !relay_supports_ipv6 && is_ipv6_only_node(n)
    };

    let homepage_node = resolve_homepage_node(
        groups,
        nodes,
        route_mode,
        active_single_node_id,
        active_group_id,
    );

    if let Some(home) = homepage_node {
        if home.enabled
            && !home.has_effective_chain_dialer()
            && !home.is_udp_only_transport()
            && !is_info_placeholder_node(home)
            && !is_obscure_high_multiplier_node(home)
            && !is_ipv6_incompatible(home)
        {
            return Ok((home.clone(), None));
        }
    }

    let mut seen = std::collections::HashSet::new();
    let mut ordered: Vec<&ProxyNode> = Vec::with_capacity(nodes.len());

    let stored_chain_only =
        catcloud_core::storage::Storage::chain_only_group_ids(groups, nodes, None);
    let primary_group = if route_mode == RouteTargetMode::Group {
        active_group_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|gid| {
                groups.iter().find(|g| {
                    g.id == gid && (g.independent_routing || !stored_chain_only.contains(&g.id))
                })
            })
    } else {
        None
    };

    if let Some(group) = primary_group {
        if let Some(ref aid) = group.active_node_id {
            let in_group = group.member_node_ids.is_empty()
                || group.member_node_ids.iter().any(|m| m == aid);
            if in_group {
                if let Some(n) = nodes.iter().find(|n| &n.id == aid) {
                    if seen.insert(n.id.as_str()) {
                        ordered.push(n);
                    }
                }
            }
        }
        for mid in &group.member_node_ids {
            if let Some(n) = nodes.iter().find(|n| &n.id == mid) {
                if seen.insert(n.id.as_str()) {
                    ordered.push(n);
                }
            }
        }
    }
    for n in nodes {
        if seen.insert(n.id.as_str()) {
            ordered.push(n);
        }
    }

    let tcp_enabled: Vec<&ProxyNode> = ordered
        .into_iter()
        .filter(|n| {
            n.enabled
                && !n.has_effective_chain_dialer()
                && !n.is_udp_only_transport()
                && !is_ipv6_incompatible(n)
        })
        .collect();

    let is_auto_direct_skipped = |n: &ProxyNode| -> bool {
        if n.preaccel_override == Some(true) {
            return false;
        }
        if n.is_443_native {
            n.entry_is_cn == Some(true) || n.entry_direct_verified
        } else {
            n.entry_direct_verified
        }
    };

    let preferred_non443_overseas: Vec<&ProxyNode> = tcp_enabled
        .iter()
        .copied()
        .filter(|n| {
            !n.is_443_native
                && !is_auto_direct_skipped(n)
                && !is_info_placeholder_node(n)
                && !is_obscure_high_multiplier_node(n)
        })
        .collect();
    let preferred_non443: Vec<&ProxyNode> = tcp_enabled
        .iter()
        .copied()
        .filter(|n| {
            !n.is_443_native
                && !is_info_placeholder_node(n)
                && !is_obscure_high_multiplier_node(n)
        })
        .collect();
    let preferred_any_tcp_overseas: Vec<&ProxyNode> = tcp_enabled
        .iter()
        .copied()
        .filter(|n| {
            !is_auto_direct_skipped(n)
                && !is_info_placeholder_node(n)
                && !is_obscure_high_multiplier_node(n)
        })
        .collect();
    let preferred_any_tcp: Vec<&ProxyNode> = tcp_enabled
        .iter()
        .copied()
        .filter(|n| !is_info_placeholder_node(n) && !is_obscure_high_multiplier_node(n))
        .collect();

    fn pick_preferred_region_first<'a>(bucket: &[&'a ProxyNode]) -> Option<&'a ProxyNode> {
        let low_latency_regions: Vec<&'a ProxyNode> = bucket
            .iter()
            .copied()
            .filter(|n| is_preferred_comparison_region(&n.region_code))
            .collect();
        pick_smart_from_refs(&low_latency_regions).or_else(|| pick_smart_from_refs(bucket))
    }

    let picked = pick_preferred_region_first(&preferred_non443_overseas)
        .or_else(|| pick_preferred_region_first(&preferred_any_tcp_overseas))
        .or_else(|| pick_preferred_region_first(&preferred_non443))
        .or_else(|| pick_preferred_region_first(&preferred_any_tcp))
        .or_else(|| {
            tcp_enabled.iter().copied().find(|n| {
                !n.is_443_native
                    && !is_auto_direct_skipped(n)
                    && !is_info_placeholder_node(n)
                    && is_preferred_comparison_region(&n.region_code)
            })
        })
        .or_else(|| {
            tcp_enabled.iter().copied().find(|n| {
                !n.is_443_native && !is_auto_direct_skipped(n) && !is_info_placeholder_node(n)
            })
        })
        .or_else(|| {
            tcp_enabled
                .iter()
                .copied()
                .find(|n| !n.is_443_native && !is_info_placeholder_node(n))
        })
        .or_else(|| tcp_enabled.iter().copied().find(|n| !n.is_443_native))
        .or_else(|| {
            tcp_enabled
                .iter()
                .copied()
                .find(|n| !is_info_placeholder_node(n))
        })
        .or_else(|| tcp_enabled.first().copied())
        .cloned()
        .ok_or_else(|| {
            if !relay_supports_ipv6
                && nodes
                    .iter()
                    .any(|n| n.enabled && !n.is_udp_only_transport() && is_ipv6_incompatible(n))
            {
                "暂无可用于对比测速的 IPv4/双栈海外节点（当前国内中转未启用 IPv6 出口，已跳过纯 IPv6 节点；请先导入 IPv4/双栈非纯 UDP 节点或开启中转 IPv6 开关）"
                    .to_string()
            } else {
                "暂无可用于对比测速的海外节点（请先导入至少 1 个已启用的非纯 UDP 海外节点）"
                    .to_string()
            }
        })?;

    let fallback_reason = match homepage_node {
        Some(home) if home.is_udp_only_transport() => Some(format!(
            "首页当前节点「{}」是纯 UDP 协议无法套 TCP 中转，已自动改测「{}」",
            home.name, picked.name
        )),
        Some(home) if is_ipv6_incompatible(home) && picked.id != home.id => Some(format!(
            "首页当前节点「{}」为纯 IPv6 节点，当前国内中转未启用 IPv6 出口，已自动改测「{}」",
            home.name, picked.name
        )),
        Some(home) if !home.enabled => Some(format!(
            "首页当前节点「{}」已禁用，已自动改测「{}」",
            home.name, picked.name
        )),
        Some(home) if is_info_placeholder_node(home) && picked.id != home.id => Some(format!(
            "首页当前节点「{}」为信息提示节点，已自动改测优选节点「{}」",
            home.name, picked.name
        )),
        Some(home) if is_obscure_high_multiplier_node(home) && picked.id != home.id => {
            Some(format!(
                "首页当前节点「{}」为冷门高倍率（{:.1}x），已自动改测常用低倍率节点「{}」",
                home.name, home.multiplier, picked.name
            ))
        }
        _ => None,
    };

    Ok((picked, fallback_reason))
}


fn calc_boost_ratio(accel: Option<f64>, direct: Option<f64>) -> Option<f64> {
    let a = accel?;
    let d = direct?;
    if !a.is_finite() || !d.is_finite() || a <= 0.0 || d <= 0.01 {
        return None;
    }
    Some(((a / d) * 100.0).round() / 100.0)
}


pub(in crate::commands) fn summarize_throughput_probe_error(direction: &str, detail: Option<&str>) -> String {
    let raw = detail.unwrap_or("").trim();
    if raw.is_empty() {
        return format!("{direction}未返回有效速率");
    }
    let lower = raw.to_ascii_lowercase();
    if lower.contains("timed out") || lower.contains("timeout") {
        format!("{direction}超时")
    } else if lower.contains("fast_fuse_triggered") {
        format!("{direction}速率过低触发保护熔断（<0.2 Mbps）")
    } else if lower.contains("unexpected upload http status")
        || lower.contains("unexpected download http status")
    {
        format!("{direction}测速节点返回异常状态码（{raw}）")
    } else if lower.contains("connection reset")
        || lower.contains("broken pipe")
        || lower.contains("unexpected eof")
        || lower.contains("closed")
    {
        format!("{direction}连接被远端中途断开")
    } else if lower.contains("error sending request") || lower.contains("connect") {
        format!("{direction}建连失败（线路握手超时或受阻）")
    } else {
        format!("{direction}失败（{raw}）")
    }
}


fn format_side_log_summary(side: &PreAccelSideSpeedDto) -> String {
    let lat = side
        .latency_ms
        .map(|v| format!("{v:.1}ms"))
        .unwrap_or_else(|| "--".to_string());
    let up = side
        .up_mbps
        .map(|v| format!("{v:.2}Mbps"))
        .unwrap_or_else(|| "--".to_string());
    let down = side
        .down_mbps
        .map(|v| format!("{v:.2}Mbps"))
        .unwrap_or_else(|| "--".to_string());
    match side.error.as_deref() {
        Some(err) if !err.trim().is_empty() => {
            format!("ok={} 延迟={} 上行={} 下行={} 备注={}", side.ok, lat, up, down, err)
        }
        _ => format!("ok={} 延迟={} 上行={} 下行={}", side.ok, lat, up, down),
    }
}


pub(in crate::commands) fn extract_verified_throughput_mbps(
    rec: &catcloud_core::models::ProbeResultRecord,
    is_upload: bool,
) -> Option<f64> {
    if !rec.ok {
        return None;
    }
    let val = if is_upload { rec.up_mbps } else { rec.down_mbps };
    val.filter(|&v| v.is_finite() && v > 0.0)
}


async fn run_preaccel_comparison_side(
    proxy_port: u16,
    node_id: &str,
    label: &str,
) -> PreAccelSideSpeedDto {
    let measured_latency: Arc<Mutex<Option<f64>>> = Arc::new(Mutex::new(None));
    let measured_up: Arc<Mutex<Option<f64>>> = Arc::new(Mutex::new(None));
    let measured_down: Arc<Mutex<Option<f64>>> = Arc::new(Mutex::new(None));
    let measured_latency_ref = Arc::clone(&measured_latency);
    let measured_up_ref = Arc::clone(&measured_up);
    let measured_down_ref = Arc::clone(&measured_down);

    let side_fut = async move {
        let client = match build_isolated_http_client(proxy_port, Duration::from_secs(12)) {
            Ok(c) => c,
            Err(e) => {
                return PreAccelSideSpeedDto {
                    ok: false,
                    latency_ms: None,
                    up_mbps: None,
                    down_mbps: None,
                    error: Some(format!("{label}初始化测速通道失败：{e}")),
                };
            }
        };

        let latency_def = ProbeDefinition {
            id: "preaccel_cmp_latency".to_string(),
            name: "Comparison Latency".to_string(),
            kind: catcloud_core::models::ProbeKind::Latency,
            target_url: "https://cp.cloudflare.com/generate_204".to_string(),
            method: "GET".to_string(),
            expected_status: Some(204),
            body_regex: None,
            payload_bytes: None,
            timeout_ms: 3500,
            builtin: false,
        };
        let lat_rec = match tokio::time::timeout(
            Duration::from_secs(6),
            run_latency_probe(&client, node_id, &latency_def, 2),
        )
        .await
        {
            Ok(rec) => rec,
            Err(_) => {
                return PreAccelSideSpeedDto {
                    ok: false,
                    latency_ms: None,
                    up_mbps: None,
                    down_mbps: None,
                    error: Some(format!("{label}延迟探测超时（6 秒）")),
                };
            }
        };
        if let Some(lat_ms) = lat_rec.latency_ms.filter(|v| v.is_finite() && *v > 0.0) {
            if let Ok(mut guard) = measured_latency_ref.lock() {
                *guard = Some(lat_ms);
            }
        }
        if !lat_rec.ok {
            let reason = lat_rec
                .detail
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|d| format!("{label}连通测试失败：{d}"))
                .unwrap_or_else(|| format!("{label}连通测试失败，请检查中转或海外节点是否可用"));
            return PreAccelSideSpeedDto {
                ok: false,
                latency_ms: lat_rec.latency_ms,
                up_mbps: None,
                down_mbps: None,
                error: Some(reason),
            };
        }

        // Lightweight Keep-Alive warmup against speed.cloudflare.com so dual-hop cold TLS
        // handshake does not burn upload/download timeout budget on fresh proxy start.
        let _ = tokio::time::timeout(Duration::from_secs(4), async {
            if let Ok(resp) = client
                .get("https://speed.cloudflare.com/__down?bytes=1")
                .timeout(Duration::from_secs(4))
                .send()
                .await
            {
                let _ = resp.bytes().await;
            }
        })
        .await;

        let tp_cfg = ThroughputProbeConfig {
            fuse_bytes: 512 * 1024,
            fuse_min_mbps: 0.2,
            max_payload_bytes: 2 * 1024 * 1024,
        };

        let upload_def = ProbeDefinition {
            id: "preaccel_cmp_upload".to_string(),
            name: "Comparison Upload".to_string(),
            kind: catcloud_core::models::ProbeKind::Upload,
            target_url: "https://speed.cloudflare.com/__up".to_string(),
            method: "POST".to_string(),
            expected_status: Some(200),
            body_regex: None,
            payload_bytes: Some(2 * 1024 * 1024),
            timeout_ms: 9000,
            builtin: false,
        };
        let (up_mbps, up_err): (Option<f64>, Option<String>) = match tokio::time::timeout(
            Duration::from_secs(20),
            run_upload_probe_with_config(&client, node_id, &upload_def, &tp_cfg),
        )
        .await
        {
            Ok(rec) => {
                let speed = extract_verified_throughput_mbps(&rec, true);
                if speed.is_some() {
                    (speed, None)
                } else {
                    (
                        None,
                        Some(summarize_throughput_probe_error(
                            "上行测速",
                            rec.detail.as_deref(),
                        )),
                    )
                }
            }
            Err(_) => (None, Some("上行测速超时（20 秒）".to_string())),
        };
        if let Some(speed) = up_mbps {
            if let Ok(mut guard) = measured_up_ref.lock() {
                *guard = Some(speed);
            }
        }

        let download_def = ProbeDefinition {
            id: "preaccel_cmp_download".to_string(),
            name: "Comparison Download".to_string(),
            kind: catcloud_core::models::ProbeKind::Download,
            target_url: "https://speed.cloudflare.com/__down?bytes=2097152".to_string(),
            method: "GET".to_string(),
            expected_status: Some(200),
            body_regex: None,
            payload_bytes: Some(2 * 1024 * 1024),
            timeout_ms: 8000,
            builtin: false,
        };
        let (down_mbps, down_err): (Option<f64>, Option<String>) = match tokio::time::timeout(
            Duration::from_secs(18),
            run_download_probe_with_config(&client, node_id, &download_def, &tp_cfg),
        )
        .await
        {
            Ok(rec) => {
                let speed = extract_verified_throughput_mbps(&rec, false);
                if speed.is_some() {
                    (speed, None)
                } else {
                    (
                        None,
                        Some(summarize_throughput_probe_error(
                            "下行测速",
                            rec.detail.as_deref(),
                        )),
                    )
                }
            }
            Err(_) => (None, Some("下行测速超时（18 秒）".to_string())),
        };
        if let Some(speed) = down_mbps {
            if let Ok(mut guard) = measured_down_ref.lock() {
                *guard = Some(speed);
            }
        }

        let ok = up_mbps.is_some() || down_mbps.is_some();
        let error = match (up_mbps.is_some(), down_mbps.is_some()) {
            (true, true) => None,
            (true, false) => Some(format!(
                "{}（上行正常）",
                down_err.unwrap_or_else(|| "下行测速超时".to_string())
            )),
            (false, true) => Some(format!(
                "{}（下行正常）",
                up_err.unwrap_or_else(|| "上行测速超时".to_string())
            )),
            (false, false) => Some(format!(
                "{label}上下行测速均未通过（{}；{}）",
                up_err.unwrap_or_else(|| "上行超时".to_string()),
                down_err.unwrap_or_else(|| "下行超时".to_string())
            )),
        };

        PreAccelSideSpeedDto {
            ok,
            latency_ms: lat_rec.latency_ms,
            up_mbps,
            down_mbps,
            error,
        }
    };

    match tokio::time::timeout(Duration::from_secs(44), side_fut).await {
        Ok(res) => res,
        Err(_) => {
            let preserved_latency = measured_latency.lock().ok().and_then(|g| *g);
            let preserved_up = measured_up.lock().ok().and_then(|g| *g);
            let preserved_down = measured_down.lock().ok().and_then(|g| *g);
            let ok = preserved_up.is_some() || preserved_down.is_some();
            PreAccelSideSpeedDto {
                ok,
                latency_ms: preserved_latency,
                up_mbps: preserved_up,
                down_mbps: preserved_down,
                error: Some(format!("{label}测速超过 44 秒已自动中止")),
            }
        }
    }
}


/// Return `true` when an A/B comparison benchmark proves the domestic relay itself failed
/// (either the direct control path to the overseas node succeeded while the relayed path failed,
/// or the direct RTT handshake to the domestic relay itself failed alongside the relayed path).
pub(in crate::commands) fn should_mark_comparison_relay_failed(
    accelerated_ok: bool,
    direct_ok: bool,
    relay_real_rtt_ms: Option<f64>,
) -> bool {
    !accelerated_ok && (direct_ok || relay_real_rtt_ms.is_none())
}


#[tauri::command]
pub async fn benchmark_preaccel_comparison(
    app: AppHandle,
    state: State<'_, AppState>,
    relay_id: Option<String>,
    node_id: Option<String>,
) -> Result<serde_json::Value, String> {
    if state
        .probe_running
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("当前已有测速任务正在进行，请等待完成或先暂停后再开始对比测速".to_string());
    }
    let _running_guard = ProbeRunningGuard::enter(&app, &state);
    state.cancel_in_flight_account_guard();
    let _isolated_probe_guard = state.isolated_probe_lock.lock().await;

    let cfg = state.snapshot_config();
    let extra_candidates = state.extra_binary_candidates();
    let resolution = resolve_mihomo_binary(&cfg, &state.paths, &extra_candidates, false)
        .map_err(|e| format!("查找代理核心失败：{e}"))?;
    let Some(mihomo_bin) = resolution.path else {
        return Err("未找到 Mihomo 核心文件，无法执行国内提速对比测速".to_string());
    };

    let (relay, sampled_relay_identity, sampled_relay_row_ver, target_node, fallback_reason) = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        let relay = if let Some(rid) = relay_id.as_deref().map(str::trim).filter(|s| !s.is_empty())
        {
            db.get_preaccel_relay(rid)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "未找到指定的国内中转节点，请刷新页面后重试".to_string())?
        } else {
            let enabled_relays = db.list_preaccel_relays(true).map_err(|e| e.to_string())?;
            if enabled_relays.is_empty() {
                return Err(
                    "暂无已启用的国内中转节点，请先添加并启用至少 1 个国内中转".to_string(),
                );
            }
            cfg.preaccel
                .active_relay_id
                .as_deref()
                .and_then(|aid| enabled_relays.iter().find(|r| r.id == aid).cloned())
                .unwrap_or_else(|| enabled_relays[0].clone())
        };

        if relay.server.trim().is_empty() || relay.port == 0 {
            return Err("所选国内中转缺少有效的服务器地址或端口".to_string());
        }

        let groups = db.list_multi_groups().map_err(|e| e.to_string())?;
        let mut nodes = db.list_nodes().map_err(|e| e.to_string())?;
        let subs = db.list_subscriptions().map_err(|e| e.to_string())?;
        let unavailable_subs =
            catcloud_core::models::collect_unavailable_subscription_ids(&subs, chrono::Utc::now());
        if let Some(req_id) = node_id.as_deref().map(str::trim).filter(|s| !s.is_empty())
            && let Some(requested_node) = nodes.iter().find(|n| n.id == req_id)
            && let Some(reason) = unavailable_subs.get(&requested_node.sub_id)
        {
            let label = match reason {
                catcloud_core::models::SubscriptionUnavailableReason::Expired => "已到期",
                catcloud_core::models::SubscriptionUnavailableReason::Exhausted => "流量已耗尽",
            };
            return Err(format!(
                "所选海外参考节点「{}」所属订阅{label}，无法用于对比测速，请改选其他可用订阅的节点",
                requested_node.name
            ));
        }
        crate::pool_maintenance::retain_subscription_eligible_nodes(&mut nodes, &unavailable_subs);
        let (target_node, fallback_reason) = select_comparison_overseas_node(
            &groups,
            &nodes,
            cfg.route_mode,
            cfg.active_single_node_id.as_deref(),
            cfg.active_group_id.as_deref(),
            node_id.as_deref(),
            relay.supports_ipv6,
        )?;
        let ident = catcloud_core::storage::PreAccelRelayDialIdentity::from_relay(&relay);
        let row_ver = state.snapshot_relay_health_row_version(&relay.id);
        (relay, ident, row_ver, target_node, fallback_reason)
    };

    state.log_app_event(
        "info",
        "对比测速",
        &format!(
            "开始国内提速对比测速：中转「{}」+ 海外节点「{}」",
            relay.name, target_node.name
        ),
    );

    // Measure true end-to-end RTT to the domestic relay (immune to Wintun synthetic 0~1ms TCP ACK).
    let relay_real_rtt_ms = measure_relay_real_rtt_ms(&relay)
        .await
        .ok()
        .filter(|&v| v.is_finite() && v > 0.0);

    let temp_root = state.paths.runtime_dir.join("probe_sandbox");
    std::fs::create_dir_all(&temp_root).map_err(|e| format!("创建后台测速目录失败：{e}"))?;

    let (probe_core, accel_port, direct_port) = IsolatedProbeCore::spawn_for_preaccel_comparison(
        &mihomo_bin,
        &temp_root,
        &state.job_guard,
        &relay,
        &target_node,
        &[],
        DEFAULT_READY_TIMEOUT,
    )
    .await
    .map_err(|e| {
        let msg = format_mihomo_error_for_user(&format!("启动对比测速核心失败：{e}"));
        state.log_app_event("error", "对比测速", &msg);
        msg
    })?;

    // Run sequentially so accelerated and direct sides do not compete for local uplink bandwidth.
    let accelerated =
        run_preaccel_comparison_side(accel_port, &target_node.id, "国内提速通道").await;
    let direct = run_preaccel_comparison_side(direct_port, &target_node.id, "普通直连通道").await;

    let _ = probe_core.shutdown().await;

    // Never pollute domestic relay `last_probe_ms` with two-hop overseas latency; only update
    // from direct `measure_relay_real_rtt_ms`. When the accelerated path proves the relay failed,
    // purge stale positive cached metrics immediately instead of preserving old healthy speeds.
    let recorded_relay_ms = relay_real_rtt_ms
        .filter(|&v| v.is_finite() && v > 0.0)
        .map(|ms| ((ms * 10.0).round() / 10.0).max(0.1));
    let fresh_up_mbps = accelerated
        .up_mbps
        .filter(|&v| v.is_finite() && v > 0.0);
    let fresh_down_mbps = accelerated
        .down_mbps
        .filter(|&v| v.is_finite() && v > 0.0);
    let has_fresh_speed = fresh_up_mbps.is_some() || fresh_down_mbps.is_some();
    let relay_proven_failed =
        should_mark_comparison_relay_failed(accelerated.ok, direct.ok, recorded_relay_ms);
    let updated_cmp_metrics = relay_proven_failed || has_fresh_speed || recorded_relay_ms.is_some();
    let mut any_cmp_committed = false;
    if updated_cmp_metrics {
        let mut committed_failed = false;
        let mut committed_fresh_speed = false;
        let mut committed_rtt_only = false;
        if let Ok(db) = state.storage.lock() {
            if state.snapshot_relay_health_row_version(&relay.id) == sampled_relay_row_ver {
                let mut committed_rtt_cleared_sentinel = false;
                let mut touched_rtt = false;
                if relay_proven_failed {
                    let failed_probe_ms =
                        recorded_relay_ms.filter(|&ms| ms >= RELAY_HIGH_LATENCY_DEGRADED_MS);
                    committed_failed = matches!(
                        db.mark_preaccel_relay_probe_failed_if_dial_identity_matches(
                            &relay.id,
                            &sampled_relay_identity,
                            failed_probe_ms,
                        ),
                        Ok(true)
                    );
                    // `mark_preaccel_relay_probe_failed*` unconditionally writes `last_probe_ms`
                    // (setting `NULL` when `None`), so the RTT axis is always touched.
                    touched_rtt = true;
                } else if has_fresh_speed {
                    let ident_ok = db.get_preaccel_relay(&relay.id).ok().flatten().is_some_and(
                        |cur| {
                            catcloud_core::storage::PreAccelRelayDialIdentity::from_relay(&cur)
                                == sampled_relay_identity
                        },
                    );
                    if ident_ok {
                        committed_fresh_speed = matches!(
                            db.replace_preaccel_e2e_speed_metrics(
                                &relay.id,
                                recorded_relay_ms,
                                fresh_up_mbps,
                                fresh_down_mbps,
                                Some(Some(target_node.name.as_str())),
                            ),
                            Ok(true)
                        );
                        touched_rtt = recorded_relay_ms.is_some();
                    }
                } else if let Some(rtt_ms) = recorded_relay_ms {
                    if let Ok((true, cleared_sentinel)) = db
                        .update_preaccel_probe_rtt_recovered_if_endpoint_matches(
                            &relay.id,
                            &sampled_relay_identity,
                            rtt_ms,
                        )
                    {
                        committed_rtt_only = true;
                        committed_rtt_cleared_sentinel = cleared_sentinel;
                        touched_rtt = true;
                    }
                }
                if committed_failed || committed_fresh_speed {
                    state.reset_relay_low_down_streak(&relay.id);
                    state.bump_relay_health_row_version(&relay.id, true, touched_rtt);
                } else if committed_rtt_only {
                    if committed_rtt_cleared_sentinel {
                        state.reset_relay_low_down_streak(&relay.id);
                    }
                    state.bump_relay_health_row_version(
                        &relay.id,
                        committed_rtt_cleared_sentinel,
                        true,
                    );
                }
            }
        }
        let sampled_fp = sampled_relay_identity.fingerprint();
        if committed_failed {
            state.remove_relay_from_batch_soft_hold_if_endpoint_matches(&relay.id, &sampled_fp);
        } else if committed_fresh_speed {
            let bidir_healthy = fresh_up_mbps
                .is_some_and(|v| v >= RELAY_DEGRADED_SPEED_THRESHOLD_MBPS)
                && fresh_down_mbps.is_some_and(|v| v >= RELAY_DEGRADED_SPEED_THRESHOLD_MBPS);
            let collapsed = fresh_up_mbps
                .is_some_and(|v| v < RELAY_DOWN_COLLAPSE_IMMEDIATE_MBPS)
                || fresh_down_mbps.is_some_and(|v| v < RELAY_DOWN_COLLAPSE_IMMEDIATE_MBPS);
            if bidir_healthy {
                state.clear_relay_batch_soft_hold();
            } else if collapsed {
                state.remove_relay_from_batch_soft_hold_if_endpoint_matches(&relay.id, &sampled_fp);
            }
        }
        if committed_failed || committed_fresh_speed || committed_rtt_only {
            any_cmp_committed = true;
            emit_relays_updated(&app);
        }
    }

    let up_boost_ratio = calc_boost_ratio(accelerated.up_mbps, direct.up_mbps);
    let down_boost_ratio = calc_boost_ratio(accelerated.down_mbps, direct.down_mbps);

    let overall_ok = accelerated.ok || direct.ok;
    let log_level = if accelerated.ok { "info" } else { "warning" };
    let direct_note = if accelerated.ok && !direct.ok {
        let reason = direct
            .error
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("直连对照通道超时或不可达");
        format!(" | 说明：提速边实测畅通，普通直连对照组未完成（{reason}，常见于运营商对海外非 443 端口限速或丢包）")
    } else if accelerated.ok && direct.error.is_some() {
        let reason = direct
            .error
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("部分阶段超时");
        format!(" | 说明：提速边实测畅通，直连对照组存在部分超时（{reason}）")
    } else {
        String::new()
    };
    let relay_rtt_text = relay_real_rtt_ms
        .map(|v| format!("{v:.1}ms"))
        .unwrap_or_else(|| "--".to_string());
    state.log_app_event(
        log_level,
        "对比测速",
        &format!(
            "对比测速完成：中转「{}」(真实RTT={relay_rtt_text}) / 节点「{}」| 提速边[{}] | 直连边[{}] | 上行倍率={:?} 下行倍率={:?}{direct_note}",
            relay.name,
            target_node.name,
            format_side_log_summary(&accelerated),
            format_side_log_summary(&direct),
            up_boost_ratio,
            down_boost_ratio
        ),
    );

    drop(_isolated_probe_guard);
    if any_cmp_committed {
        let _ = maybe_auto_failover_degraded_preaccel_relay(&app, &state, "对比测速").await;
    }

    Ok(serde_json::json!({
        "ok": overall_ok,
        "relay_id": relay.id,
        "relay_name": relay.name,
        "node_id": target_node.id,
        "node_name": target_node.name,
        "fallback_reason": fallback_reason,
        "accelerated": accelerated,
        "direct": direct,
        "up_boost_ratio": up_boost_ratio,
        "down_boost_ratio": down_boost_ratio,
        "tested_at": Utc::now().to_rfc3339()
    }))
}


pub(in crate::commands) fn select_target_relays_ordered(
    all_relays: Vec<PreAccelRelay>,
    relay_ids: Option<Vec<String>>,
) -> Vec<PreAccelRelay> {
    let Some(ids) = relay_ids else {
        return all_relays;
    };
    let by_id: HashMap<&str, &PreAccelRelay> =
        all_relays.iter().map(|r| (r.id.as_str(), r)).collect();
    let mut seen: HashSet<String> = HashSet::new();
    ids.into_iter()
        .filter_map(|raw_id| {
            let trimmed = raw_id.trim();
            if trimmed.is_empty() || !seen.insert(trimmed.to_string()) {
                return None;
            }
            by_id.get(trimmed).map(|r| (*r).clone())
        })
        .collect()
}


/// Measure theoretical maximum single-hop upload & download throughput directly through the
/// domestic relay (bypassing overseas landing nodes).
/// - Download uses high-speed domestic mirror Range (`bytes=0-4194303`, 4 MiB) with Tencent ->
///   Aliyun -> Cloudflare fallback.
/// - Upload runs directly through the single-hop relay to Cloudflare's high-capacity receiver.
async fn run_relay_direct_theoretical_speed(
    direct_port: u16,
    relay_id: &str,
    label: &str,
) -> PreAccelSideSpeedDto {
    let measured_up: Arc<Mutex<Option<f64>>> = Arc::new(Mutex::new(None));
    let measured_down: Arc<Mutex<Option<f64>>> = Arc::new(Mutex::new(None));
    let up_ref = Arc::clone(&measured_up);
    let down_ref = Arc::clone(&measured_down);

    let fut = async move {
        let client = match build_isolated_http_client(direct_port, Duration::from_secs(12)) {
            Ok(c) => c,
            Err(e) => {
                return PreAccelSideSpeedDto {
                    ok: false,
                    latency_ms: None,
                    up_mbps: None,
                    down_mbps: None,
                    error: Some(format!("{label}直连理论测速通道初始化失败：{e}")),
                };
            }
        };

        // 1. Theoretical download via domestic mirror Range 4 MiB (fallback to Cloudflare)
        const TARGET_DL_BYTES: usize = 4 * 1024 * 1024;
        const MIN_VALID_DL_BYTES: usize = 256 * 1024;
        let dl_candidates: &[(&str, bool)] = &[
            ("https://mirrors.cloud.tencent.com/ubuntu/ls-lR.gz", true),
            ("https://mirrors.aliyun.com/ubuntu/ls-lR.gz", true),
            ("https://speed.cloudflare.com/__down?bytes=4194304", false),
        ];
        let mut down_mbps: Option<f64> = None;
        let mut down_err: Option<String> = None;
        for &(url, use_range) in dl_candidates {
            let mut req = client.get(url).timeout(Duration::from_secs(8));
            if use_range {
                req = req.header(
                    reqwest::header::RANGE,
                    format!("bytes=0-{}", TARGET_DL_BYTES - 1),
                );
            }
            let Ok(mut resp) = req.send().await else {
                down_err = Some("理论下行建连失败".to_string());
                continue;
            };
            let status = resp.status().as_u16();
            if status != 200 && status != 206 {
                down_err = Some(format!("理论下行测速源返回 HTTP {status}"));
                continue;
            }
            let started = Instant::now();
            let mut total_bytes = 0usize;
            while let Ok(Some(chunk)) = resp.chunk().await {
                total_bytes = total_bytes.saturating_add(chunk.len());
                if total_bytes >= TARGET_DL_BYTES || started.elapsed() >= Duration::from_secs(6) {
                    break;
                }
            }
            let elapsed_secs = started.elapsed().as_secs_f64();
            if total_bytes >= MIN_VALID_DL_BYTES && elapsed_secs > 0.005 {
                let mbps = ((total_bytes as f64 * 8.0) / (elapsed_secs * 1_000_000.0) * 100.0)
                    .round()
                    / 100.0;
                if mbps.is_finite() && mbps > 0.0 {
                    down_mbps = Some(mbps);
                    down_err = None;
                    break;
                }
            } else {
                down_err = Some("理论下行返回字节不足".to_string());
            }
        }
        if let Some(speed) = down_mbps {
            if let Ok(mut g) = down_ref.lock() {
                *g = Some(speed);
            }
        }

        // 2. Theoretical single-hop upload via relay alone (bypassing overseas landing bottleneck)
        let tp_cfg = ThroughputProbeConfig {
            fuse_bytes: 512 * 1024,
            fuse_min_mbps: 0.2,
            max_payload_bytes: 4 * 1024 * 1024,
        };
        let upload_def = ProbeDefinition {
            id: "preaccel_direct_upload".to_string(),
            name: "Direct Relay Upload".to_string(),
            kind: catcloud_core::models::ProbeKind::Upload,
            target_url: "https://speed.cloudflare.com/__up".to_string(),
            method: "POST".to_string(),
            expected_status: Some(200),
            body_regex: None,
            payload_bytes: Some(4 * 1024 * 1024),
            timeout_ms: 9000,
            builtin: false,
        };
        let (up_mbps, up_err): (Option<f64>, Option<String>) = match tokio::time::timeout(
            Duration::from_secs(14),
            run_upload_probe_with_config(&client, relay_id, &upload_def, &tp_cfg),
        )
        .await
        {
            Ok(rec) => {
                let speed = extract_verified_throughput_mbps(&rec, true);
                if speed.is_some() {
                    (speed, None)
                } else {
                    (
                        None,
                        Some(summarize_throughput_probe_error(
                            "理论上行",
                            rec.detail.as_deref(),
                        )),
                    )
                }
            }
            Err(_) => (None, Some("理论上行测速超时".to_string())),
        };
        if let Some(speed) = up_mbps {
            if let Ok(mut g) = up_ref.lock() {
                *g = Some(speed);
            }
        }

        let ok = up_mbps.is_some() || down_mbps.is_some();
        let error = if ok {
            None
        } else {
            Some(format!(
                "{label}直连理论测速未通过（{}；{}）",
                up_err.unwrap_or_else(|| "上行未通过".to_string()),
                down_err.unwrap_or_else(|| "下行未通过".to_string())
            ))
        };
        PreAccelSideSpeedDto {
            ok,
            latency_ms: None,
            up_mbps,
            down_mbps,
            error,
        }
    };

    match tokio::time::timeout(Duration::from_secs(26), fut).await {
        Ok(res) => res,
        Err(_) => {
            let up = measured_up.lock().ok().and_then(|g| *g);
            let down = measured_down.lock().ok().and_then(|g| *g);
            PreAccelSideSpeedDto {
                ok: up.is_some() || down.is_some(),
                latency_ms: None,
                up_mbps: up,
                down_mbps: down,
                error: Some(format!("{label}直连理论测速超时")),
            }
        }
    }
}


/// Strongly-typed per-relay speed benchmark result keeping direct domestic relay RTT
/// strictly separated from two-hop overseas chain latency (`chain_latency_ms`), and reporting
/// both single-hop theoretical max throughput (`direct_up_mbps`/`direct_down_mbps`) and
/// actual two-hop throughput via the active overseas node (`up_mbps`/`down_mbps`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreAccelRelaySpeedResultDto {
    pub relay_id: String,
    pub relay_name: String,
    pub ok: bool,
    pub latency_ms: Option<f64>,
    #[serde(default)]
    pub chain_latency_ms: Option<u64>,
    pub up_mbps: Option<f64>,
    pub down_mbps: Option<f64>,
    #[serde(default)]
    pub direct_up_mbps: Option<f64>,
    #[serde(default)]
    pub direct_down_mbps: Option<f64>,
    pub mode: String,
    pub reference_node_name: Option<String>,
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reference_suspect: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference_suspect_reason: Option<String>,
}


/// Separate direct domestic relay RTT from two-hop overseas chain latency:
/// returns `(db_direct_update_ms, dto_direct_latency_ms, chain_latency_ms)`.
/// Never falls back `last_probe_ms` to overseas `side_latency_ms`.
pub(crate) fn split_relay_direct_and_chain_latency(
    relay_real_rtt_ms: Option<f64>,
    existing_last_probe_ms: Option<f64>,
    side_latency_ms: Option<f64>,
) -> (Option<f64>, Option<f64>, Option<u64>) {
    let direct_new = relay_real_rtt_ms
        .filter(|v| v.is_finite() && *v > 0.0)
        .map(|ms| ((ms * 10.0).round() / 10.0).max(0.1));
    let existing_valid = existing_last_probe_ms.filter(|v| v.is_finite() && *v > 0.0);
    let dto_direct_ms = direct_new.or(existing_valid);
    let chain_ms = side_latency_ms
        .filter(|v| v.is_finite() && *v > 0.0)
        .map(|ms| ms.round().max(1.0) as u64);
    (direct_new, dto_direct_ms, chain_ms)
}


/// Resolve the overseas reference node for batch domestic relay throughput benchmarking:
/// - When `explicit_node_id` is `Some(req_id)`, NEVER silently falls back to a different node on
///   error — validates existence, subscription availability, enabled status, non-UDP transport,
///   non-chained exit, and real IPv6 capability, surfacing explicit Chinese errors.
/// - When `explicit_node_id` is `None`, prioritizes the runtime-aware healthy low-latency reference
///   selector before falling back to [`select_comparison_overseas_node`].
#[allow(clippy::too_many_arguments)]
pub(in crate::commands) fn resolve_batch_relay_speed_reference_node(
    groups: &[MultiGroup],
    raw_nodes: &[ProxyNode],
    unavailable_subs: &HashMap<String, catcloud_core::models::SubscriptionUnavailableReason>,
    snaps: &HashMap<String, catcloud_core::models::ProbeSnapshot>,
    health_pool: Option<&catcloud_core::strategy::health_pool::NodeHealthPool>,
    route_mode: RouteTargetMode,
    active_single_node_id: Option<&str>,
    active_group_id: Option<&str>,
    explicit_node_id: Option<&str>,
    relays_support_ipv6: bool,
) -> Result<Option<ProxyNode>, String> {
    let explicit_id = explicit_node_id
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(req_id) = explicit_id {
        let requested_node = raw_nodes
            .iter()
            .find(|n| n.id == req_id)
            .ok_or_else(|| "未找到指定的海外参考节点，请刷新节点列表后重试".to_string())?;
        if let Some(reason) = unavailable_subs.get(&requested_node.sub_id) {
            let label = match reason {
                catcloud_core::models::SubscriptionUnavailableReason::Expired => "已到期",
                catcloud_core::models::SubscriptionUnavailableReason::Exhausted => "流量已耗尽",
            };
            return Err(format!(
                "所选海外参考节点「{}」所属订阅{label}，无法用于中转测速，请改选其他可用订阅的节点",
                requested_node.name
            ));
        }
        if !requested_node.enabled {
            return Err(format!(
                "所选海外参考节点「{}」已停用，请先启用或改选其他节点",
                requested_node.name
            ));
        }
        if requested_node.is_udp_only_transport() {
            return Err(
                "所选海外节点为纯 UDP 协议（Hysteria2/TUIC/WireGuard），暂不支持走国内 TCP 中转测速，请改选 VLESS/Trojan/SS/VMess 节点"
                    .to_string(),
            );
        }
        if requested_node.has_effective_chain_dialer() {
            return Err(
                "所选节点已配置链式前置接力，不能作为国内中转端到端测速的直接参考节点，请改选未绑前置的海外节点"
                    .to_string(),
            );
        }
        if !relays_support_ipv6 && is_ipv6_only_node(requested_node) {
            return Err(format!(
                "所选海外参考节点「{}」为纯 IPv6 节点，当前待测国内中转未全部开启 IPv6 出口，请改选 IPv4/双栈节点或开启中转 IPv6 开关",
                requested_node.name
            ));
        }
        return Ok(Some(requested_node.clone()));
    }

    let mut eligible_nodes = raw_nodes.to_vec();
    crate::pool_maintenance::retain_subscription_eligible_nodes(&mut eligible_nodes, unavailable_subs);
    // Strict runtime-health selection for automatic batch benchmarks: NEVER fall back to the
    // health-unaware `select_comparison_overseas_node`, which would re-select runtime `Failed` or
    // cooling nodes as reference endpoints and poison relay speed conclusions. When no healthy
    // reference exists, return `Ok(None)` so batch testing cleanly falls back to single-hop direct
    // relay measurement (`relay_direct`) without fabricating E2E conclusions.
    let picked = crate::pool_maintenance::select_healthy_relay_reference_node_with_runtime(
        groups,
        &eligible_nodes,
        snaps,
        health_pool,
        route_mode,
        active_single_node_id,
        active_group_id,
        relays_support_ipv6,
        false,
        Instant::now(),
        Utc::now(),
    );
    Ok(picked)
}


#[tauri::command]
pub async fn test_preaccel_relay_speeds(
    app: AppHandle,
    state: State<'_, AppState>,
    relay_ids: Option<Vec<String>>,
    node_id: Option<String>,
) -> Result<serde_json::Value, String> {
    if state
        .probe_running
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("当前已有测速任务正在进行，请等待完成后再测中转上下行".to_string());
    }
    let _running_guard = ProbeRunningGuard::enter(&app, &state);
    state.cancel_in_flight_account_guard();
    let _isolated_probe_guard = state.isolated_probe_lock.lock().await;

    let cfg = state.snapshot_config();
    let extra_candidates = state.extra_binary_candidates();
    let resolution = resolve_mihomo_binary(&cfg, &state.paths, &extra_candidates, false)
        .map_err(|e| format!("查找代理核心失败：{e}"))?;
    let Some(mihomo_bin) = resolution.path else {
        return Err("未找到 Mihomo 核心文件，无法执行国内中转上下行测速".to_string());
    };

    let health_pool = state.snapshot_node_health_pool();
    let (target_relays, sampled_relay_meta, reference_node) = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        let all_relays = db.list_preaccel_relays(false).map_err(|e| e.to_string())?;
        let target_relays = select_target_relays_ordered(all_relays, relay_ids);
        if target_relays.is_empty() {
            return Ok(serde_json::Value::Array(Vec::new()));
        }

        let groups = db.list_multi_groups().map_err(|e| e.to_string())?;
        let nodes = db.list_nodes().map_err(|e| e.to_string())?;
        let subs = db.list_subscriptions().map_err(|e| e.to_string())?;
        let unavailable_subs =
            catcloud_core::models::collect_unavailable_subscription_ids(&subs, chrono::Utc::now());
        let valid_relays_for_v6: Vec<&PreAccelRelay> = target_relays
            .iter()
            .filter(|r| !r.server.trim().is_empty() && r.port > 0)
            .collect();
        let relays_support_ipv6 = !valid_relays_for_v6.is_empty()
            && valid_relays_for_v6.iter().all(|r| r.supports_ipv6);
        let explicit_node_id = node_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let snaps = if explicit_node_id.is_some() {
            HashMap::new()
        } else {
            let all_node_ids: Vec<String> = nodes.iter().map(|n| n.id.clone()).collect();
            db.get_probe_snapshots_batch(&all_node_ids, None)
                .map_err(|e| format!("读取海外节点测速快照失败：{e}"))?
        };
        let reference_node = resolve_batch_relay_speed_reference_node(
            &groups,
            &nodes,
            &unavailable_subs,
            &snaps,
            Some(&health_pool),
            cfg.route_mode,
            cfg.active_single_node_id.as_deref(),
            cfg.active_group_id.as_deref(),
            explicit_node_id,
            relays_support_ipv6,
        )?;

        let sampled_relay_meta: HashMap<
            String,
            (catcloud_core::storage::PreAccelRelayDialIdentity, (u64, u64)),
        > = target_relays
            .iter()
            .map(|r| {
                (
                    r.id.clone(),
                    (
                        catcloud_core::storage::PreAccelRelayDialIdentity::from_relay(r),
                        state.snapshot_relay_health_row_version(&r.id),
                    ),
                )
            })
            .collect();
        (target_relays, sampled_relay_meta, reference_node)
    };

    let mode_str = if reference_node.is_some() {
        "via_node"
    } else {
        "relay_direct"
    };
    let reference_node_name = reference_node.as_ref().map(|n| n.name.clone());

    let valid_relays: Vec<PreAccelRelay> = target_relays
        .iter()
        .filter(|r| !r.server.trim().is_empty() && r.port > 0)
        .cloned()
        .collect();

    if valid_relays.is_empty() {
        let results: Vec<PreAccelRelaySpeedResultDto> = target_relays
            .iter()
            .map(|relay| PreAccelRelaySpeedResultDto {
                relay_id: relay.id.clone(),
                relay_name: relay.name.clone(),
                ok: false,
                latency_ms: relay.last_probe_ms.filter(|v| v.is_finite() && *v > 0.0),
                chain_latency_ms: None,
                up_mbps: None,
                down_mbps: None,
                direct_up_mbps: None,
                direct_down_mbps: None,
                mode: mode_str.to_string(),
                reference_node_name: reference_node_name.clone(),
                error: Some("中转缺少有效的服务器地址或端口".to_string()),
                reference_suspect: false,
                reference_suspect_reason: None,
            })
            .collect();
        state.log_app_event(
            "warning",
            "国内提速",
            &format!(
                "国内中转真实上下行测速已跳过：{} 条中转均缺少有效的服务器地址或端口",
                target_relays.len()
            ),
        );
        return serde_json::to_value(results).map_err(|e| e.to_string());
    }

    let mode_desc = match reference_node_name.as_deref() {
        Some(name) => format!("单跳理论 + 经海外节点「{name}」实际双口径"),
        None => "单跳直测中转理论上限（暂无健康可信海外参考节点，已跳过端到端对照）".to_string(),
    };
    state.log_app_event(
        "info",
        "国内提速",
        &format!(
            "开始国内中转双口径上下行测速：共 {} 条（有效 {} 条，模式：{mode_desc}）",
            target_relays.len(),
            valid_relays.len()
        ),
    );

    let temp_root = state.paths.runtime_dir.join("probe_sandbox");
    std::fs::create_dir_all(&temp_root).map_err(|e| format!("创建后台测速目录失败：{e}"))?;

    let (probe_core, dual_ports) = IsolatedProbeCore::spawn_for_preaccel_relay_dual_speeds(
        &mihomo_bin,
        &temp_root,
        &state.job_guard,
        &valid_relays,
        reference_node.as_ref(),
        &[],
        DEFAULT_READY_TIMEOUT,
    )
    .await
    .map_err(|e| {
        let msg = format_mihomo_error_for_user(&format!("启动中转上下行测速核心失败：{e}"));
        state.log_app_event("error", "国内提速", &msg);
        msg
    })?;
    let port_map: HashMap<String, RelayDualSpeedPorts> = dual_ports
        .into_iter()
        .map(|entry| (entry.relay_id.clone(), entry))
        .collect();

    let total_count = target_relays.len();
    let mut ok_count = 0usize;
    let mut any_metrics_updated = false;
    let mut results: Vec<PreAccelRelaySpeedResultDto> = Vec::with_capacity(total_count);

    struct PendingBenchRelayRecord {
        relay: PreAccelRelay,
        ok: bool,
        has_chain_probe: bool,
        chain_ok: bool,
        recorded_direct_ms: Option<f64>,
        display_direct_ms: Option<f64>,
        chain_latency_ms: Option<u64>,
        recorded_direct_up: Option<f64>,
        recorded_direct_down: Option<f64>,
        recorded_up: Option<f64>,
        recorded_down: Option<f64>,
        combined_error: Option<String>,
        chain_error: Option<String>,
        direct_ok: bool,
        observation: Option<RelayBatchSpeedObservation>,
    }
    let mut pending_records: Vec<PendingBenchRelayRecord> = Vec::with_capacity(total_count);
    let mut chain_batch_observations: Vec<RelayBatchSpeedObservation> =
        Vec::with_capacity(total_count);
    let mut any_chain_direct_speed_above_floor = false;
    let mut any_chain_http_status_err = false;

    // Run strictly sequentially per relay to prevent local uplink bandwidth contention, and defer
    // DB persistence until all relays finish so a broken/403/throttled shared reference node
    // never overwrites healthy domestic relays to `0.0/0.0`.
    for relay in &target_relays {
        if relay.server.trim().is_empty() || relay.port == 0 {
            results.push(PreAccelRelaySpeedResultDto {
                relay_id: relay.id.clone(),
                relay_name: relay.name.clone(),
                ok: false,
                latency_ms: relay.last_probe_ms.filter(|v| v.is_finite() && *v > 0.0),
                chain_latency_ms: None,
                up_mbps: None,
                down_mbps: None,
                direct_up_mbps: None,
                direct_down_mbps: None,
                mode: mode_str.to_string(),
                reference_node_name: reference_node_name.clone(),
                error: Some("中转缺少有效的服务器地址或端口".to_string()),
                reference_suspect: false,
                reference_suspect_reason: None,
            });
            continue;
        }
        let Some(ports) = port_map.get(&relay.id) else {
            results.push(PreAccelRelaySpeedResultDto {
                relay_id: relay.id.clone(),
                relay_name: relay.name.clone(),
                ok: false,
                latency_ms: relay.last_probe_ms.filter(|v| v.is_finite() && *v > 0.0),
                chain_latency_ms: None,
                up_mbps: None,
                down_mbps: None,
                direct_up_mbps: None,
                direct_down_mbps: None,
                mode: mode_str.to_string(),
                reference_node_name: reference_node_name.clone(),
                error: Some("未能为该中转分配测速通道，请检查协议与参数配置".to_string()),
                reference_suspect: false,
                reference_suspect_reason: None,
            });
            continue;
        };

        let relay_real_rtt_ms = measure_relay_real_rtt_ms(relay).await.ok();

        // 1) Theoretical max speed directly via this domestic relay alone (single-hop)
        let direct_side = run_relay_direct_theoretical_speed(
            ports.direct_port,
            &relay.id,
            &format!("中转「{}」", relay.name),
        )
        .await;

        // 2) Actual two-hop end-to-end speed via the active overseas reference node (if available)
        let chain_side = if let Some(chain_port) = ports.chain_port {
            Some(
                run_preaccel_comparison_side(
                    chain_port,
                    &relay.id,
                    &format!("中转「{}」", relay.name),
                )
                .await,
            )
        } else {
            None
        };

        let (recorded_direct_ms, display_direct_ms, chain_latency_ms) =
            split_relay_direct_and_chain_latency(
                relay_real_rtt_ms,
                relay.last_probe_ms,
                chain_side.as_ref().and_then(|s| s.latency_ms),
            );
        let recorded_direct_up = direct_side.up_mbps.filter(|v| v.is_finite() && *v > 0.0);
        let recorded_direct_down = direct_side.down_mbps.filter(|v| v.is_finite() && *v > 0.0);
        let recorded_up = chain_side
            .as_ref()
            .and_then(|s| s.up_mbps)
            .filter(|v| v.is_finite() && *v > 0.0);
        let recorded_down = chain_side
            .as_ref()
            .and_then(|s| s.down_mbps)
            .filter(|v| v.is_finite() && *v > 0.0);
        let has_chain_probe = chain_side.is_some();
        let chain_ok = chain_side.as_ref().is_some_and(|s| s.ok);
        let ok = direct_side.ok || chain_ok;
        if ok {
            ok_count += 1;
        }
        let chain_error = chain_side.as_ref().and_then(|s| s.error.clone());
        let combined_error = if ok {
            None
        } else {
            chain_error.clone().or(direct_side.error)
        };
        let observation = if has_chain_probe {
            let direct_speed_above_floor = recorded_direct_up.is_some_and(|v| v >= 1.0)
                || recorded_direct_down.is_some_and(|v| v >= 1.0);
            if direct_speed_above_floor {
                any_chain_direct_speed_above_floor = true;
            }
            let http_err = is_likely_upstream_http_status_error(chain_error.as_deref());
            if http_err {
                any_chain_http_status_err = true;
            }
            let obs = RelayBatchSpeedObservation {
                direct_ok: direct_side.ok
                    || recorded_direct_ms.is_some()
                    || chain_latency_ms.is_some(),
                chain_ok,
                chain_up_mbps: recorded_up,
                chain_down_mbps: recorded_down,
                chain_http_status_error: http_err,
            };
            chain_batch_observations.push(obs.clone());
            Some(obs)
        } else {
            None
        };
        pending_records.push(PendingBenchRelayRecord {
            relay: relay.clone(),
            ok,
            has_chain_probe,
            chain_ok,
            recorded_direct_ms,
            display_direct_ms,
            chain_latency_ms,
            recorded_direct_up,
            recorded_direct_down,
            recorded_up,
            recorded_down,
            combined_error,
            chain_error,
            direct_ok: direct_side.ok,
            observation,
        });
    }

    // If single-hop direct throughput collapsed (< 1.0 Mbps or failed) across EVERY two-hop relay
    // with zero upstream HTTP 403/429/5xx rejections, the bottleneck is domestic relay / local
    // uplink rather than the shared overseas reference node — do NOT exempt the batch.
    let reference_verdict = if !chain_batch_observations.is_empty()
        && (any_chain_direct_speed_above_floor || any_chain_http_status_err)
    {
        evaluate_relay_batch_reference_health(&chain_batch_observations)
    } else {
        catcloud_core::preaccel::generator::RelayBatchReferenceVerdict {
            reference_suspect: false,
            reason: None,
        }
    };
    if reference_verdict.reference_suspect {
        state.log_app_event(
            "warning",
            "国内提速",
            &format!(
                "国内中转双口径测速检测到共享海外参考节点「{}」异常/限速（{}），已保留可达中转原有端到端速度基线免责，仅更新直连延迟与单跳速度",
                reference_node_name.as_deref().unwrap_or("未知参考节点"),
                reference_verdict.reason.unwrap_or("reference_suspect"),
            ),
        );
    }

    let mut any_substantive_health_change = false;
    let mut comparable_chain_count = 0usize;
    let mut bench_batch_ctx = RelayBatchFailoverContext::default();
    for rec in pending_records {
        let PendingBenchRelayRecord {
            relay,
            ok,
            has_chain_probe,
            chain_ok,
            recorded_direct_ms,
            display_direct_ms,
            chain_latency_ms,
            recorded_direct_up,
            recorded_direct_down,
            recorded_up,
            recorded_down,
            combined_error,
            chain_error,
            direct_ok,
            observation,
        } = rec;

        let individually_dead = observation
            .as_ref()
            .is_some_and(is_relay_observation_individually_dead);
        let exempt_for_suspect_ref =
            has_chain_probe && reference_verdict.reference_suspect && !individually_dead;

        let mut committed_evict_soft_hold: Option<String> = None;
        if let Ok(db) = state.storage.lock()
            && let Some((sampled_ident, exp_row_ver)) = sampled_relay_meta.get(&relay.id)
            && state.snapshot_relay_health_row_version(&relay.id) == *exp_row_ver
        {
            let ident_still_matches = db.get_preaccel_relay(&relay.id).ok().flatten().is_some_and(
                |cur| {
                    catcloud_core::storage::PreAccelRelayDialIdentity::from_relay(&cur)
                        == *sampled_ident
                },
            );
            if !ident_still_matches {
                // Relay was edited concurrently during speed bench — do not poison the new endpoint.
            } else if exempt_for_suspect_ref {
                // Preserve prior end-to-end speed baselines when the shared overseas reference
                // node is suspect; only persist real direct domestic RTT & direct single-hop speed.
                if recorded_direct_ms.is_some() || direct_ok {
                    if matches!(
                        db.replace_preaccel_dual_speed_metrics(
                            &relay.id,
                            recorded_direct_ms.is_some(),
                            recorded_direct_ms,
                            direct_ok,
                            recorded_direct_up,
                            recorded_direct_down,
                            false,
                            None,
                            None,
                            None,
                        ),
                        Ok(true)
                    ) {
                        // Direct speed columns belong to the 5-column throughput signature!
                        state.bump_relay_health_row_version(
                            &relay.id,
                            direct_ok,
                            recorded_direct_ms.is_some(),
                        );
                        any_metrics_updated = true;
                    }
                }
            } else if !ok {
                let failed_probe_ms =
                    recorded_direct_ms.filter(|&ms| ms >= RELAY_HIGH_LATENCY_DEGRADED_MS);
                if matches!(
                    db.mark_preaccel_relay_probe_failed_if_dial_identity_matches(
                        &relay.id,
                        sampled_ident,
                        failed_probe_ms,
                    ),
                    Ok(true)
                ) {
                    state.reset_relay_low_down_streak(&relay.id);
                    // `mark_preaccel_relay_probe_failed*` unconditionally writes `last_probe_ms`
                    // (including `NULL` when `None`), touching BOTH throughput and RTT axes.
                    state.bump_relay_health_row_version(&relay.id, true, true);
                    committed_evict_soft_hold = Some(sampled_ident.fingerprint());
                    any_metrics_updated = true;
                    any_substantive_health_change = true;
                }
            } else if has_chain_probe && !chain_ok {
                // Domestic single-hop mirror succeeded, yet two-hop egress via overseas reference
                // node completely failed: record fresh direct speeds while marking e2e degraded so
                // stale positive e2e speeds can never keep a broken-egress relay pinned first.
                if matches!(
                    db.replace_preaccel_dual_speed_metrics(
                        &relay.id,
                        recorded_direct_ms.is_some(),
                        recorded_direct_ms,
                        true,
                        recorded_direct_up,
                        recorded_direct_down,
                        true,
                        Some(RELAY_FAILED_SPEED_SENTINEL_MBPS),
                        Some(RELAY_FAILED_SPEED_SENTINEL_MBPS),
                        Some(None),
                    ),
                    Ok(true)
                ) {
                    state.reset_relay_low_down_streak(&relay.id);
                    state.bump_relay_health_row_version(
                        &relay.id,
                        true,
                        recorded_direct_ms.is_some(),
                    );
                    committed_evict_soft_hold = Some(sampled_ident.fingerprint());
                    any_metrics_updated = true;
                    any_substantive_health_change = true;
                }
            } else if has_chain_probe {
                if matches!(
                    db.replace_preaccel_dual_speed_metrics(
                        &relay.id,
                        recorded_direct_ms.is_some(),
                        recorded_direct_ms,
                        true,
                        recorded_direct_up,
                        recorded_direct_down,
                        true,
                        recorded_up,
                        recorded_down,
                        Some(reference_node_name.as_deref()),
                    ),
                    Ok(true)
                ) {
                    state.reset_relay_low_down_streak(&relay.id);
                    state.bump_relay_health_row_version(
                        &relay.id,
                        true,
                        recorded_direct_ms.is_some(),
                    );
                    any_metrics_updated = true;
                    any_substantive_health_change = true;
                    comparable_chain_count += 1;
                    let up_ok = recorded_up
                        .is_some_and(|v| v.is_finite() && v >= RELAY_DEGRADED_SPEED_THRESHOLD_MBPS);
                    let down_ok = recorded_down
                        .is_some_and(|v| v.is_finite() && v >= RELAY_DEGRADED_SPEED_THRESHOLD_MBPS);
                    let up_non_collapsed = recorded_up
                        .is_some_and(|v| v.is_finite() && v >= RELAY_DOWN_COLLAPSE_IMMEDIATE_MBPS);
                    let down_non_collapsed = recorded_down
                        .is_some_and(|v| v.is_finite() && v >= RELAY_DOWN_COLLAPSE_IMMEDIATE_MBPS);
                    if up_ok && down_ok {
                        bench_batch_ctx.fresh_healthy_relay_ids.insert(relay.id.clone());
                    }
                    if up_non_collapsed && down_non_collapsed {
                        bench_batch_ctx
                            .moderate_non_collapsed_relay_ids
                            .insert(relay.id.clone());
                    } else {
                        committed_evict_soft_hold = Some(sampled_ident.fingerprint());
                    }
                }
            } else {
                let clear_stale_sentinel = is_relay_failed_speed_sentinel(relay.last_up_mbps)
                    || is_relay_failed_speed_sentinel(relay.last_down_mbps)
                    || is_relay_failed_speed_sentinel(relay.last_mbps);
                if matches!(
                    db.replace_preaccel_dual_speed_metrics(
                        &relay.id,
                        recorded_direct_ms.is_some(),
                        recorded_direct_ms,
                        true,
                        recorded_direct_up,
                        recorded_direct_down,
                        clear_stale_sentinel,
                        None,
                        None,
                        if clear_stale_sentinel {
                            Some(None)
                        } else {
                            None
                        },
                    ),
                    Ok(true)
                ) {
                    if clear_stale_sentinel {
                        state.reset_relay_low_down_streak(&relay.id);
                    }
                    // `update_direct = true` writes direct up/down columns in the 5-column
                    // throughput signature, so always advance throughput row version!
                    state.bump_relay_health_row_version(
                        &relay.id,
                        true,
                        recorded_direct_ms.is_some(),
                    );
                    any_metrics_updated = true;
                    any_substantive_health_change = true;
                }
            }
        }
        if let Some(evict_fp) = committed_evict_soft_hold {
            state.remove_relay_from_batch_soft_hold_if_endpoint_matches(&relay.id, &evict_fp);
        }

        let dto_direct_ms = if ok || exempt_for_suspect_ref {
            display_direct_ms
        } else {
            recorded_direct_ms.filter(|&ms| ms >= RELAY_HIGH_LATENCY_DEGRADED_MS)
        };
        let dto_error = if exempt_for_suspect_ref {
            let note = format!(
                "参考节点「{}」异常或限速（{}），已保留原端到端速度基线",
                reference_node_name.as_deref().unwrap_or("未知参考节点"),
                reference_verdict.reason.unwrap_or("reference_suspect"),
            );
            match chain_error.or(combined_error) {
                Some(detail) => Some(format!("{note}：{detail}")),
                None => Some(note),
            }
        } else {
            combined_error
        };

        results.push(PreAccelRelaySpeedResultDto {
            relay_id: relay.id,
            relay_name: relay.name,
            ok,
            latency_ms: dto_direct_ms,
            chain_latency_ms,
            up_mbps: recorded_up,
            down_mbps: recorded_down,
            direct_up_mbps: recorded_direct_up,
            direct_down_mbps: recorded_direct_down,
            mode: if has_chain_probe {
                "via_node".to_string()
            } else {
                "relay_direct".to_string()
            },
            reference_node_name: if has_chain_probe {
                reference_node_name.clone()
            } else {
                None
            },
            error: dto_error,
            reference_suspect: exempt_for_suspect_ref,
            reference_suspect_reason: if exempt_for_suspect_ref {
                reference_verdict.reason.map(str::to_string)
            } else {
                None
            },
        });
    }

    let _ = probe_core.shutdown().await;
    drop(_isolated_probe_guard);
    if any_metrics_updated {
        emit_relays_updated(&app);
    }

    let suspect_log_suffix = if reference_verdict.reference_suspect {
        "；参考节点异常/限速已免责保留原基线"
    } else {
        ""
    };
    state.log_app_event(
        if ok_count == total_count && !reference_verdict.reference_suspect {
            "info"
        } else {
            "warning"
        },
        "国内提速",
        &format!(
            "国内中转真实上下行测速完成：可用 {ok_count}/{total_count}（模式：{mode_desc}{suspect_log_suffix}）"
        ),
    );

    if any_substantive_health_change {
        bench_batch_ctx.batch_no_fresh_bidirectional_healthy = comparable_chain_count >= 2
            && bench_batch_ctx.fresh_healthy_relay_ids.is_empty();
        if bench_batch_ctx.batch_no_fresh_bidirectional_healthy
            && !bench_batch_ctx.moderate_non_collapsed_relay_ids.is_empty()
        {
            let hold_fps: HashMap<String, String> = bench_batch_ctx
                .moderate_non_collapsed_relay_ids
                .iter()
                .map(|rid| {
                    let fp = sampled_relay_meta
                        .get(rid)
                        .map(|(ident, _)| ident.fingerprint())
                        .unwrap_or_default();
                    (rid.clone(), fp)
                })
                .collect();
            state.record_relay_batch_soft_hold_with_fps(hold_fps);
        } else if !bench_batch_ctx.fresh_healthy_relay_ids.is_empty()
            || bench_batch_ctx.batch_no_fresh_bidirectional_healthy
        {
            state.clear_relay_batch_soft_hold();
        }
        let failover_batch_ctx = if bench_batch_ctx.batch_no_fresh_bidirectional_healthy
            || !bench_batch_ctx.fresh_healthy_relay_ids.is_empty()
        {
            Some(&bench_batch_ctx)
        } else {
            None
        };
        let _ = maybe_auto_failover_degraded_preaccel_relay_with_batch(
            &app,
            &state,
            "双口径上下行测速",
            failover_batch_ctx,
        )
        .await;
    }

    serde_json::to_value(results).map_err(|e| e.to_string())
}


#[tauri::command]
pub async fn check_campus_portal(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<serde_json::Value, String> {
    let cfg = state.snapshot_config();
    let observed = probe_campus_portal_with_fallback(
        &cfg.preaccel.probe_url,
        Some(cfg.preaccel.fallback_probe_url.as_str()),
        Duration::from_secs(5),
    )
    .await;

    let transition = {
        let mut tracker = state.campus_tracker.lock().map_err(|e| e.to_string())?;
        tracker.apply_state(observed.clone())
    };
    if transition.rules_changed {
        let _ = trigger_reload_if_running(&app, &state, true).await;
    }
    sync_tray_and_window_side_effects(&app, &state, &cfg);

    let (required, status_code, redirect_location) = match &observed {
        CampusPortalState::Connected => (false, Some(204u16), None),
        CampusPortalState::CaptivePortalRequired {
            portal_url,
            status_code,
            ..
        } => (true, Some(*status_code), Some(portal_url.clone())),
        CampusPortalState::Offline { .. } => (false, None, None),
    };

    Ok(serde_json::json!({
        "captive_portal_required": required,
        "state": observed,
        "status_code": status_code,
        "redirect_location": redirect_location,
        "bypass_hosts": transition.active_fake_ip_filter,
        "direct_rules": transition.active_direct_rules,
        "checked_at": Utc::now().to_rfc3339()
    }))
}

#[cfg(test)]
mod bench_failure_tests {
    use super::*;

    #[test]
    fn comparison_failure_classification_avoids_false_blame_when_overseas_node_is_down() {
        // Direct control path worked while accelerated path failed -> relay is proven faulty.
        assert!(should_mark_comparison_relay_failed(false, true, Some(19.0)));
        // Direct relay RTT itself failed alongside accelerated path -> relay is proven faulty.
        assert!(should_mark_comparison_relay_failed(false, false, None));
        // Both accelerated and direct failed while domestic relay RTT stayed healthy -> likely
        // overseas reference node outage, do NOT falsely condemn the relay.
        assert!(!should_mark_comparison_relay_failed(false, false, Some(19.5)));
        // Accelerated path succeeded -> never failed.
        assert!(!should_mark_comparison_relay_failed(true, false, Some(19.5)));
        assert!(!should_mark_comparison_relay_failed(true, true, None));
    }

    #[test]
    fn select_comparison_overseas_node_excludes_legacy_raw_dialer_proxy_chained_nodes() {
        let legacy_hyphen = ProxyNode {
            id: "tw-legacy".into(),
            sub_id: "sub-1".into(),
            name: "TW-Legacy".into(),
            protocol: "vless".into(),
            server: "203.0.113.10".into(),
            port: 8443,
            enabled: true,
            preaccel_eligible: true,
            raw_config: serde_json::json!({
                "name": "TW-Legacy",
                "dialer-proxy": "HK-Front"
            }),
            ..Default::default()
        };
        let legacy_underscore = ProxyNode {
            id: "jp-legacy".into(),
            sub_id: "sub-1".into(),
            name: "JP-Legacy".into(),
            protocol: "trojan".into(),
            server: "203.0.113.11".into(),
            port: 8443,
            enabled: true,
            preaccel_eligible: true,
            raw_config: serde_json::json!({
                "name": "JP-Legacy",
                "dialer_proxy": "HK-Front"
            }),
            ..Default::default()
        };
        let direct_overseas = ProxyNode {
            id: "sg-direct".into(),
            sub_id: "sub-1".into(),
            name: "SG-Direct".into(),
            protocol: "vless".into(),
            server: "198.51.100.20".into(),
            port: 8443,
            enabled: true,
            preaccel_eligible: true,
            raw_config: serde_json::json!({
                "name": "SG-Direct",
                "dialer-proxy": "DIRECT"
            }),
            ..Default::default()
        };
        let group = MultiGroup {
            id: "g-main".into(),
            name: "Main".into(),
            member_node_ids: vec![
                "tw-legacy".into(),
                "jp-legacy".into(),
                "sg-direct".into(),
            ],
            active_node_id: Some("tw-legacy".into()),
            ..Default::default()
        };
        let nodes = vec![
            legacy_hyphen.clone(),
            legacy_underscore.clone(),
            direct_overseas.clone(),
        ];

        // Manually requesting a legacy chained node must return the consistent chain-relay rejection error.
        let manual_hyphen_err = select_comparison_overseas_node(
            &[group.clone()],
            &nodes,
            RouteTargetMode::Group,
            None,
            Some("g-main"),
            Some("tw-legacy"),
            false,
        )
        .expect_err("manual selection of legacy dialer-proxy node must be rejected");
        assert!(manual_hyphen_err.contains("链式前置接力"));

        let manual_under_err = select_comparison_overseas_node(
            &[group.clone()],
            &nodes,
            RouteTargetMode::Group,
            None,
            Some("g-main"),
            Some("jp-legacy"),
            false,
        )
        .expect_err("manual selection of legacy dialer_proxy node must be rejected");
        assert!(manual_under_err.contains("链式前置接力"));

        // Automatic selection skips homepage legacy chained node and falls back to non-chained node.
        let (picked, _) = select_comparison_overseas_node(
            &[group.clone()],
            &nodes,
            RouteTargetMode::Group,
            None,
            Some("g-main"),
            None,
            false,
        )
        .expect("auto selection must skip legacy chained homepage node");
        assert_eq!(picked.id, "sg-direct");

        // When only legacy chained nodes exist, automatic selection fails cleanly.
        assert!(
            select_comparison_overseas_node(
                &[group],
                &[legacy_hyphen, legacy_underscore],
                RouteTargetMode::Single,
                Some("tw-legacy"),
                None,
                None,
                false,
            )
            .is_err()
        );
    }

    #[test]
    fn issue9_auto_prefers_low_latency_regions_enforces_ipv6_and_batch_explicit_errors_never_swap() {
        use catcloud_core::models::SubscriptionUnavailableReason;

        let mut bo_1x = ProxyNode {
            id: "n-bo".into(),
            sub_id: "sub-ok".into(),
            name: "BO 玻利维亚 01".into(),
            protocol: "vless".into(),
            server: "198.51.100.1".into(),
            port: 8443,
            region_code: "BO".into(),
            multiplier: 1.0,
            enabled: true,
            ..Default::default()
        };
        bo_1x.is_443_native = false;
        let tw_1x = ProxyNode {
            id: "n-tw".into(),
            sub_id: "sub-ok".into(),
            name: "TW 台北 01".into(),
            protocol: "vless".into(),
            server: "198.51.100.2".into(),
            port: 8443,
            region_code: "TW".into(),
            multiplier: 1.0,
            enabled: true,
            ..Default::default()
        };
        let mut v6_forced = ProxyNode {
            id: "n-v6-override".into(),
            sub_id: "sub-ok".into(),
            name: "JP 纯IPv6".into(),
            protocol: "vless".into(),
            server: "2001:db8::1".into(),
            port: 8443,
            region_code: "JP".into(),
            multiplier: 1.0,
            enabled: true,
            preaccel_override: Some(true),
            ..Default::default()
        };
        v6_forced.is_443_native = false;
        let disabled_node = ProxyNode {
            id: "n-disabled".into(),
            sub_id: "sub-ok".into(),
            name: "已禁用".into(),
            protocol: "vless".into(),
            server: "198.51.100.3".into(),
            port: 8443,
            region_code: "HK".into(),
            enabled: false,
            ..Default::default()
        };
        let udp_node = ProxyNode {
            id: "n-udp".into(),
            sub_id: "sub-ok".into(),
            name: "HY2".into(),
            protocol: "hysteria2".into(),
            server: "198.51.100.4".into(),
            port: 8443,
            region_code: "HK".into(),
            enabled: true,
            ..Default::default()
        };
        let exhausted_node = ProxyNode {
            id: "n-exhausted".into(),
            sub_id: "sub-dead".into(),
            name: "耗尽订阅节点".into(),
            protocol: "vless".into(),
            server: "198.51.100.5".into(),
            port: 8443,
            region_code: "SG".into(),
            enabled: true,
            ..Default::default()
        };
        let mut chained_node = ProxyNode {
            id: "n-chained".into(),
            sub_id: "sub-ok".into(),
            name: "链式落地".into(),
            protocol: "vless".into(),
            server: "198.51.100.6".into(),
            port: 8443,
            region_code: "TW".into(),
            enabled: true,
            ..Default::default()
        };
        chained_node.chain_dialer = Some(catcloud_core::models::ChainDialerTarget::Node {
            node_id: "n-tw".into(),
        });

        let nodes = vec![
            bo_1x.clone(),
            tw_1x.clone(),
            v6_forced.clone(),
            disabled_node,
            udp_node,
            exhausted_node,
            chained_node,
        ];
        let mut unavailable = HashMap::new();
        unavailable.insert(
            "sub-dead".to_string(),
            SubscriptionUnavailableReason::Exhausted,
        );

        // 1. Auto selection prefers low-latency common region (`TW`) over remote `BO` (even at 1.0x)
        //    and NEVER lets `preaccel_override = Some(true)` sneak a pure-IPv6 node onto IPv4 relay!
        let (picked_auto, _) = select_comparison_overseas_node(
            &[],
            &[v6_forced.clone(), bo_1x, tw_1x.clone()],
            RouteTargetMode::Single,
            Some("n-v6-override"),
            None,
            None,
            false,
        )
        .expect("auto selection must skip forced pure-IPv6 and pick TW over BO");
        assert_eq!(picked_auto.id, "n-tw");

        // 2. Batch endpoint explicit `overseas_node_id`: invalid requests MUST return Err (never silent swap!).
        for (req_id, expected_substr) in [
            ("n-missing", "未找到"),
            ("n-disabled", "已停用"),
            ("n-udp", "纯 UDP"),
            ("n-chained", "链式前置"),
            ("n-exhausted", "流量已耗尽"),
            ("n-v6-override", "纯 IPv6"),
        ] {
            let err = resolve_batch_relay_speed_reference_node(
                &[],
                &nodes,
                &unavailable,
                &HashMap::new(),
                None,
                RouteTargetMode::Single,
                Some("n-tw"),
                None,
                Some(req_id),
                false,
            )
            .expect_err(&format!("explicit {req_id} must return explicit Err"));
            assert!(
                err.contains(expected_substr),
                "explicit {req_id} error should contain {expected_substr}, got: {err}"
            );
        }

        // 3. Valid explicit node succeeds; pure-IPv6 explicit node succeeds when all relays support IPv6.
        let ok_tw = resolve_batch_relay_speed_reference_node(
            &[],
            &nodes,
            &unavailable,
            &HashMap::new(),
            None,
            RouteTargetMode::Single,
            None,
            None,
            Some("n-tw"),
            false,
        )
        .expect("valid explicit TW must succeed")
        .expect("returns node");
        assert_eq!(ok_tw.id, "n-tw");

        let ok_v6 = resolve_batch_relay_speed_reference_node(
            &[],
            &nodes,
            &unavailable,
            &HashMap::new(),
            None,
            RouteTargetMode::Single,
            None,
            None,
            Some("n-v6-override"),
            true,
        )
        .expect("explicit IPv6 node succeeds when relays support IPv6")
        .expect("returns v6 node");
        assert_eq!(ok_v6.id, "n-v6-override");
    }

    #[test]
    fn batch_relay_speed_reference_never_reselects_failed_or_cooling_node_when_auto() {
        use catcloud_core::strategy::health_pool::{NodeHealthPool, RuntimeDualHealth};

        let mk_node = |id: &str, name: &str| ProxyNode {
            id: id.into(),
            sub_id: "sub-ok".into(),
            name: name.into(),
            protocol: "vless".into(),
            server: format!("{id}.example.invalid"),
            port: 443,
            enabled: true,
            ..Default::default()
        };
        let n_failed = mk_node("n-tw-failed", "TW-Node");
        let n_healthy_same_name = mk_node("n-tw-healthy", "TW-Node");
        let unavailable = HashMap::new();
        let snaps = HashMap::new();

        // 1. Sole enabled homepage node is runtime `Failed` -> auto mode MUST return Ok(None)
        //    instead of falling back to health-unaware selector and picking it back!
        let now = Instant::now();
        let mut pool_failed = NodeHealthPool::new();
        pool_failed.record_probe_result(&n_failed.id, RuntimeDualHealth::Failed, None, now);
        let auto_sole_failed = resolve_batch_relay_speed_reference_node(
            &[],
            std::slice::from_ref(&n_failed),
            &unavailable,
            &snaps,
            Some(&pool_failed),
            RouteTargetMode::Single,
            Some(&n_failed.id),
            None,
            None,
            false,
        )
        .expect("auto selection returns Ok(None) rather than Err");
        assert!(
            auto_sole_failed.is_none(),
            "sole runtime-Failed homepage node MUST NOT be re-selected in automatic batch mode: {auto_sole_failed:?}"
        );

        // 2. Explicit manual user choice for that same node is STILL preserved as a diagnostic path.
        let manual_pick = resolve_batch_relay_speed_reference_node(
            &[],
            std::slice::from_ref(&n_failed),
            &unavailable,
            &snaps,
            Some(&pool_failed),
            RouteTargetMode::Single,
            Some(&n_failed.id),
            None,
            Some(&n_failed.id),
            false,
        )
        .expect("manual explicit node must remain allowed");
        assert_eq!(manual_pick.as_ref().map(|n| n.id.as_str()), Some("n-tw-failed"));

        // 3. Same raw display name, distinct IDs: `n-tw-failed` is Failed, `n-tw-healthy` is clean ->
        //    auto mode strictly rejects `n-tw-failed` and selects `n-tw-healthy`.
        let both_nodes = vec![n_failed.clone(), n_healthy_same_name.clone()];
        let picked_clean = resolve_batch_relay_speed_reference_node(
            &[],
            &both_nodes,
            &unavailable,
            &snaps,
            Some(&pool_failed),
            RouteTargetMode::Single,
            Some(&n_failed.id),
            None,
            None,
            false,
        )
        .expect("auto selection succeeds");
        assert_eq!(
            picked_clean.as_ref().map(|n| n.id.as_str()),
            Some("n-tw-healthy"),
            "duplicate raw name must still discriminate strictly by node ID"
        );

        // 4. Last remaining healthy candidate enters cooldown (both standard cooldown and L1 stall
        //    cooldown) -> auto mode MUST return Ok(None).
        let mut pool_all_cooldown = pool_failed.clone();
        pool_all_cooldown.record_session_storm_failure(&n_healthy_same_name.id, now);
        let auto_all_cooldown = resolve_batch_relay_speed_reference_node(
            &[],
            &both_nodes,
            &unavailable,
            &snaps,
            Some(&pool_all_cooldown),
            RouteTargetMode::Single,
            Some(&n_failed.id),
            None,
            None,
            false,
        )
        .expect("auto returns Ok(None) when last candidate is in cooldown");
        assert!(
            auto_all_cooldown.is_none(),
            "cooling last candidate MUST NOT be selected as trusted auto reference"
        );

        let mut pool_all_l1 = pool_failed;
        pool_all_l1.record_l1_stall_cooldown(&n_healthy_same_name.id, now);
        let auto_all_l1 = resolve_batch_relay_speed_reference_node(
            &[],
            &both_nodes,
            &unavailable,
            &snaps,
            Some(&pool_all_l1),
            RouteTargetMode::Single,
            Some(&n_failed.id),
            None,
            None,
            false,
        )
        .expect("auto returns Ok(None) when last candidate is in L1 stall cooldown");
        assert!(
            auto_all_l1.is_none(),
            "L1-stall-cooling last candidate MUST NOT be selected as trusted auto reference"
        );
    }
}

