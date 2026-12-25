use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use catcloud_core::models::RouteTargetMode;
use catcloud_core::strategy::health_pool::RuntimeDualHealth;

use crate::commands::{self, AppState};

use super::policy::{
    DualProbeHealth, classify_dual_probe_health, is_watchdog_high_throughput,
    should_run_high_throughput_recovery_refresh, snapshot_node_in_cooldown,
    snapshot_node_needs_high_throughput_recovery,
};
use super::{
    WATCHDOG_ACTIVE_PROBE_TIMEOUT_MS, WATCHDOG_PROBE_PRIMARY_URL, WATCHDOG_PROBE_SECONDARY_URL,
    WATCHDOG_RETRY_DELAY_MS,
};

async fn probe_compiled_proxy_delay_url(
    http_client: &reqwest::Client,
    ctrl_host: &str,
    port: u16,
    secret: &str,
    compiled_proxy: &str,
    probe_url: &str,
    timeout_ms: u64,
) -> Option<u64> {
    let encoded_proxy = commands::percent_encode_path_segment(compiled_proxy);
    let encoded_url = commands::percent_encode_path_segment(probe_url);
    let delay_url = format!(
        "http://{ctrl_host}:{port}/proxies/{encoded_proxy}/delay?url={encoded_url}&timeout={timeout_ms}"
    );
    let mut req = http_client.get(&delay_url);
    if !secret.trim().is_empty() {
        req = req.bearer_auth(secret);
    }
    match req.send().await {
        Ok(resp) if resp.status().is_success() => resp
            .json::<serde_json::Value>()
            .await
            .ok()
            .and_then(|v| v.get("delay").and_then(|d| d.as_u64()))
            .filter(|&delay| delay > 0),
        _ => None,
    }
}

/// Detailed dual-origin 204 probe receipt retaining per-origin raw delays so chronic-degradation
/// logic can verify that BOTH independent origins are slow (or both fast on a standby) instead of
/// being fooled by single-origin skew in the integer average.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct DualProbeReceipt {
    pub health: DualProbeHealth,
    pub primary_ms: Option<u64>,
    pub secondary_ms: Option<u64>,
}

pub(super) async fn probe_compiled_proxy_dual_health_detailed(
    http_client: &reqwest::Client,
    ctrl_host: &str,
    port: u16,
    secret: &str,
    compiled_proxy: &str,
    timeout_ms: u64,
) -> DualProbeReceipt {
    let (primary_ms, secondary_ms) = tokio::join!(
        probe_compiled_proxy_delay_url(
            http_client,
            ctrl_host,
            port,
            secret,
            compiled_proxy,
            WATCHDOG_PROBE_PRIMARY_URL,
            timeout_ms,
        ),
        probe_compiled_proxy_delay_url(
            http_client,
            ctrl_host,
            port,
            secret,
            compiled_proxy,
            WATCHDOG_PROBE_SECONDARY_URL,
            timeout_ms,
        ),
    );
    DualProbeReceipt {
        health: classify_dual_probe_health(primary_ms, secondary_ms),
        primary_ms,
        secondary_ms,
    }
}

pub(super) async fn probe_compiled_proxy_dual_health(
    http_client: &reqwest::Client,
    ctrl_host: &str,
    port: u16,
    secret: &str,
    compiled_proxy: &str,
    timeout_ms: u64,
) -> DualProbeHealth {
    probe_compiled_proxy_dual_health_detailed(
        http_client,
        ctrl_host,
        port,
        secret,
        compiled_proxy,
        timeout_ms,
    )
    .await
    .health
}

/// Retry-before-penalize dual 204 health check returning both the aggregate `DualProbeHealth` and
/// per-origin raw timings from the decisive pass.
pub(super) async fn probe_compiled_proxy_dual_health_with_retry_detailed(
    http_client: &reqwest::Client,
    ctrl_host: &str,
    port: u16,
    secret: &str,
    compiled_proxy: &str,
    timeout_ms: u64,
    shutting_down: &std::sync::atomic::AtomicBool,
) -> DualProbeReceipt {
    let first = probe_compiled_proxy_dual_health_detailed(
        http_client,
        ctrl_host,
        port,
        secret,
        compiled_proxy,
        timeout_ms,
    )
    .await;
    if matches!(first.health, DualProbeHealth::FullHealthy(_))
        || shutting_down.load(Ordering::SeqCst)
    {
        return first;
    }
    tokio::time::sleep(Duration::from_millis(WATCHDOG_RETRY_DELAY_MS)).await;
    if shutting_down.load(Ordering::SeqCst) {
        return first;
    }
    probe_compiled_proxy_dual_health_detailed(
        http_client,
        ctrl_host,
        port,
        secret,
        compiled_proxy,
        timeout_ms,
    )
    .await
}

/// Retry-before-penalize dual 204 health check:
/// - If the initial probe returns `FullHealthy`, return immediately.
/// - If the initial probe returns `Degraded` or `TotalFailure`, wait 1500ms and re-verify once.
///   A 2/2 `FullHealthy` re-check is treated as transient jitter (refreshes latency, zero penalty).
pub(super) async fn probe_compiled_proxy_dual_health_with_retry(
    http_client: &reqwest::Client,
    ctrl_host: &str,
    port: u16,
    secret: &str,
    compiled_proxy: &str,
    timeout_ms: u64,
    shutting_down: &std::sync::atomic::AtomicBool,
) -> DualProbeHealth {
    probe_compiled_proxy_dual_health_with_retry_detailed(
        http_client,
        ctrl_host,
        port,
        secret,
        compiled_proxy,
        timeout_ms,
        shutting_down,
    )
    .await
    .health
}

/// Probe a small batch of member nodes with bounded concurrency (<= 2) and retry-before-penalize,
/// aborting immediately if shutdown, isolated speed probes, or high-throughput traffic starts.
#[allow(clippy::too_many_arguments)]
pub(super) async fn probe_node_batch_bounded(
    st: &AppState,
    http_client: &reqwest::Client,
    ctrl_host: &str,
    port: u16,
    secret: &str,
    targets: &[(String, String)],
    timeout_ms: u64,
) -> Vec<(String, DualProbeHealth)> {
    let mut results = Vec::with_capacity(targets.len());
    for chunk in targets.chunks(2) {
        if st.shutting_down.load(Ordering::SeqCst)
            || st.probe_running.load(Ordering::SeqCst)
            || is_watchdog_high_throughput(st)
        {
            break;
        }
        match chunk {
            [(id0, proxy0)] => {
                let h0 = probe_compiled_proxy_dual_health_with_retry(
                    http_client,
                    ctrl_host,
                    port,
                    secret,
                    proxy0,
                    timeout_ms,
                    &st.shutting_down,
                )
                .await;
                if !st.shutting_down.load(Ordering::SeqCst)
                    && !st.probe_running.load(Ordering::SeqCst)
                    && !is_watchdog_high_throughput(st)
                {
                    results.push((id0.clone(), h0));
                }
            }
            [(id0, proxy0), (id1, proxy1)] => {
                let (h0, h1) = tokio::join!(
                    probe_compiled_proxy_dual_health_with_retry(
                        http_client,
                        ctrl_host,
                        port,
                        secret,
                        proxy0,
                        timeout_ms,
                        &st.shutting_down,
                    ),
                    probe_compiled_proxy_dual_health_with_retry(
                        http_client,
                        ctrl_host,
                        port,
                        secret,
                        proxy1,
                        timeout_ms,
                        &st.shutting_down,
                    ),
                );
                if !st.shutting_down.load(Ordering::SeqCst)
                    && !st.probe_running.load(Ordering::SeqCst)
                    && !is_watchdog_high_throughput(st)
                {
                    results.push((id0.clone(), h0));
                    results.push((id1.clone(), h1));
                }
            }
            _ => {}
        }
    }
    results
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn maybe_refresh_stale_unhealthy_active_nodes_during_high_throughput(
    app_h: &tauri::AppHandle,
    st: &AppState,
    cfg: &catcloud_core::models::AppConfig,
    http_client: &reqwest::Client,
    ctrl_host: &str,
    controller_port: u16,
    secret: &str,
    last_refresh_at: &mut HashMap<String, Instant>,
    failed_group_backoff_until: &mut HashMap<String, Instant>,
) {
    let (round_version, topology) = st.routing_snapshot();
    let targets: Vec<(String, String, Vec<String>)> = st
        .storage
        .lock()
        .ok()
        .map(|db| {
            let nodes = db.list_node_summaries().unwrap_or_default();
            if nodes.is_empty() {
                return Vec::new();
            }
            let mut out: Vec<(String, String, Vec<String>)> = Vec::new();
            let mut index_by_node: HashMap<String, usize> = HashMap::new();
            if cfg.route_mode == RouteTargetMode::Single {
                let active = cfg
                    .active_single_node_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .and_then(|id| nodes.iter().find(|n| n.id == id && n.enabled))
                    .or_else(|| nodes.iter().find(|n| n.enabled));
                if let Some(node) = active {
                    let compiled = st.resolve_compiled_proxy_name(&node.id, &node.name);
                    index_by_node.insert(node.id.clone(), out.len());
                    out.push((node.id.clone(), compiled, Vec::new()));
                }
            }
            let groups = db.list_multi_groups().unwrap_or_default();
            let primary_gid = if cfg.route_mode == RouteTargetMode::Group {
                commands::resolve_verified_primary_group_id(cfg, &groups, &[], Some(&topology))
            } else {
                None
            };
            for g in &groups {
                let is_primary = primary_gid.as_deref() == Some(g.id.as_str());
                if !(is_primary || g.independent_routing || super::route_guard::pure_front(&topology, g)) {
                    continue;
                }
                if let Some(active_node) =
                    commands::resolve_valid_group_active_node_summary(g, &nodes)
                {
                    if let Some(&idx) = index_by_node.get(&active_node.id) {
                        if !out[idx].2.contains(&g.id) {
                            out[idx].2.push(g.id.clone());
                        }
                    } else {
                        let compiled = st
                            .resolve_compiled_proxy_name(&active_node.id, &active_node.name);
                        index_by_node.insert(active_node.id.clone(), out.len());
                        out.push((active_node.id.clone(), compiled, vec![g.id.clone()]));
                    }
                }
            }
            out
        })
        .unwrap_or_default();

    let now = Instant::now();
    let active_ids: HashSet<&str> = targets.iter().map(|(id, _, _)| id.as_str()).collect();
    last_refresh_at.retain(|id, _| active_ids.contains(id.as_str()));

    let mut refreshed_any = false;
    for (node_id, compiled_proxy, group_ids) in targets {
        if st.shutting_down.load(Ordering::SeqCst) || st.probe_running.load(Ordering::SeqCst) {
            break;
        }
        let needs_recovery = snapshot_node_needs_high_throughput_recovery(st, &node_id);
        if !should_run_high_throughput_recovery_refresh(
            needs_recovery,
            last_refresh_at.get(&node_id).copied(),
            now,
        ) {
            continue;
        }
        last_refresh_at.insert(node_id.clone(), now);
        // Single-shot read-only probe (no retries, no penalty on failure): clears stale
        // Mihomo Controller `alive=false` and advances CatCloud `NodeHealthPool` recovery streak
        // / probation cleanly back to `"healthy"` without interrupting live transfers.
        let health = probe_compiled_proxy_dual_health(
            http_client,
            ctrl_host,
            controller_port,
            secret,
            &compiled_proxy,
            WATCHDOG_ACTIVE_PROBE_TIMEOUT_MS,
        )
        .await;
        if let DualProbeHealth::FullHealthy(avg_ms) = health {
            if !st.is_routing_version(round_version) || !super::route_guard::usable(&topology, &node_id) {
                continue;
            }
            st.record_node_health_probe(
                &node_id,
                RuntimeDualHealth::FullHealthy,
                Some(avg_ms as f64),
            );
            let after_now = Instant::now();
            if !snapshot_node_in_cooldown(st, &node_id, after_now) {
                for gid in &group_ids {
                    failed_group_backoff_until.remove(gid);
                    st.set_group_backoff_until(gid, None);
                }
            }
            refreshed_any = true;
            tracing::info!(
                node_id = %node_id,
                proxy = %compiled_proxy,
                delay_ms = avg_ms,
                "group strategy watchdog progressed stale unhealthy recovery via read-only high-throughput probe"
            );
        }
    }
    if refreshed_any {
        commands::emit_runtime_snapshot(app_h, st);
        commands::refresh_tray(app_h, st);
    }
}
