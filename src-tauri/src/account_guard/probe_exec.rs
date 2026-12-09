use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use catcloud_core::core_adapter::binary_resolver::resolve_mihomo_binary;
use catcloud_core::models::{
    ChainDialerTarget, HostRelayAffinity, MAX_EXPLICIT_CHAIN_DIALER_HOPS, MultiGroup,
    PreAccelDispatchStrategy, PreAccelRelay, ProbeDefinition, ProbeResultRecord, ProbeSnapshot,
    ProxyNode, resolve_group_chain_relay_node,
};
use catcloud_core::preaccel::{NodePreAccelTarget, resolve_node_preaccel_target};
use catcloud_core::probe::account_guard::{
    AccountGuardNodeCheckReport, AccountGuardProbeConfig, AccountGuardService,
    AccountGuardVerdict, run_account_guard_probe_for_node_with_config,
};
use catcloud_core::probe::{
    DEFAULT_READY_TIMEOUT, IsolatedChainContext, IsolatedProbeCore, build_isolated_http_client,
};
use catcloud_core::strategy::health_pool::RuntimeDualHealth;
use chrono::Utc;
use tauri::{AppHandle, Emitter};

use crate::commands::{self, AccountGuardStatusDto, AppState, EVENT_ACCOUNT_GUARD};

use super::policy::{
    evaluate_pre_switch_fresh_snapshot, google_home_passes_for_snapshot,
    resolve_pre_switch_fallback_outcome,
};
use super::{
    ACCOUNT_GUARD_HIGH_THROUGHPUT_THRESHOLD_BPS, ACCOUNT_GUARD_HIGH_THROUGHPUT_WINDOW_MS,
    ACCOUNT_GUARD_PER_REQ_TIMEOUT_SECS, ACCOUNT_GUARD_PROBE_CONCURRENCY,
    ACCOUNT_GUARD_PRUNE_KEEP_PER_PROBE, PreSwitchVerifyOutcome,
};

pub(super) fn is_high_throughput_busy(st: &AppState) -> bool {
    let cached = st
        .cached_metrics
        .read()
        .map(|g| *g)
        .unwrap_or_default();
    if cached.up_bps.max(cached.down_bps) >= ACCOUNT_GUARD_HIGH_THROUGHPUT_THRESHOLD_BPS {
        return true;
    }
    let now_ms = Utc::now().timestamp_millis();
    let cutoff_ms = now_ms.saturating_sub(ACCOUNT_GUARD_HIGH_THROUGHPUT_WINDOW_MS);
    let (peak_up, peak_down) = st.telemetry.traffic_peak_since(cutoff_ms);
    peak_up.max(peak_down) >= ACCOUNT_GUARD_HIGH_THROUGHPUT_THRESHOLD_BPS
}

pub(crate) fn load_preaccel_probe_plan(
    st: &AppState,
    cfg: &catcloud_core::models::AppConfig,
) -> (Vec<PreAccelRelay>, PreAccelDispatchStrategy) {
    if !cfg.preaccel.enabled {
        return (Vec::new(), cfg.preaccel.dispatch_strategy);
    }
    let mut enabled_relays = st
        .storage
        .lock()
        .ok()
        .and_then(|db| db.list_preaccel_relays(true).ok())
        .unwrap_or_default();
    enabled_relays.retain(|r| !r.server.trim().is_empty() && r.port > 0);
    enabled_relays.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
    if let Some(aid) = cfg
        .preaccel
        .active_relay_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(pos) = enabled_relays.iter().position(|r| r.id == aid) {
            let chosen = enabled_relays.remove(pos);
            enabled_relays.insert(0, chosen);
        }
    }
    let host_sel = catcloud_core::preaccel::select_physical_host_relays(&enabled_relays);
    let has_valid_active = commands::has_existing_enabled_active_relay(
        cfg.preaccel.active_relay_id.as_deref(),
        &enabled_relays,
    );
    let lb_active = commands::is_preaccel_pool_lb_effective(
        cfg.preaccel.dispatch_strategy,
        cfg.preaccel.active_relay_id.as_deref(),
        &enabled_relays,
        host_sel.distinct_host_count,
    );
    let dispatch = if lb_active {
        cfg.preaccel.dispatch_strategy
    } else if cfg.preaccel.dispatch_strategy == PreAccelDispatchStrategy::Auto && has_valid_active {
        PreAccelDispatchStrategy::Fallback
    } else {
        cfg.preaccel.dispatch_strategy
    };
    (enabled_relays, dispatch)
}

/// Partitioned isolated-probe batch carrying its effective domestic pre-acceleration relay pool
/// and a per-bucket [`IsolatedChainContext`] whose upstream entry-relay copies reflect any active
/// per-host affinity override (while NEVER forcing `preaccel_override = Some(true)` on a chained
/// landing node itself).
pub(crate) struct PreaccelChainProbeBucket<T> {
    pub(crate) relays: Vec<PreAccelRelay>,
    pub(crate) strategy: PreAccelDispatchStrategy,
    pub(crate) items: Vec<(ProxyNode, T)>,
    pub(crate) chain_ctx: IsolatedChainContext,
}

/// Resolve the outermost non-chained upstream relay node (within `MAX_EXPLICIT_CHAIN_DIALER_HOPS`)
/// that actually carries domestic `:443` traffic for a `chain_dialer` landing node.
pub(crate) fn resolve_chain_entry_relay_node<'a>(
    node: &'a ProxyNode,
    nodes_by_id: &HashMap<&str, &'a ProxyNode>,
    groups_by_id: &HashMap<&str, &'a MultiGroup>,
) -> Option<&'a ProxyNode> {
    let mut target = node.chain_dialer.as_ref()?;
    let mut visiting: HashSet<&str> = HashSet::new();
    if !node.id.trim().is_empty() {
        visiting.insert(node.id.as_str());
    }
    for _ in 0..MAX_EXPLICIT_CHAIN_DIALER_HOPS {
        let next_node: &'a ProxyNode = match target {
            ChainDialerTarget::Node { node_id } => {
                let tid = node_id.trim();
                if tid.is_empty() || visiting.contains(tid) {
                    return None;
                }
                let &n = nodes_by_id.get(tid)?;
                if !n.enabled {
                    return None;
                }
                n
            }
            ChainDialerTarget::Group { group_id } => {
                let gid = group_id.trim();
                if gid.is_empty() {
                    return None;
                }
                let &g = groups_by_id.get(gid)?;
                resolve_group_chain_relay_node(g, nodes_by_id, &visiting)?
            }
        };
        if let Some(ref upstream) = next_node.chain_dialer {
            visiting.insert(next_node.id.as_str());
            target = upstream;
        } else {
            return Some(next_node);
        }
    }
    None
}

/// Partition isolated-probe target nodes by the effective domestic `:443` pre-acceleration relay
/// affinity of the node that actually exits domestic `:443`:
/// - For non-chained nodes, inspect `node` directly and apply affinity override to `probe_node`.
/// - For chained landing nodes (`node.chain_dialer.is_some()`), NEVER set
///   `preaccel_override = Some(true)` or clear `entry_direct_verified` on the landing node itself;
///   instead resolve the underlying upstream entry relay node (up to 2 explicit hops via
///   [`resolve_group_chain_relay_node`]), bucket by that entry relay's affinity relays, and apply
///   the affinity override to that entry relay's copy inside the bucket's `chain_ctx.extra_nodes`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn partition_probe_nodes_with_chain_affinity<'a, T: Clone>(
    items: &'a [(ProxyNode, T)],
    all_nodes: &'a [ProxyNode],
    all_groups: &'a [MultiGroup],
    preaccel_relays: &[PreAccelRelay],
    default_strategy: PreAccelDispatchStrategy,
    skip_443_native: bool,
    host_affinities: Option<&HashMap<String, HostRelayAffinity>>,
) -> Vec<PreaccelChainProbeBucket<T>> {
    let mut nodes_by_id: HashMap<&'a str, &'a ProxyNode> =
        HashMap::with_capacity(all_nodes.len() + items.len());
    for n in all_nodes {
        if !n.id.trim().is_empty() {
            nodes_by_id.insert(n.id.as_str(), n);
        }
    }
    for (n, _) in items {
        if !n.id.trim().is_empty() {
            nodes_by_id.entry(n.id.as_str()).or_insert(n);
        }
    }
    let groups_by_id: HashMap<&'a str, &'a MultiGroup> = all_groups
        .iter()
        .filter(|g| !g.id.trim().is_empty())
        .map(|g| (g.id.as_str(), g))
        .collect();

    struct RawBucket<T> {
        key: Option<Vec<String>>,
        relays: Vec<PreAccelRelay>,
        strategy: PreAccelDispatchStrategy,
        items: Vec<(ProxyNode, T)>,
        affinity_override_node_ids: HashSet<String>,
    }

    let mut raw_buckets: Vec<RawBucket<T>> = Vec::new();
    for (node, payload) in items {
        if node.chain_dialer.is_some() {
            let entry_affinity = if !preaccel_relays.is_empty() {
                resolve_chain_entry_relay_node(node, &nodes_by_id, &groups_by_id).and_then(
                    |entry_node| {
                        match resolve_node_preaccel_target(
                            entry_node,
                            skip_443_native,
                            preaccel_relays,
                            host_affinities,
                        ) {
                            NodePreAccelTarget::AffinityRelays(aff_relays) => {
                                Some((entry_node.id.clone(), aff_relays))
                            }
                            _ => None,
                        }
                    },
                )
            } else {
                None
            };

            // NEVER mutate `preaccel_override` or `entry_direct_verified` on chained landing nodes.
            let probe_node = node.clone();
            if let Some((entry_id, aff_relays)) = entry_affinity {
                let key: Option<Vec<String>> =
                    Some(aff_relays.iter().map(|r| r.id.clone()).collect());
                if let Some(bucket) = raw_buckets.iter_mut().find(|b| b.key == key) {
                    bucket.affinity_override_node_ids.insert(entry_id);
                    bucket.items.push((probe_node, payload.clone()));
                } else {
                    let mut override_ids = HashSet::new();
                    override_ids.insert(entry_id);
                    raw_buckets.push(RawBucket {
                        key,
                        relays: aff_relays.into_iter().cloned().collect(),
                        strategy: PreAccelDispatchStrategy::Fallback,
                        items: vec![(probe_node, payload.clone())],
                        affinity_override_node_ids: override_ids,
                    });
                }
            } else if let Some(bucket) = raw_buckets.iter_mut().find(|b| b.key.is_none()) {
                bucket.items.push((probe_node, payload.clone()));
            } else {
                raw_buckets.push(RawBucket {
                    key: None,
                    relays: preaccel_relays.to_vec(),
                    strategy: default_strategy,
                    items: vec![(probe_node, payload.clone())],
                    affinity_override_node_ids: HashSet::new(),
                });
            }
        } else if !preaccel_relays.is_empty()
            && let NodePreAccelTarget::AffinityRelays(aff_relays) = resolve_node_preaccel_target(
                node,
                skip_443_native,
                preaccel_relays,
                host_affinities,
            )
        {
            let key: Option<Vec<String>> =
                Some(aff_relays.iter().map(|r| r.id.clone()).collect());
            // Clone with `entry_direct_verified = false` and `preaccel_override = Some(true)` so
            // `IsolatedProbeCore` binds this node to its verified affinity relay pool even when
            // `entry_is_cn = 2` is retained in SQLite as the fallback safety net.
            let mut probe_node = node.clone();
            probe_node.entry_direct_verified = false;
            probe_node.preaccel_override = Some(true);
            if let Some(bucket) = raw_buckets.iter_mut().find(|b| b.key == key) {
                bucket.affinity_override_node_ids.insert(probe_node.id.clone());
                bucket.items.push((probe_node, payload.clone()));
            } else {
                let mut override_ids = HashSet::new();
                override_ids.insert(probe_node.id.clone());
                raw_buckets.push(RawBucket {
                    key,
                    relays: aff_relays.into_iter().cloned().collect(),
                    strategy: PreAccelDispatchStrategy::Fallback,
                    items: vec![(probe_node, payload.clone())],
                    affinity_override_node_ids: override_ids,
                });
            }
        } else if let Some(bucket) = raw_buckets.iter_mut().find(|b| b.key.is_none()) {
            bucket.items.push((node.clone(), payload.clone()));
        } else {
            raw_buckets.push(RawBucket {
                key: None,
                relays: preaccel_relays.to_vec(),
                strategy: default_strategy,
                items: vec![(node.clone(), payload.clone())],
                affinity_override_node_ids: HashSet::new(),
            });
        }
    }

    raw_buckets
        .into_iter()
        .map(|bucket| {
            let mut extra_nodes = all_nodes.to_vec();
            if !bucket.affinity_override_node_ids.is_empty() {
                for n in &mut extra_nodes {
                    if bucket.affinity_override_node_ids.contains(&n.id)
                        && n.chain_dialer.is_none()
                    {
                        n.entry_direct_verified = false;
                        n.preaccel_override = Some(true);
                    }
                }
            }
            PreaccelChainProbeBucket {
                relays: bucket.relays,
                strategy: bucket.strategy,
                items: bucket.items,
                chain_ctx: IsolatedChainContext {
                    extra_nodes,
                    extra_groups: all_groups.to_vec(),
                },
            }
        })
        .collect()
}

/// Lightweight single-shot L0 connectivity probe executed alongside L1 account-guard checks
/// inside the same short-lived isolated core. Returns a confirmed `ok = true` `builtin_latency`
/// record on HTTP 204 success (or `None` on failure so transient blips never overwrite DB rows).
async fn probe_lightweight_l0_latency(
    proxy_port: u16,
    node_id: &str,
    probe_defs: &[ProbeDefinition],
    timeout: Duration,
) -> Option<(ProbeResultRecord, u64)> {
    let target_url = probe_defs
        .iter()
        .find(|d| d.id == "builtin_latency")
        .map(|d| d.target_url.trim())
        .filter(|u| !u.is_empty())
        .unwrap_or("https://cp.cloudflare.com/generate_204");
    let client = build_isolated_http_client(proxy_port, timeout).ok()?;
    let started = Instant::now();
    let resp = tokio::time::timeout(timeout, client.get(target_url).send())
        .await
        .ok()?
        .ok()?;
    let status = resp.status().as_u16();
    if status != 204 && !(200..400).contains(&status) {
        return None;
    }
    let elapsed_ms = (started.elapsed().as_secs_f64() * 1000.0).max(1.0);
    let rounded_ms = (elapsed_ms * 100.0).round() / 100.0;
    let rec = ProbeResultRecord {
        node_id: node_id.to_string(),
        probe_id: "builtin_latency".to_string(),
        tested_at: Utc::now().to_rfc3339(),
        ok: true,
        latency_ms: Some(rounded_ms),
        // Leave jitter_ms and loss_pct as None so a single-shot lightweight check never overwrites
        // genuine multi-sample packet loss / jitter recorded by full batch latency probes.
        jitter_ms: None,
        loss_pct: None,
        detail: Some(format!("account_guard_l0_ok(status={status}, ms={rounded_ms:.1})")),
        ..Default::default()
    };
    Some((rec, rounded_ms.round().max(1.0) as u64))
}

/// Probe a small batch of nodes through a single ephemeral `IsolatedProbeCore` honoring the
/// current `cfg.preaccel` routing and `cancel_rx` cancellation signal. Caller MUST hold
/// `st.isolated_probe_lock` before invoking this helper.
pub(super) async fn probe_nodes_batch_locked(
    st: &AppState,
    cfg: &catcloud_core::models::AppConfig,
    nodes_and_services: &[(ProxyNode, Vec<AccountGuardService>, usize)],
    probe_defs: &[ProbeDefinition],
    per_request_timeout: Duration,
    cancel_rx: &mut tokio::sync::watch::Receiver<bool>,
) -> Result<HashMap<String, AccountGuardNodeCheckReport>, String> {
    if nodes_and_services.is_empty() {
        return Ok(HashMap::new());
    }
    if *cancel_rx.borrow() || st.shutting_down.load(Ordering::SeqCst) {
        return Err("cancelled".to_string());
    }

    let extra_candidates = st.extra_binary_candidates();
    let resolution = resolve_mihomo_binary(cfg, &st.paths, &extra_candidates, false)
        .map_err(|e| format!("查找代理核心失败：{e}"))?;
    let Some(mihomo_bin) = resolution.path else {
        return Err("未找到 Mihomo 核心文件，无法执行保号验净".to_string());
    };

    let temp_root = st.paths.runtime_dir.join("probe_sandbox");
    std::fs::create_dir_all(&temp_root).map_err(|e| format!("创建隔离验净目录失败：{e}"))?;

    let (preaccel_relays, dispatch_strategy) = load_preaccel_probe_plan(st, cfg);
    let (all_nodes, all_groups, host_affinities) = st
        .storage
        .lock()
        .ok()
        .map(|db| {
            let nodes = db.list_nodes().unwrap_or_default();
            let groups = db.list_multi_groups().unwrap_or_default();
            let aff = if !preaccel_relays.is_empty() {
                db.list_host_relay_affinities().ok()
            } else {
                None
            };
            (nodes, groups, aff)
        })
        .unwrap_or_default();

    // Partition batch nodes by effective pre-acceleration relay plan (resolving up to 2 explicit
    // `chain_dialer` hops to find the actual domestic-443 entry relay without ever forcing
    // `preaccel_override = Some(true)` on a chained landing node).
    let bucket_inputs: Vec<(ProxyNode, (Vec<AccountGuardService>, usize))> = nodes_and_services
        .iter()
        .map(|(node, services, passes)| (node.clone(), (services.clone(), *passes)))
        .collect();
    let buckets = partition_probe_nodes_with_chain_affinity(
        &bucket_inputs,
        &all_nodes,
        &all_groups,
        &preaccel_relays,
        dispatch_strategy,
        cfg.preaccel.skip_443_native,
        host_affinities.as_ref(),
    );

    let mut out: HashMap<String, AccountGuardNodeCheckReport> =
        HashMap::with_capacity(nodes_and_services.len());

    for bucket in buckets {
        if *cancel_rx.borrow() || st.shutting_down.load(Ordering::SeqCst) {
            return Err("cancelled".to_string());
        }
        let nodes_vec: Vec<ProxyNode> = bucket.items.iter().map(|(n, _)| n.clone()).collect();

        let probe_core = tokio::select! {
            biased;
            _ = cancel_rx.wait_for(|&c| c) => {
                return Err("cancelled".to_string());
            }
            res = IsolatedProbeCore::spawn_with_options_and_preaccel_pool_and_chain(
                &mihomo_bin,
                &temp_root,
                &st.job_guard,
                &nodes_vec,
                &[],
                DEFAULT_READY_TIMEOUT,
                &bucket.relays,
                bucket.strategy,
                cfg.preaccel.lb_strategy,
                cfg.preaccel.skip_443_native,
                Some(&bucket.chain_ctx),
            ) => {
                res.map_err(|e| format!("启动保号隔离探针核失败：{e}"))?
            }
        };

        let mut join_set = tokio::task::JoinSet::new();
        let l0_timeout = per_request_timeout.min(Duration::from_secs(4));
        // Bound concurrent per-node L0+L1 probe fan-out so multi-group full sweeps never overload
        // the 32 MiB GOMEMLIMIT ephemeral Mihomo core.
        let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(
            ACCOUNT_GUARD_PROBE_CONCURRENCY,
        ));
        for (node, (services, google_home_passes)) in &bucket.items {
            let Some(port) = probe_core.port_for_node(&node.id) else {
                continue;
            };
            let nid = node.id.clone();
            let defs = probe_defs.to_vec();
            let svcs = services.clone();
            let probe_cfg = AccountGuardProbeConfig {
                google_home_passes: (*google_home_passes).max(1),
            };
            let sem_c = std::sync::Arc::clone(&sem);
            join_set.spawn(async move {
                let Ok(_permit) = sem_c.acquire_owned().await else {
                    return (nid, Err(catcloud_core::CatError::Process("cancelled".into())), None);
                };
                let (l1_res, l0_res) = tokio::join!(
                    run_account_guard_probe_for_node_with_config(
                        port,
                        &nid,
                        &defs,
                        &svcs,
                        per_request_timeout,
                        probe_cfg,
                    ),
                    probe_lightweight_l0_latency(port, &nid, &defs, l0_timeout),
                );
                (nid, l1_res, l0_res)
            });
        }

        let mut cancelled = false;
        let mut l0_health_by_node: HashMap<String, (RuntimeDualHealth, u64)> = HashMap::new();
        let mut l0_failed_ids: Vec<String> = Vec::new();
        loop {
            tokio::select! {
                biased;
                _ = cancel_rx.wait_for(|&c| c) => {
                    cancelled = true;
                    join_set.abort_all();
                    break;
                }
                next = join_set.join_next() => {
                    match next {
                        Some(Ok((nid, Ok(mut report), l0_res))) => {
                            let l1_conclusive = !matches!(
                                report.verdict,
                                AccountGuardVerdict::Inconclusive { .. }
                            );
                            if let Some((l0_rec, ms)) = l0_res {
                                report.records.push(l0_rec);
                                // Only report `FullHealthy` when BOTH CF L0 and Google/AI L1
                                // returned conclusive non-timeout responses; CF-only reachability
                                // with timed-out Google/AI is half-broken (`Degraded`).
                                let dual_h = if l1_conclusive {
                                    RuntimeDualHealth::FullHealthy
                                } else {
                                    RuntimeDualHealth::Degraded
                                };
                                l0_health_by_node.insert(nid.clone(), (dual_h, ms));
                            } else if !l1_conclusive {
                                l0_failed_ids.push(nid.clone());
                            }
                            out.insert(nid, report);
                        }
                        Some(Ok((nid, Err(err), l0_res))) => {
                            if let Some((_, ms)) = l0_res {
                                l0_health_by_node
                                    .insert(nid.clone(), (RuntimeDualHealth::Degraded, ms));
                            } else {
                                l0_failed_ids.push(nid.clone());
                            }
                            tracing::debug!(node_id = %nid, "account guard probe error: {err}");
                        }
                        Some(Err(_)) => {}
                        None => break,
                    }
                }
            }
        }

        // Feed live L0 connectivity observations back into the runtime health pool so watchdog
        // failover already knows which backups are alive vs unreachable. Only penalize failed
        // backups when at least one sibling in this batch succeeded (guards against local outage).
        let any_l0_ok = !l0_health_by_node.is_empty();
        for (nid, (health, ms)) in l0_health_by_node {
            st.record_node_health_probe(&nid, health, Some(ms as f64));
        }
        if any_l0_ok {
            for nid in l0_failed_ids {
                st.record_node_health_probe(&nid, RuntimeDualHealth::Failed, None);
            }
        }

        let _ = probe_core.shutdown().await;
        if cancelled || st.shutting_down.load(Ordering::SeqCst) {
            return Err("cancelled".to_string());
        }
    }

    Ok(out)
}

/// Persist verified (`Clean` or `RiskDetected`) L1 records into SQLite, prune old rows, and
/// notify frontend views.
/// - `Inconclusive` node verdicts are intentionally NOT persisted so transient network blips
///   never wipe valid green badges.
/// - Within a `RiskDetected` node report, only records that are either `ok == true` OR belong to
///   `failed_services` (confirmed denial) are persisted, so a sibling service that coincidentally
///   hit a transient `request_failed` timeout during the same round is never written as red.
pub(super) fn persist_confirmed_reports(
    app: &AppHandle,
    st: &AppState,
    reports: &HashMap<String, AccountGuardNodeCheckReport>,
) -> usize {
    let mut written = 0usize;
    if let Ok(db) = st.storage.lock() {
        for report in reports.values() {
            match &report.verdict {
                AccountGuardVerdict::Inconclusive { .. } => {
                    // Never write inconclusive L1 records, but DO persist a confirmed ok L0
                    // connectivity sample collected in the same pass.
                    for rec in &report.records {
                        if rec.ok
                            && rec.probe_id == "builtin_latency"
                            && db.insert_probe_result(rec).is_ok()
                        {
                            written += 1;
                        }
                    }
                }
                AccountGuardVerdict::Clean { .. } => {
                    for rec in &report.records {
                        if rec.ok && db.insert_probe_result(rec).is_ok() {
                            written += 1;
                        }
                    }
                }
                AccountGuardVerdict::RiskDetected { failed_services, .. } => {
                    let failed_probe_ids: HashSet<&'static str> = failed_services
                        .iter()
                        .filter_map(|s| AccountGuardService::from_token(s))
                        .map(|svc| svc.probe_id())
                        .collect();
                    for rec in &report.records {
                        let confirmed_record = rec.ok
                            || failed_probe_ids.contains(rec.probe_id.as_str())
                            || rec.ip_risk_level.as_deref() == Some("proxy_risk");
                        if confirmed_record && db.insert_probe_result(rec).is_ok() {
                            written += 1;
                        }
                    }
                }
            }
        }
        if written > 0 {
            let _ = db.prune_old_probe_results(ACCOUNT_GUARD_PRUNE_KEEP_PER_PROBE);
        }
    }
    // Any node that just completed a real live L1 `Clean` verification immediately clears its
    // independent L1 TLS-stall cooldown (never while holding `st.storage` lock).
    for (nid, report) in reports {
        if matches!(report.verdict, AccountGuardVerdict::Clean { .. }) {
            st.clear_node_l1_stall_cooldown(nid);
        }
    }
    if written > 0 {
        commands::emit_nodes_updated(app);
    }
    written
}

pub(super) fn emit_guard_status(app: &AppHandle, st: &AppState, status: AccountGuardStatusDto) {
    st.set_account_guard_status(status.clone());
    let _ = app.emit(EVENT_ACCOUNT_GUARD, &status);
}

/// RAII guard that clears `st.account_guard_cancel_tx` when an isolated probe scope exits
/// (including early return, timeout, or cancellation).
pub(super) struct CancelSlotGuard<'a> {
    pub(super) st: &'a AppState,
}

impl Drop for CancelSlotGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut slot) = self.st.account_guard_cancel_tx.lock() {
            *slot = None;
        }
    }
}

/// Bounded pre-switch cleanliness check invoked by `watchdog` BEFORE switching failover traffic
/// onto a candidate backup node. Uses the 0 ms fast path when a fresh L1 snapshot already exists
/// (e.g. pre-warmed by the background guard) without spawning an isolated probe core.
pub async fn verify_candidate_clean_before_switch(
    app: &AppHandle,
    st: &AppState,
    group: &MultiGroup,
    candidate: &ProxyNode,
    existing_snap: Option<&ProbeSnapshot>,
    budget: Duration,
) -> PreSwitchVerifyOutcome {
    verify_candidate_clean_before_switch_inner(
        app,
        st,
        group,
        candidate,
        existing_snap,
        budget,
        false,
    )
    .await
}

/// Strict live pre-switch cleanliness gate used by `WatchdogFailoverTrigger::L1StallBlackhole`:
/// always performs a real isolated L1 verification regardless of `cfg.account_guard.pre_switch_verify`
/// and never returns `Clean` from a cached 0 ms snapshot (still short-circuiting known `RiskDetected`
/// candidates immediately to save probe time).
pub async fn verify_candidate_clean_before_switch_strict_live(
    app: &AppHandle,
    st: &AppState,
    group: &MultiGroup,
    candidate: &ProxyNode,
    existing_snap: Option<&ProbeSnapshot>,
    budget: Duration,
) -> PreSwitchVerifyOutcome {
    verify_candidate_clean_before_switch_inner(
        app,
        st,
        group,
        candidate,
        existing_snap,
        budget,
        true,
    )
    .await
}

pub(super) fn format_pre_switch_inconclusive_reason(
    cause: &str,
    force_live_probe: bool,
) -> String {
    if force_live_probe {
        format!("{cause}，严格实时验净未通过，拒绝切入")
    } else {
        format!("{cause}，放行应急切优并在切入后立即补验")
    }
}

async fn verify_candidate_clean_before_switch_inner(
    app: &AppHandle,
    st: &AppState,
    group: &MultiGroup,
    candidate: &ProxyNode,
    existing_snap: Option<&ProbeSnapshot>,
    budget: Duration,
    force_live_probe: bool,
) -> PreSwitchVerifyOutcome {
    let cfg = st.snapshot_config();
    if !force_live_probe && (!cfg.account_guard.enabled || !cfg.account_guard.pre_switch_verify) {
        return PreSwitchVerifyOutcome::Clean;
    }
    let required_services = AccountGuardService::collect_from_tokens_and_gates(
        &cfg.account_guard.protected_services,
        &group.hard_gates,
    );
    let now_utc = Utc::now();

    // Always re-read the freshest snapshot from SQLite so a concurrent background guard write
    // (e.g., marking `google_clean = false` 1–2s earlier) is NEVER shadowed by a stale in-memory
    // snapshot held by `watchdog`.
    let db_snap = match st.storage.lock() {
        Ok(db) => db.get_probe_snapshot(&candidate.id, None).ok().flatten(),
        Err(err) => {
            tracing::warn!("pre-switch verify failed to lock storage for fresh snapshot: {err}");
            None
        }
    };
    let effective_snap = db_snap.as_ref().or(existing_snap);

    // Fast path (0 ms): reuse fresh L1 snapshot (enforcing 24h chronic-dirty guard).
    // Under `force_live_probe`, still short-circuit explicit `RiskDetected` immediately while
    // requiring a real live isolated L1 check before ever returning `Clean`.
    if let Some(outcome) = evaluate_pre_switch_fresh_snapshot(
        effective_snap,
        &required_services,
        cfg.account_guard.stale_snapshot_min,
        now_utc,
    ) {
        if !force_live_probe || matches!(outcome, PreSwitchVerifyOutcome::RiskDetected { .. }) {
            return outcome;
        }
    }

    if st.shutting_down.load(Ordering::SeqCst)
        || st.probe_running.load(Ordering::SeqCst)
        || budget < Duration::from_secs(2)
    {
        st.wake_account_guard();
        return resolve_pre_switch_fallback_outcome(
            effective_snap,
            &required_services,
            format_pre_switch_inconclusive_reason(
                "隔离测速通道忙碌或预算不足",
                force_live_probe,
            ),
        );
    }

    // Preempt any in-flight low-priority background `pool_maintenance` L2 probe immediately so
    // urgent watchdog failover pre-switch verification does not time out waiting on the lock.
    st.cancel_in_flight_pool_maintenance();

    let started = Instant::now();
    let lock_wait = if force_live_probe {
        budget.min(Duration::from_millis(2500))
    } else {
        budget.min(Duration::from_millis(1200))
    };
    let Ok(_iso_guard) = tokio::time::timeout(lock_wait, st.isolated_probe_lock.lock()).await
    else {
        st.wake_account_guard();
        return resolve_pre_switch_fallback_outcome(
            effective_snap,
            &required_services,
            format_pre_switch_inconclusive_reason("隔离探针锁忙碌", force_live_probe),
        );
    };

    if st.shutting_down.load(Ordering::SeqCst) || st.probe_running.load(Ordering::SeqCst) {
        return resolve_pre_switch_fallback_outcome(
            effective_snap,
            &required_services,
            format_pre_switch_inconclusive_reason(
                "隔离测速已切换至其他任务",
                force_live_probe,
            ),
        );
    }

    // Re-check SQLite once more after acquiring `isolated_probe_lock`: if the background guard
    // just finished probing this candidate while we waited on the lock, honor its fresh verdict
    // immediately at 0 ms without spawning another isolated core (unless `force_live_probe`
    // requires live verification to return `Clean`).
    let post_lock_db_snap = match st.storage.lock() {
        Ok(db) => db.get_probe_snapshot(&candidate.id, None).ok().flatten(),
        Err(err) => {
            tracing::warn!("pre-switch verify post-lock storage read failed: {err}");
            None
        }
    };
    let effective_snap = post_lock_db_snap.as_ref().or(effective_snap);
    if let Some(outcome) = evaluate_pre_switch_fresh_snapshot(
        effective_snap,
        &required_services,
        cfg.account_guard.stale_snapshot_min,
        Utc::now(),
    ) {
        if !force_live_probe || matches!(outcome, PreSwitchVerifyOutcome::RiskDetected { .. }) {
            return outcome;
        }
    }

    let remaining = budget.saturating_sub(started.elapsed());
    if remaining < Duration::from_millis(1500) {
        st.wake_account_guard();
        return resolve_pre_switch_fallback_outcome(
            effective_snap,
            &required_services,
            format_pre_switch_inconclusive_reason("切前验净剩余时间不足", force_live_probe),
        );
    }

    let probe_defs = st
        .storage
        .lock()
        .ok()
        .and_then(|db| db.list_probe_definitions().ok())
        .unwrap_or_default();

    // Register cancellation channel into `st.account_guard_cancel_tx` so stop_core / exit /
    // batch probes can abort this pre-switch probe immediately AND so a budget deadline triggers
    // graceful `probe_core.shutdown().await` instead of abruptly dropping the future.
    let (cancel_tx, mut cancel_rx) = tokio::sync::watch::channel(false);
    let cancel_tx_for_timer = cancel_tx.clone();
    if let Ok(mut slot) = st.account_guard_cancel_tx.lock() {
        *slot = Some(cancel_tx);
    }
    let _cancel_slot_guard = CancelSlotGuard { st };

    let deadline_task = tokio::spawn(async move {
        tokio::time::sleep(remaining).await;
        let _ = cancel_tx_for_timer.send(true);
    });

    let home_passes = google_home_passes_for_snapshot(effective_snap);
    let per_req = if home_passes >= 3 {
        remaining.min(Duration::from_secs(10))
    } else if force_live_probe {
        remaining.min(Duration::from_secs(ACCOUNT_GUARD_PER_REQ_TIMEOUT_SECS))
    } else {
        remaining.min(Duration::from_secs(4))
    };
    let batch = vec![(candidate.clone(), required_services.clone(), home_passes)];
    let probe_res =
        probe_nodes_batch_locked(st, &cfg, &batch, &probe_defs, per_req, &mut cancel_rx).await;
    deadline_task.abort();

    match probe_res {
        Ok(reports) => {
            persist_confirmed_reports(app, st, &reports);
            match reports.get(&candidate.id).map(|r| &r.verdict) {
                Some(AccountGuardVerdict::Clean { .. }) => PreSwitchVerifyOutcome::Clean,
                Some(AccountGuardVerdict::RiskDetected { reasons, .. }) => {
                    PreSwitchVerifyOutcome::RiskDetected {
                        reasons: reasons.clone(),
                    }
                }
                _ => {
                    st.wake_account_guard();
                    resolve_pre_switch_fallback_outcome(
                        effective_snap,
                        &required_services,
                        format_pre_switch_inconclusive_reason(
                            "切前验净结果未明",
                            force_live_probe,
                        ),
                    )
                }
            }
        }
        Err(_) => {
            st.wake_account_guard();
            resolve_pre_switch_fallback_outcome(
                effective_snap,
                &required_services,
                format_pre_switch_inconclusive_reason(
                    "切前验净超时或被取消",
                    force_live_probe,
                ),
            )
        }
    }
}
