use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use catcloud_core::core_adapter::binary_resolver::resolve_mihomo_binary;
use catcloud_core::models::{
    MultiGroup, PreAccelDispatchStrategy, PreAccelRelay, ProbeDefinition, ProbeSnapshot, ProxyNode,
};
use catcloud_core::preaccel::{NodePreAccelTarget, resolve_node_preaccel_target};
use catcloud_core::probe::account_guard::{
    AccountGuardNodeCheckReport, AccountGuardProbeConfig, AccountGuardService,
    AccountGuardVerdict, run_account_guard_probe_for_node_with_config,
};
use catcloud_core::probe::{DEFAULT_READY_TIMEOUT, IsolatedProbeCore};
use chrono::Utc;
use tauri::{AppHandle, Emitter};

use crate::commands::{self, AccountGuardStatusDto, AppState, EVENT_ACCOUNT_GUARD};

use super::policy::{
    evaluate_pre_switch_fresh_snapshot, google_home_passes_for_snapshot,
    resolve_pre_switch_fallback_outcome,
};
use super::{
    ACCOUNT_GUARD_HIGH_THROUGHPUT_THRESHOLD_BPS, ACCOUNT_GUARD_HIGH_THROUGHPUT_WINDOW_MS,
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

fn load_preaccel_probe_plan(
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
    let host_affinities = if !preaccel_relays.is_empty() {
        st.storage
            .lock()
            .ok()
            .and_then(|db| db.list_host_relay_affinities().ok())
    } else {
        None
    };

    // Partition batch nodes by effective pre-acceleration relay plan:
    // nodes with active enabled per-host affinity relays are probed through their affinity relays
    // instead of blindly wrapping through the default global primary relay pool.
    let mut buckets: Vec<(
        Option<Vec<String>>,
        Vec<PreAccelRelay>,
        PreAccelDispatchStrategy,
        Vec<(ProxyNode, Vec<AccountGuardService>, usize)>,
    )> = Vec::new();
    for (node, services, google_home_passes) in nodes_and_services {
        if !preaccel_relays.is_empty()
            && let NodePreAccelTarget::AffinityRelays(aff_relays) = resolve_node_preaccel_target(
                node,
                cfg.preaccel.skip_443_native,
                &preaccel_relays,
                host_affinities.as_ref(),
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
            if let Some(bucket) = buckets.iter_mut().find(|b| b.0 == key) {
                bucket.3.push((probe_node, services.clone(), *google_home_passes));
            } else {
                let relays_owned: Vec<PreAccelRelay> =
                    aff_relays.into_iter().cloned().collect();
                buckets.push((
                    key,
                    relays_owned,
                    PreAccelDispatchStrategy::Fallback,
                    vec![(probe_node, services.clone(), *google_home_passes)],
                ));
            }
        } else if let Some(bucket) = buckets.iter_mut().find(|b| b.0.is_none()) {
            bucket.3.push((node.clone(), services.clone(), *google_home_passes));
        } else {
            buckets.push((
                None,
                preaccel_relays.clone(),
                dispatch_strategy,
                vec![(node.clone(), services.clone(), *google_home_passes)],
            ));
        }
    }

    let mut out: HashMap<String, AccountGuardNodeCheckReport> =
        HashMap::with_capacity(nodes_and_services.len());

    for (_, bucket_relays, bucket_strategy, bucket_items) in buckets {
        if *cancel_rx.borrow() || st.shutting_down.load(Ordering::SeqCst) {
            return Err("cancelled".to_string());
        }
        let nodes_vec: Vec<ProxyNode> = bucket_items.iter().map(|(n, _, _)| n.clone()).collect();

        let probe_core = tokio::select! {
            biased;
            _ = cancel_rx.wait_for(|&c| c) => {
                return Err("cancelled".to_string());
            }
            res = IsolatedProbeCore::spawn_with_options_and_preaccel_pool(
                &mihomo_bin,
                &temp_root,
                &st.job_guard,
                &nodes_vec,
                &[],
                DEFAULT_READY_TIMEOUT,
                &bucket_relays,
                bucket_strategy,
                cfg.preaccel.lb_strategy,
                cfg.preaccel.skip_443_native,
            ) => {
                res.map_err(|e| format!("启动保号隔离探针核失败：{e}"))?
            }
        };

        let mut join_set = tokio::task::JoinSet::new();
        for (node, services, google_home_passes) in &bucket_items {
            let Some(port) = probe_core.port_for_node(&node.id) else {
                continue;
            };
            let nid = node.id.clone();
            let defs = probe_defs.to_vec();
            let svcs = services.clone();
            let probe_cfg = AccountGuardProbeConfig {
                google_home_passes: (*google_home_passes).max(1),
            };
            join_set.spawn(async move {
                let res = run_account_guard_probe_for_node_with_config(
                    port,
                    &nid,
                    &defs,
                    &svcs,
                    per_request_timeout,
                    probe_cfg,
                )
                .await;
                (nid, res)
            });
        }

        let mut cancelled = false;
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
                        Some(Ok((nid, Ok(report)))) => {
                            out.insert(nid, report);
                        }
                        Some(Ok((nid, Err(err)))) => {
                            tracing::debug!(node_id = %nid, "account guard probe error: {err}");
                        }
                        Some(Err(_)) => {}
                        None => break,
                    }
                }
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
                AccountGuardVerdict::Inconclusive { .. } => continue,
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
    let cfg = st.snapshot_config();
    if !cfg.account_guard.enabled || !cfg.account_guard.pre_switch_verify {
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
    if let Some(outcome) = evaluate_pre_switch_fresh_snapshot(
        effective_snap,
        &required_services,
        cfg.account_guard.stale_snapshot_min,
        now_utc,
    ) {
        return outcome;
    }

    if st.shutting_down.load(Ordering::SeqCst)
        || st.probe_running.load(Ordering::SeqCst)
        || budget < Duration::from_secs(2)
    {
        st.wake_account_guard();
        return resolve_pre_switch_fallback_outcome(
            effective_snap,
            &required_services,
            "隔离测速通道忙碌或预算不足，放行应急切优并在切入后立即补验".to_string(),
        );
    }

    let started = Instant::now();
    let lock_wait = budget.min(Duration::from_millis(750));
    let Ok(_iso_guard) = tokio::time::timeout(lock_wait, st.isolated_probe_lock.lock()).await
    else {
        st.wake_account_guard();
        return resolve_pre_switch_fallback_outcome(
            effective_snap,
            &required_services,
            "隔离探针锁忙碌，放行应急切优并在切入后立即补验".to_string(),
        );
    };

    if st.shutting_down.load(Ordering::SeqCst) || st.probe_running.load(Ordering::SeqCst) {
        return resolve_pre_switch_fallback_outcome(
            effective_snap,
            &required_services,
            "隔离测速已切换至其他任务，放行应急切优并在切入后立即补验".to_string(),
        );
    }

    // Re-check SQLite once more after acquiring `isolated_probe_lock`: if the background guard
    // just finished probing this candidate while we waited on the lock, honor its fresh verdict
    // immediately at 0 ms without spawning another isolated core.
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
        return outcome;
    }

    let remaining = budget.saturating_sub(started.elapsed());
    if remaining < Duration::from_millis(1500) {
        st.wake_account_guard();
        return resolve_pre_switch_fallback_outcome(
            effective_snap,
            &required_services,
            "切前验净剩余时间不足，放行应急切优并在切入后立即补验".to_string(),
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
                        "切前验净结果未明，放行应急切优并在切入后立即补验".to_string(),
                    )
                }
            }
        }
        Err(_) => {
            st.wake_account_guard();
            resolve_pre_switch_fallback_outcome(
                effective_snap,
                &required_services,
                "切前验净超时或被取消，放行应急切优并在切入后立即补验".to_string(),
            )
        }
    }
}
