//! Staggered background throughput & relay health maintenance (`pool_maintenance`).
//!
//! Complements the lightweight 10-minute `account_guard` L0/L1 sweep with low-frequency
//! off-peak L2 sustained-throughput verification so multi-group rankings and domestic
//! pre-acceleration relays never rely on days-old speed snapshots or single-burst false greens:
//! 1. Serially probes active multi-group surviving candidates (capped per round, strictly yielding
//!    via a dedicated `pool_maintenance_cancel_tx` + 1s live watcher to high-throughput traffic,
//!    manual speed tests, account-guard checks, and watchdog pre-switch verification) with a
//!    two-pass sustained upload probe that catches burst-bucket throttling and consecutive-POST
//!    timeouts.
//! 2. Serially probes enabled domestic pre-acceleration relays end-to-end against a healthy
//!    high-upload overseas reference node, demoting 0 Mbps / one-way-dead / severely throttled
//!    relays even when HTTP 204 latency stays green while never whitewashing dead relays on
//!    reference-node outages.
//! 3. When the explicitly active node in a healthy `StickyBest` / `ConditionalPool` group is
//!    confirmed severely upload-throttled across two consecutive verifications (`< 2.5 Mbps` or
//!    sustained failure) while a Tier-0 freshly-verified clean standby passing all `hard_gates`
//!    and stability/download/transport invariants measures `>= 10 Mbps` (`>= 3x` faster), migrates
//!    to the standby following the group's configured `switch_mode` (draining slow legacy
//!    connections under `ForceCloseOld` without touching healthy new-node or other-group streams).

use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use catcloud_core::core_adapter::binary_resolver::resolve_mihomo_binary;
use catcloud_core::models::{
    MultiGroup, MultiGroupMode, MultiGroupState, PreAccelRelay, ProbeDefinition, ProbeKind,
    ProbeResultRecord, ProbeSnapshot, ProxyMode, ProxyNode, RouteTargetMode, SwitchMode,
    is_cheap_multiplier_priority_formula, is_ipv6_only_node, node_instability_tier,
};
use catcloud_core::preaccel::generator::RELAY_HIGH_LATENCY_DEGRADED_MS;
use catcloud_core::probe::account_guard::AccountGuardService;
use catcloud_core::probe::{
    DEFAULT_READY_TIMEOUT, IsolatedProbeCore, RelayDualSpeedPorts, ThroughputProbeConfig,
    build_isolated_http_client, run_download_probe_with_config, run_upload_probe_with_config,
};
use catcloud_core::storage::RELAY_FAILED_SPEED_SENTINEL_MBPS;
use catcloud_core::strategy::evaluator::{
    evaluate_dynamic_filter_for_probe, evaluate_group_candidates_with_runtime,
};
use catcloud_core::strategy::health_pool::{
    NodeHealthPool, RuntimeDualHealth, WatchdogDecisionEvent,
};
use chrono::{DateTime, Utc};
use tauri::{AppHandle, Emitter, Manager};

use crate::account_guard::{
    PreSwitchVerifyOutcome, evaluate_fresh_snapshot_risk, evaluate_pre_switch_fresh_snapshot,
    load_preaccel_probe_plan, partition_probe_nodes_with_chain_affinity,
};
use crate::commands::{self, AppState, EVENT_STRATEGY_SWITCH};

/// Strict cold-start silence before any background throughput check may run (preserves 0 idle
/// startup traffic across 5s/12s/30s/45s startup audits).
const POOL_MAINT_COLD_START_SILENT_SECS: u64 = 90;
/// Normal steady-state maintenance interval (30 minutes).
const POOL_MAINT_INTERVAL_SECS: u64 = 30 * 60;
/// Treat L2 throughput records older than 30 minutes (or missing) as stale.
const POOL_MAINT_STALE_SPEED_SECS: i64 = 30 * 60;
/// Defer starting a new background L2 pass ONLY when live host proxy traffic exceeds 1.5 MiB/s
/// (measured BEFORE spawning `catcloud-probe-core.exe` so the probe's own TUN-DIRECT traffic
/// can NEVER self-cancel the running pass).
const POOL_MAINT_HEAVY_TRAFFIC_THRESHOLD_BPS: u64 = 1536 * 1024;
const POOL_MAINT_HEAVY_TRAFFIC_WINDOW_MS: i64 = 10_000;
/// Maximum surviving candidates measured per round across active multi-groups.
const POOL_MAINT_MAX_NODES_PER_RUN: usize = 6;
/// Defer interval when live traffic, manual speed tests, or account guard are busy.
const POOL_MAINT_BUSY_DEFER_SECS: u64 = 180;
/// Maximum enabled domestic pre-accel relays measured per round (with rotating cursor).
const POOL_MAINT_RELAY_MAX_PER_RUN: usize = 6;
/// Minimum known upload speed (Mbps) preferred when choosing a non-active-group reference overseas node for relay checks.
const POOL_MAINT_RELAY_REF_MIN_UP_MBPS: f64 = 10.0;
/// Minimum known upload speed (Mbps) accepted for a fresh active-group reference overseas node.
const POOL_MAINT_RELAY_REF_ACTIVE_MIN_UP_MBPS: f64 = 6.0;
/// Minimum known download speed (Mbps) required for a reference overseas node so a half-dead
/// download-throttled node (e.g. `0.7 Mbps`) can never serve as a relay degradation judge.
const POOL_MAINT_RELAY_REF_MIN_DOWN_MBPS: f64 = 4.0;
/// Freshness window (6 hours) for preferring active-group relay reference snapshots.
const POOL_MAINT_RELAY_REF_FRESH_ACTIVE_SECS: i64 = 6 * 3600;
/// Strict maximum age (24 hours) for selecting an outside-active-group relay reference snapshot
/// (prevents days-old stale non-group nodes from overriding active-group candidates).
const POOL_MAINT_RELAY_REF_MAX_OUTSIDE_AGE_SECS: i64 = 24 * 3600;
/// Trigger a consecutive 2 MiB pass-2 upload verification whenever pass-1 looks fast (`>= 6 Mbps`)
/// to unmask burst-bucket throttling or consecutive-upload timeouts.
const POOL_MAINT_SUSTAINED_PASS2_TRIGGER_MBPS: f64 = 6.0;
/// Active node sustained upload below this floor (or sustained failure) qualifies as severely throttled.
const POOL_MAINT_SUSTAINED_SLOW_UP_MBPS: f64 = 2.5;
/// Replacement standby must measure at least this sustained upload AND `>= 3x` the active node.
const POOL_MAINT_FAST_BACKUP_MIN_UP_MBPS: f64 = 10.0;
const POOL_MAINT_FAST_BACKUP_MIN_RATIO: f64 = 3.0;
/// Minimum sustained upload (Mbps) required before gracefully returning from a higher-multiplier
/// active node back to a recovered strictly-cheaper standby in cheap-first (data-saver) groups.
const POOL_MAINT_CHEAP_RETURN_MIN_UP_MBPS: f64 = 5.0;
/// Minimum sustained download (Mbps) required before gracefully returning to a strictly-cheaper
/// standby so download-crippled cheap nodes are never selected during background recovery.
const POOL_MAINT_CHEAP_RETURN_MIN_DOWN_MBPS: f64 = 4.0;
/// Minimum billing multiplier delta required to treat a standby as strictly cheaper.
const POOL_MAINT_CHEAP_MULTIPLIER_EPS: f64 = 0.05;
/// Minimum anti-ping-pong interval between slow-speed smooth switches on the same group.
const POOL_MAINT_SLOW_SWITCH_COOLDOWN_SECS: u64 = 600;
const POOL_MAINT_PRUNE_KEEP_PER_PROBE: usize = 20;
/// End-to-end relay throughput threshold (Mbps) matching `is_relay_throughput_degraded`.
const RELAY_DEGRADED_SPEED_THRESHOLD_MBPS: f64 = 3.0;
/// Severe download collapse floor (Mbps): values below this bypass cross-round debounce immediately.
const RELAY_DOWN_COLLAPSE_IMMEDIATE_MBPS: f64 = 1.0;
/// Consecutive moderate download-only low-speed rounds (`up >= 3.0 && 1.0 <= down < 3.0`) required
/// before persisting the low download reading and triggering relay failover.
const RELAY_LOW_DOWN_DEBOUNCE_STREAK_REQUIRED: u32 = 2;

/// RAII guard for the dedicated `st.pool_maintenance_cancel_tx` slot.
struct PoolMaintCancelSlotGuard<'a> {
    st: &'a AppState,
}

impl Drop for PoolMaintCancelSlotGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut slot) = self.st.pool_maintenance_cancel_tx.lock() {
            *slot = None;
        }
    }
}

/// Interruptible sleep that wakes every <= 2 seconds to observe `shutting_down`.
async fn sleep_interruptible(app: &AppHandle, total: Duration) -> bool {
    let deadline = Instant::now() + total;
    while Instant::now() < deadline {
        let Some(st) = app.try_state::<AppState>() else {
            return false;
        };
        if st.shutting_down.load(Ordering::SeqCst) {
            return false;
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        tokio::time::sleep(rem.min(Duration::from_secs(2))).await;
    }
    true
}

/// Spawn the low-frequency off-peak background L2 throughput & relay health maintenance loop.
pub(crate) fn spawn_pool_maintenance(app: &AppHandle) {
    let app_h = app.clone();
    tauri::async_runtime::spawn(async move {
        if !sleep_interruptible(&app_h, Duration::from_secs(POOL_MAINT_COLD_START_SILENT_SECS)).await
        {
            return;
        }

        let mut last_full_run_at: Option<Instant> = None;
        let mut last_slow_switch_by_group: HashMap<String, Instant> = HashMap::new();
        let mut relay_cursor: usize = 0;

        loop {
            let Some(st) = app_h.try_state::<AppState>() else {
                break;
            };
            if st.shutting_down.load(Ordering::SeqCst) {
                break;
            }

            let now_inst = Instant::now();
            let interval = Duration::from_secs(POOL_MAINT_INTERVAL_SECS);
            let due = last_full_run_at
                .map(|last| now_inst.saturating_duration_since(last) >= interval)
                .unwrap_or(true);
            if !due {
                let wait = last_full_run_at
                    .map(|last| (last + interval).saturating_duration_since(now_inst))
                    .unwrap_or(interval)
                    .min(Duration::from_secs(30));
                if !sleep_interruptible(&app_h, wait.max(Duration::from_secs(2))).await {
                    break;
                }
                continue;
            }

            let cfg = st.snapshot_config();
            let core_live = cfg.proxy_mode != ProxyMode::Direct
                && st.snapshot_runtime().running
                && st.adapter.has_live_controller().await;
            if !core_live {
                if !sleep_interruptible(&app_h, Duration::from_secs(30)).await {
                    break;
                }
                continue;
            }

            if st.probe_running.load(Ordering::SeqCst)
                || st.account_guard_running.load(Ordering::SeqCst)
                || st.account_guard_manual_pending.load(Ordering::SeqCst)
                || is_heavy_live_traffic_busy(&st)
            {
                tracing::debug!(
                    "pool maintenance deferred: live traffic, batch probe, or account guard active"
                );
                if !sleep_interruptible(&app_h, Duration::from_secs(POOL_MAINT_BUSY_DEFER_SECS))
                    .await
                {
                    break;
                }
                continue;
            }

            let completed = run_pool_maintenance_pass(
                &app_h,
                &st,
                &mut last_slow_switch_by_group,
                &mut relay_cursor,
            )
            .await;
            if completed {
                last_full_run_at = Some(Instant::now());
            } else if !sleep_interruptible(&app_h, Duration::from_secs(POOL_MAINT_BUSY_DEFER_SECS))
                .await
            {
                break;
            }
        }
    });
}

/// Return the oldest RFC3339 timestamp among `builtin_upload` and `builtin_download` in `snap`,
/// or `None` if either L2 speed metric has never been recorded.
pub(crate) fn oldest_l2_speed_tested_at(snap: Option<&ProbeSnapshot>) -> Option<DateTime<Utc>> {
    let snap = snap?;
    let mut oldest: Option<DateTime<Utc>> = None;
    for pid in ["builtin_upload", "builtin_download"] {
        let raw = snap.per_probe_tested_at.get(pid)?;
        let parsed = DateTime::parse_from_rfc3339(raw.trim())
            .ok()?
            .with_timezone(&Utc);
        oldest = Some(match oldest {
            Some(cur) if cur <= parsed => cur,
            _ => parsed,
        });
    }
    oldest
}

/// Select up to `max_nodes` enabled, group-compliant candidates across active multi-groups whose L2
/// throughput snapshot is missing or older than `stale_secs`.
/// - Active group exit nodes always come first so live throttling is detected promptly.
/// - Non-active standbys are filtered strictly against their owning group's `required_services`
///   via `evaluate_fresh_snapshot_risk` (never rejecting nodes merely for an unguarded site like
///   Claude/Windsurf), plus chronic 24h Google-dirty repeaters (`>= 3`) and runtime cooldowns.
#[allow(clippy::too_many_arguments)]
pub(crate) fn select_l2_maintenance_candidates(
    active_groups: &[(&MultiGroup, &ProxyNode, Vec<AccountGuardService>)],
    all_nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    health_pool: Option<&NodeHealthPool>,
    now_inst: Instant,
    now_utc: DateTime<Utc>,
    stale_secs: i64,
    max_nodes: usize,
) -> Vec<ProxyNode> {
    if max_nodes == 0 || active_groups.is_empty() {
        return Vec::new();
    }

    let mut active_ids: HashSet<&str> = HashSet::new();
    let mut cheap_return_priority_ids: HashSet<String> = HashSet::new();
    // Map each candidate node ID to all owning group required-service lists; a shared node is
    // eligible as long as it is clean in at least one active owning group.
    let mut member_service_lists: HashMap<String, Vec<&[AccountGuardService]>> = HashMap::new();
    let mut member_order: Vec<String> = Vec::new();

    for (group, active_node, req_svcs) in active_groups {
        let cheap_first_group = is_cheap_multiplier_priority_formula(&group.formula_expr)
            && active_node.multiplier.is_finite()
            && active_node.multiplier > 0.0;
        active_ids.insert(active_node.id.as_str());
        member_service_lists
            .entry(active_node.id.clone())
            .or_insert_with(|| {
                member_order.push(active_node.id.clone());
                Vec::new()
            })
            .push(req_svcs.as_slice());

        for node in all_nodes {
            if !node.enabled || node.id == active_node.id {
                continue;
            }
            if commands::is_valid_group_member(group, &node.id, all_nodes) {
                if let Some(ref filter) = group.dynamic_filter
                    && !evaluate_dynamic_filter_for_probe(
                        node,
                        snaps.get(&node.id),
                        filter,
                        group.primary_probe_id.as_deref(),
                    )
                    .unwrap_or(false)
                {
                    continue;
                }
                if cheap_first_group
                    && node.multiplier.is_finite()
                    && node.multiplier >= 0.0
                    && node.multiplier + POOL_MAINT_CHEAP_MULTIPLIER_EPS < active_node.multiplier
                {
                    cheap_return_priority_ids.insert(node.id.clone());
                }
                member_service_lists
                    .entry(node.id.clone())
                    .or_insert_with(|| {
                        member_order.push(node.id.clone());
                        Vec::new()
                    })
                    .push(req_svcs.as_slice());
            }
        }
    }

    let mut scored: Vec<(u8, u8, u8, i64, String, ProxyNode)> = Vec::new();
    for nid in member_order {
        let Some(node) = all_nodes.iter().find(|n| n.id == nid && n.enabled) else {
            continue;
        };
        let is_active = active_ids.contains(node.id.as_str());
        let snap = snaps.get(&node.id);

        if !is_active {
            let service_lists = member_service_lists
                .get(&node.id)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            if let Some(s) = snap {
                let compliant_in_any_group = service_lists.iter().any(|req| {
                    let risk_free = evaluate_fresh_snapshot_risk(s, req).is_none();
                    let not_chronic_repeater = !req.contains(&AccountGuardService::GoogleClean)
                        || s.recent_google_dirty_count < 3;
                    risk_free && not_chronic_repeater
                });
                if !compliant_in_any_group {
                    continue;
                }
            }
            if health_pool
                .and_then(|pool| pool.get(&node.id))
                .is_some_and(|h| h.is_in_cooldown(now_inst) || h.is_in_l1_stall_cooldown(now_inst))
            {
                continue;
            }
        }

        let oldest_l2 = oldest_l2_speed_tested_at(snap);
        let needs_probe = match oldest_l2 {
            None => true,
            Some(ts) => now_utc.signed_duration_since(ts).num_seconds() >= stale_secs,
        };
        if !needs_probe {
            continue;
        }

        let active_rank = if is_active { 0u8 } else { 1u8 };
        let cheap_priority_rank = if !is_active && cheap_return_priority_ids.contains(&node.id) {
            0u8
        } else {
            1u8
        };
        let missing_rank = if oldest_l2.is_none() { 0u8 } else { 1u8 };
        let oldest_ts = oldest_l2.map(|t| t.timestamp()).unwrap_or(i64::MIN);
        scored.push((
            active_rank,
            cheap_priority_rank,
            missing_rank,
            oldest_ts,
            node.id.clone(),
            node.clone(),
        ));
    }

    scored.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
            .then_with(|| a.3.cmp(&b.3))
            .then_with(|| a.4.cmp(&b.4))
    });
    scored
        .into_iter()
        .take(max_nodes)
        .map(|(_, _, _, _, _, n)| n)
        .collect()
}

/// Combine initial upload pass (`512 KiB -> 2 MiB`) with an optional consecutive 2 MiB pass-2
/// probe to unmask burst-bucket throttling or consecutive-POST timeouts:
/// - No pass-2 -> returns `pass1` verbatim.
/// - Pass-2 failed/timed out -> returns `ok = false, up_mbps = None` so stale high burst rates
///   cannot masquerade as sustained throughput in group rankings.
/// - Pass-2 succeeded -> adopts the conservative sustained rate `min(up1, up2)`.
pub(crate) fn combine_sustained_upload_passes(
    pass1: ProbeResultRecord,
    pass2: Option<ProbeResultRecord>,
) -> ProbeResultRecord {
    let Some(p2) = pass2 else {
        return pass1;
    };
    let up1 = pass1.up_mbps.filter(|v| v.is_finite() && *v > 0.0);
    if !pass1.ok || up1.is_none() {
        return pass1;
    }
    let up1 = up1.unwrap_or(0.0);

    if !p2.ok {
        let p2_err = p2.detail.as_deref().unwrap_or("pass2_timeout_or_error");
        return ProbeResultRecord {
            node_id: pass1.node_id,
            probe_id: pass1.probe_id,
            tested_at: p2.tested_at,
            ok: false,
            latency_ms: p2.latency_ms.or(pass1.latency_ms),
            up_mbps: None,
            detail: Some(format!(
                "sustained_pass2_failed(pass1={up1:.2}Mbps): {p2_err}"
            )),
            ..Default::default()
        };
    }

    let up2 = p2.up_mbps.filter(|v| v.is_finite() && *v > 0.0);
    let Some(up2) = up2 else {
        return ProbeResultRecord {
            node_id: pass1.node_id,
            probe_id: pass1.probe_id,
            tested_at: p2.tested_at,
            ok: false,
            latency_ms: p2.latency_ms.or(pass1.latency_ms),
            up_mbps: None,
            detail: Some(format!(
                "sustained_pass2_invalid_rate(pass1={up1:.2}Mbps)"
            )),
            ..Default::default()
        };
    };

    let effective = up1.min(up2);
    let rounded = (effective * 100.0).round() / 100.0;
    ProbeResultRecord {
        node_id: pass1.node_id,
        probe_id: pass1.probe_id,
        tested_at: p2.tested_at,
        ok: true,
        latency_ms: p2.latency_ms.or(pass1.latency_ms),
        up_mbps: Some(rounded),
        detail: Some(format!(
            "sustained_upload_ok: pass1={up1:.2}, pass2={up2:.2}, effective={rounded:.2}"
        )),
        ..Default::default()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct SustainedUploadSample {
    pub ok: bool,
    pub up_mbps: Option<f64>,
    pub down_ok: bool,
    pub down_mbps: Option<f64>,
    pub latency_ms: Option<f64>,
    /// True only after a slow/failed active sample was re-verified on a second upload check.
    pub confirmed_slow: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct SlowSwitchDecision {
    pub from_node_id: String,
    pub from_node_name: String,
    pub to_node_id: String,
    pub to_node_name: String,
    pub active_up_mbps: Option<f64>,
    pub backup_up_mbps: f64,
}

/// Decide whether a healthy (non-`CircuitOpen`) `StickyBest` / `ConditionalPool` group whose
/// explicitly active node was confirmed severely upload-throttled (`confirmed_slow == true`,
/// `< 2.5 Mbps` or sustained failure across re-verification) should smoothly migrate new traffic
/// to a Tier-0 freshly-verified clean standby (`>= 10 Mbps` and `>= 3x`):
/// - Considers BOTH freshly probed candidates in `fresh_samples` AND already-fresh (< `stale_l2_secs`)
///   clean group standbys in `snaps` so a fast standby tested 10 minutes earlier is never missed.
/// - Enforces group `hard_gates` via `evaluate_group_candidates_with_runtime`, rejects candidates
///   with failed download, runtime cooldown, `instability_tier > 0`, or pure-UDP downgrade when
///   the active node is non-UDP.
#[allow(clippy::too_many_arguments)]
pub(crate) fn decide_slow_active_smooth_switch(
    group: &MultiGroup,
    active_node: &ProxyNode,
    all_nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    fresh_samples: &HashMap<String, SustainedUploadSample>,
    health_pool: Option<&NodeHealthPool>,
    required_services: &[AccountGuardService],
    stale_snapshot_min: u32,
    switch_cooldowns: &HashSet<String>,
    now_inst: Instant,
    now_utc: DateTime<Utc>,
) -> Option<SlowSwitchDecision> {
    if group.state == MultiGroupState::CircuitOpen || group.active_node_id.is_none() {
        return None;
    }
    if !matches!(
        group.mode,
        MultiGroupMode::StickyBest | MultiGroupMode::ConditionalPool
    ) {
        return None;
    }
    let active_sample = fresh_samples.get(&active_node.id)?;
    if !active_sample.confirmed_slow {
        return None;
    }
    let active_up = active_sample
        .up_mbps
        .filter(|v| v.is_finite() && *v > 0.0);
    let active_severely_slow =
        !active_sample.ok || active_up.is_none_or(|v| v < POOL_MAINT_SUSTAINED_SLOW_UP_MBPS);
    if !active_severely_slow {
        return None;
    }

    let min_backup_up = match active_up {
        Some(v) if v > 0.0 => {
            (v * POOL_MAINT_FAST_BACKUP_MIN_RATIO).max(POOL_MAINT_FAST_BACKUP_MIN_UP_MBPS)
        }
        _ => POOL_MAINT_FAST_BACKUP_MIN_UP_MBPS,
    };

    // Enforce group hard_gates and dynamic_filter when configured so smooth slow-speed switches
    // never violate latency, download, region, or custom formula filters.
    let gate_passed_ids: Option<HashSet<String>> =
        if group.hard_gates.is_empty() && group.dynamic_filter.is_none() {
            None
        } else {
        let eval =
            evaluate_group_candidates_with_runtime(group, all_nodes, snaps, health_pool, now_inst)
                .ok()?;
        Some(
            eval.healthy_candidates
                .into_iter()
                .chain(eval.gate_passed.into_iter())
                .filter(|c| c.ok && c.passed_hard_gates)
                .map(|c| c.node_id)
                .collect(),
        )
    };

    let active_is_udp_only = active_node.is_udp_only_transport();
    let mut best: Option<(f64, f64, &ProxyNode)> = None;

    for cnode in all_nodes {
        if !cnode.enabled || cnode.id == active_node.id || switch_cooldowns.contains(&cnode.id) {
            continue;
        }
        if !commands::is_valid_group_member(group, &cnode.id, all_nodes) {
            continue;
        }
        // Never downgrade a non-UDP active node onto a pure-UDP standby that cannot ride TCP preaccel.
        if !active_is_udp_only && cnode.is_udp_only_transport() {
            continue;
        }
        if let Some(ref allowed) = gate_passed_ids
            && !allowed.contains(&cnode.id)
        {
            continue;
        }
        if health_pool
            .and_then(|pool| pool.get(&cnode.id))
            .is_some_and(|h| h.is_in_cooldown(now_inst) || h.is_in_l1_stall_cooldown(now_inst))
        {
            continue;
        }

        let csnap = snaps.get(&cnode.id);
        if node_instability_tier(csnap) > 0
            || health_pool.is_some_and(|p| p.runtime_instability_tier(&cnode.id, now_inst) > 0)
        {
            continue;
        }
        if commands::google_purity_tier(csnap) != 0 {
            continue;
        }
        if !matches!(
            evaluate_pre_switch_fresh_snapshot(csnap, required_services, stale_snapshot_min, now_utc),
            Some(PreSwitchVerifyOutcome::Clean)
        ) {
            continue;
        }

        // Pull upload rate from this round's sample, OR a fresh (< 30m) valid DB snapshot.
        let (cand_up, cand_lat) = if let Some(sample) = fresh_samples.get(&cnode.id) {
            if !sample.ok || !sample.down_ok {
                continue;
            }
            let Some(up) = sample.up_mbps.filter(|v| v.is_finite() && *v >= min_backup_up) else {
                continue;
            };
            (up, sample.latency_ms)
        } else {
            let Some(snap) = csnap else {
                continue;
            };
            let Some(oldest_l2) = oldest_l2_speed_tested_at(Some(snap)) else {
                continue;
            };
            if now_utc.signed_duration_since(oldest_l2).num_seconds() >= POOL_MAINT_STALE_SPEED_SECS
            {
                continue;
            }
            if snap.per_probe_ok.get("builtin_upload") != Some(&true)
                || snap.per_probe_ok.get("builtin_download") == Some(&false)
            {
                continue;
            }
            let Some(up) = snap.up_mbps.filter(|v| v.is_finite() && *v >= min_backup_up) else {
                continue;
            };
            (up, snap.latency_ms)
        };

        let lat = cand_lat
            .or_else(|| csnap.and_then(|s| s.latency_ms))
            .filter(|v| v.is_finite() && *v > 0.0)
            .unwrap_or(9999.0);
        let replace = match best {
            None => true,
            Some((best_up, best_lat, _)) => {
                cand_up > best_up + 0.05 || ((cand_up - best_up).abs() <= 0.05 && lat < best_lat)
            }
        };
        if replace {
            best = Some((cand_up, lat, cnode));
        }
    }

    let (backup_up_mbps, _, best_node) = best?;
    Some(SlowSwitchDecision {
        from_node_id: active_node.id.clone(),
        from_node_name: active_node.name.clone(),
        to_node_id: best_node.id.clone(),
        to_node_name: best_node.name.clone(),
        active_up_mbps: active_up,
        backup_up_mbps,
    })
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct CheapReturnDecision {
    pub from_node_id: String,
    pub from_node_name: String,
    pub from_multiplier: f64,
    pub to_node_id: String,
    pub to_node_name: String,
    pub to_multiplier: f64,
    pub to_up_mbps: f64,
}

/// Pure decision function for cheap-first (`DEFAULT_CHEAP_FIRST_FORMULA`) multi-groups:
/// when the active node currently sits on a higher billing multiplier (e.g. after temporary
/// failover from a cheaper node), gracefully migrate new traffic back to the cheapest recovered
/// Tier-0 clean standby that passes all `hard_gates`, has zero instability/cooldown, preserves
/// non-UDP transport capability, and sustains `>= POOL_MAINT_CHEAP_RETURN_MIN_UP_MBPS` upload.
#[allow(clippy::too_many_arguments)]
pub(crate) fn decide_cheaper_multiplier_smooth_switch(
    group: &MultiGroup,
    active_node: &ProxyNode,
    all_nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    fresh_samples: &HashMap<String, SustainedUploadSample>,
    health_pool: Option<&NodeHealthPool>,
    required_services: &[AccountGuardService],
    stale_snapshot_min: u32,
    switch_cooldowns: &HashSet<String>,
    now_inst: Instant,
    now_utc: DateTime<Utc>,
) -> Option<CheapReturnDecision> {
    if group.state == MultiGroupState::CircuitOpen
        || group.active_node_id.as_deref().map(str::trim) != Some(active_node.id.as_str())
    {
        return None;
    }
    if !matches!(
        group.mode,
        MultiGroupMode::StickyBest | MultiGroupMode::ConditionalPool
    ) {
        return None;
    }
    if !is_cheap_multiplier_priority_formula(&group.formula_expr) {
        return None;
    }
    if !active_node.multiplier.is_finite() || active_node.multiplier <= 0.0 {
        return None;
    }

    let gate_passed_ids: Option<HashSet<String>> =
        if group.hard_gates.is_empty() && group.dynamic_filter.is_none() {
            None
        } else {
            let eval = evaluate_group_candidates_with_runtime(
                group,
                all_nodes,
                snaps,
                health_pool,
                now_inst,
            )
            .ok()?;
            Some(
                eval.healthy_candidates
                    .into_iter()
                    .chain(eval.gate_passed.into_iter())
                    .filter(|c| c.ok && c.passed_hard_gates)
                    .map(|c| c.node_id)
                    .collect(),
            )
        };

    let active_is_udp_only = active_node.is_udp_only_transport();
    let mut best: Option<(f64, f64, f64, &ProxyNode)> = None;

    for cnode in all_nodes {
        if !cnode.enabled || cnode.id == active_node.id || switch_cooldowns.contains(&cnode.id) {
            continue;
        }
        if !cnode.multiplier.is_finite()
            || cnode.multiplier < 0.0
            || cnode.multiplier + POOL_MAINT_CHEAP_MULTIPLIER_EPS >= active_node.multiplier
        {
            continue;
        }
        if !commands::is_valid_group_member(group, &cnode.id, all_nodes) {
            continue;
        }
        if !active_is_udp_only && cnode.is_udp_only_transport() {
            continue;
        }
        if let Some(ref allowed) = gate_passed_ids
            && !allowed.contains(&cnode.id)
        {
            continue;
        }
        if health_pool.and_then(|pool| pool.get(&cnode.id)).is_some_and(|h| {
            h.is_in_cooldown(now_inst)
                || h.is_in_l1_stall_cooldown(now_inst)
                || h.needs_recovery_attention()
                || matches!(
                    h.last_health,
                    Some(RuntimeDualHealth::Degraded | RuntimeDualHealth::Failed)
                )
        }) {
            continue;
        }

        let csnap = snaps.get(&cnode.id);
        if csnap.is_some_and(|s| !s.ok || s.per_probe_ok.get("builtin_latency") == Some(&false)) {
            continue;
        }
        if node_instability_tier(csnap) > 0
            || health_pool.is_some_and(|p| p.runtime_instability_tier(&cnode.id, now_inst) > 0)
        {
            continue;
        }
        if commands::google_purity_tier(csnap) != 0 {
            continue;
        }
        if !matches!(
            evaluate_pre_switch_fresh_snapshot(csnap, required_services, stale_snapshot_min, now_utc),
            Some(PreSwitchVerifyOutcome::Clean)
        ) {
            continue;
        }

        let (cand_up, cand_lat) = if let Some(sample) = fresh_samples.get(&cnode.id) {
            if !sample.ok || !sample.down_ok {
                continue;
            }
            let Some(up) = sample
                .up_mbps
                .filter(|v| v.is_finite() && *v >= POOL_MAINT_CHEAP_RETURN_MIN_UP_MBPS)
            else {
                continue;
            };
            if !sample
                .down_mbps
                .is_some_and(|v| v.is_finite() && v >= POOL_MAINT_CHEAP_RETURN_MIN_DOWN_MBPS)
            {
                continue;
            }
            (up, sample.latency_ms)
        } else {
            let Some(snap) = csnap else {
                continue;
            };
            let Some(oldest_l2) = oldest_l2_speed_tested_at(Some(snap)) else {
                continue;
            };
            if now_utc.signed_duration_since(oldest_l2).num_seconds() >= POOL_MAINT_STALE_SPEED_SECS
            {
                continue;
            }
            if snap.per_probe_ok.get("builtin_upload") != Some(&true)
                || snap.per_probe_ok.get("builtin_download") != Some(&true)
            {
                continue;
            }
            let Some(up) = snap
                .up_mbps
                .filter(|v| v.is_finite() && *v >= POOL_MAINT_CHEAP_RETURN_MIN_UP_MBPS)
            else {
                continue;
            };
            if !snap
                .down_mbps
                .is_some_and(|v| v.is_finite() && v >= POOL_MAINT_CHEAP_RETURN_MIN_DOWN_MBPS)
            {
                continue;
            }
            (up, snap.latency_ms)
        };

        let lat = cand_lat
            .or_else(|| csnap.and_then(|s| s.latency_ms))
            .filter(|v| v.is_finite() && *v > 0.0)
            .unwrap_or(9999.0);
        let replace = match best {
            None => true,
            Some((best_mult, best_up, best_lat, _)) => {
                cnode.multiplier + POOL_MAINT_CHEAP_MULTIPLIER_EPS < best_mult
                    || ((cnode.multiplier - best_mult).abs() <= POOL_MAINT_CHEAP_MULTIPLIER_EPS
                        && (cand_up > best_up + 0.05
                            || ((cand_up - best_up).abs() <= 0.05 && lat < best_lat)))
            }
        };
        if replace {
            best = Some((cnode.multiplier, cand_up, lat, cnode));
        }
    }

    let (to_multiplier, to_up_mbps, _, best_node) = best?;
    Some(CheapReturnDecision {
        from_node_id: active_node.id.clone(),
        from_node_name: active_node.name.clone(),
        from_multiplier: active_node.multiplier,
        to_node_id: best_node.id.clone(),
        to_node_name: best_node.name.clone(),
        to_multiplier,
        to_up_mbps,
    })
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct RelayMaintObservation {
    pub relay_id: String,
    pub relay_name: String,
    pub direct_rtt_ms: Option<f64>,
    pub chain_ok: bool,
    pub chain_up_mbps: Option<f64>,
    pub chain_down_mbps: Option<f64>,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum RelayMaintAction {
    UpdateE2eMetrics {
        relay_id: String,
        direct_rtt_ms: Option<f64>,
        up_mbps: Option<f64>,
        down_mbps: Option<f64>,
    },
    MarkFailed {
        relay_id: String,
        failed_probe_ms: Option<f64>,
    },
    UpdateDirectRttOnly {
        relay_id: String,
        direct_rtt_ms: f64,
    },
    NoOp,
}

/// Classify a completed batch of background domestic-relay end-to-end speed observations:
/// - If `>= 2` relays were tested and EVERY relay failed end-to-end while at least one kept
///   healthy domestic RTT, treat the overseas reference node as suspect and emit
///   `UpdateDirectRttOnly` (which NEVER clears prior 0.0 Mbps failed sentinels).
/// - When `chain_ok == true` (at least one direction succeeded, proving the reference node is
///   alive), any direction that explicitly failed (`None`) is recorded as the explicit
///   `RELAY_FAILED_SPEED_SENTINEL_MBPS` (`0.0`) so one-way dead relays (e.g. upload timeout +
///   download ok) are immediately marked degraded instead of masked by `NULL`.
pub(crate) fn classify_background_relay_batch(
    observations: &[RelayMaintObservation],
) -> Vec<RelayMaintAction> {
    if observations.is_empty() {
        return Vec::new();
    }
    let any_chain_ok = observations.iter().any(|o| o.chain_ok);
    let healthy_rtt_count = observations
        .iter()
        .filter(|o| o.direct_rtt_ms.is_some_and(|v| v.is_finite() && v > 0.0))
        .count();
    let any_direct_rtt_ok = healthy_rtt_count > 0;
    let any_up_healthy = observations.iter().any(|o| {
        o.chain_up_mbps
            .is_some_and(|v| v.is_finite() && v >= RELAY_DEGRADED_SPEED_THRESHOLD_MBPS)
    });
    let any_down_healthy = observations.iter().any(|o| {
        o.chain_down_mbps
            .is_some_and(|v| v.is_finite() && v >= RELAY_DEGRADED_SPEED_THRESHOLD_MBPS)
    });
    let any_up_collapsed = observations.iter().any(|o| {
        o.chain_up_mbps
            .is_none_or(|v| !v.is_finite() || v < RELAY_DOWN_COLLAPSE_IMMEDIATE_MBPS)
    });
    let any_down_collapsed = observations.iter().any(|o| {
        o.chain_down_mbps
            .is_none_or(|v| !v.is_finite() || v < RELAY_DOWN_COLLAPSE_IMMEDIATE_MBPS)
    });
    let reference_half_dead_collapse = observations.len() >= 2
        && healthy_rtt_count >= 2
        && ((!any_up_healthy && any_up_collapsed) || (!any_down_healthy && any_down_collapsed));
    let reference_node_suspect =
        (!any_chain_ok && observations.len() >= 2 && any_direct_rtt_ok)
            || reference_half_dead_collapse;

    observations
        .iter()
        .map(|obs| {
            let valid_rtt = obs.direct_rtt_ms.filter(|v| v.is_finite() && *v > 0.0);
            if reference_node_suspect {
                match valid_rtt {
                    Some(rtt) => RelayMaintAction::UpdateDirectRttOnly {
                        relay_id: obs.relay_id.clone(),
                        direct_rtt_ms: rtt,
                    },
                    None => RelayMaintAction::NoOp,
                }
            } else if obs.chain_ok {
                let up = obs
                    .chain_up_mbps
                    .filter(|v| v.is_finite() && *v > 0.0)
                    .or(Some(RELAY_FAILED_SPEED_SENTINEL_MBPS));
                let down = obs
                    .chain_down_mbps
                    .filter(|v| v.is_finite() && *v > 0.0)
                    .or(Some(RELAY_FAILED_SPEED_SENTINEL_MBPS));
                RelayMaintAction::UpdateE2eMetrics {
                    relay_id: obs.relay_id.clone(),
                    direct_rtt_ms: valid_rtt,
                    up_mbps: up,
                    down_mbps: down,
                }
            } else if any_chain_ok || valid_rtt.is_none() {
                RelayMaintAction::MarkFailed {
                    relay_id: obs.relay_id.clone(),
                    failed_probe_ms: valid_rtt.filter(|&ms| ms >= RELAY_HIGH_LATENCY_DEGRADED_MS),
                }
            } else {
                match valid_rtt {
                    Some(rtt) => RelayMaintAction::UpdateDirectRttOnly {
                        relay_id: obs.relay_id.clone(),
                        direct_rtt_ms: rtt,
                    },
                    None => RelayMaintAction::NoOp,
                }
            }
        })
        .collect()
}

/// Merge an initial relay throughput probe with its immediate confirmation recheck:
/// - Whenever the recheck returned a valid positive speed (`ok && val.is_finite() && val > 0.0`):
///   - If the initial probe failed or produced no positive speed, ALWAYS retain the recheck so a
///     valid `1.5–2.9 Mbps` reading is never discarded back into a `0.0 Mbps` failed sentinel.
///   - If both probes produced valid positive speeds, keep the better (`max`) real reading.
/// - Otherwise retain the initial probe record.
pub(crate) fn merge_relay_recheck_probe(
    initial: ProbeResultRecord,
    recheck: ProbeResultRecord,
    is_upload: bool,
) -> ProbeResultRecord {
    let extract = |rec: &ProbeResultRecord| -> Option<f64> {
        if !rec.ok {
            return None;
        }
        let val = if is_upload {
            rec.up_mbps
        } else {
            rec.down_mbps
        };
        val.filter(|v| v.is_finite() && *v > 0.0)
    };
    match (extract(&initial), extract(&recheck)) {
        (None, Some(_)) => recheck,
        (Some(v1), Some(v2)) => {
            if v2 >= v1 {
                recheck
            } else {
                initial
            }
        }
        _ => initial,
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum RelayLowDownDebounceOutcome {
    /// Persist `effective_down_mbps` directly into DB.
    Persist {
        effective_down_mbps: Option<f64>,
        confirmed_after_debounce: bool,
        reset_streak: bool,
    },
    /// First moderate download-only dip (`up >= 3.0 && 1.0 <= down < 3.0`) on a healthy baseline:
    /// preserve prior healthy `last_down_mbps` (`None` or `>= 3.0`) until next round confirms.
    HoldBaselineForDebounce {
        preserved_down_mbps: Option<f64>,
        observed_down_mbps: f64,
        observed_up_mbps: f64,
    },
}

/// Evaluate cross-round 2-strike debounce for moderate evening download-only relay throttling:
/// - Upload `< 3.0 Mbps`, one-way `0.0` sentinel, or download collapse `< 1.0 Mbps` take effect
///   immediately without delay (and reset the moderate-dip streak).
/// - Download `>= 3.0 Mbps` takes effect immediately and resets the streak.
/// - Only when `up >= 3.0 && 1.0 <= down < 3.0` on a healthy prior DB baseline (`None` or `>= 3.0`):
///   - 1st consecutive round (`streak == 1`): preserve prior healthy `last_down_mbps` while updating
///     `direct_rtt_ms` and healthy `up_mbps`.
///   - 2nd consecutive round (`streak >= 2`): persist the real low download reading and reset streak.
pub(crate) fn apply_relay_low_down_debounce<F>(
    up_mbps: Option<f64>,
    down_mbps: Option<f64>,
    prev_db_down_mbps: Option<f64>,
    increment_streak: F,
) -> RelayLowDownDebounceOutcome
where
    F: FnOnce() -> u32,
{
    let healthy_up = up_mbps.filter(|v| v.is_finite() && *v >= RELAY_DEGRADED_SPEED_THRESHOLD_MBPS);
    let valid_down = down_mbps.filter(|v| v.is_finite());

    let is_moderate_down_only = healthy_up.is_some()
        && valid_down.is_some_and(|d| {
            d >= RELAY_DOWN_COLLAPSE_IMMEDIATE_MBPS && d < RELAY_DEGRADED_SPEED_THRESHOLD_MBPS
        });

    if !is_moderate_down_only {
        return RelayLowDownDebounceOutcome::Persist {
            effective_down_mbps: down_mbps,
            confirmed_after_debounce: false,
            reset_streak: true,
        };
    }

    let prev_baseline_healthy = prev_db_down_mbps
        .filter(|v| v.is_finite())
        .is_none_or(|v| v >= RELAY_DEGRADED_SPEED_THRESHOLD_MBPS);
    if !prev_baseline_healthy {
        return RelayLowDownDebounceOutcome::Persist {
            effective_down_mbps: down_mbps,
            confirmed_after_debounce: false,
            reset_streak: true,
        };
    }

    let obs_up = healthy_up.unwrap_or(0.0);
    let obs_down = valid_down.unwrap_or(0.0);
    let streak = increment_streak();
    if streak < RELAY_LOW_DOWN_DEBOUNCE_STREAK_REQUIRED {
        RelayLowDownDebounceOutcome::HoldBaselineForDebounce {
            preserved_down_mbps: prev_db_down_mbps
                .filter(|v| v.is_finite() && *v >= RELAY_DEGRADED_SPEED_THRESHOLD_MBPS),
            observed_down_mbps: obs_down,
            observed_up_mbps: obs_up,
        }
    } else {
        RelayLowDownDebounceOutcome::Persist {
            effective_down_mbps: down_mbps,
            confirmed_after_debounce: true,
            reset_streak: true,
        }
    }
}

/// Choose the healthiest non-UDP, non-chained overseas reference node for domestic relay throughput
/// checks. Prefers a recently verified high-upload (`>= 10 Mbps`) TCP node over a currently
/// throttled homepage node so a slow exit node never falsely condemns healthy domestic relays,
/// and strictly excludes chained landing nodes (`has_effective_chain_dialer()`).
pub(crate) fn select_healthy_relay_reference_node(
    groups: &[MultiGroup],
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    route_mode: RouteTargetMode,
    active_single_node_id: Option<&str>,
    active_group_id: Option<&str>,
    relays_support_ipv6: bool,
) -> Option<ProxyNode> {
    let is_eligible_ref = |n: &ProxyNode| -> bool {
        if !n.enabled || n.is_udp_only_transport() || n.has_effective_chain_dialer() {
            return false;
        }
        if !relays_support_ipv6 && is_ipv6_only_node(n) && n.preaccel_override != Some(true) {
            return false;
        }
        if n.preaccel_override == Some(false) {
            return false;
        }
        if n.entry_direct_verified && n.preaccel_override != Some(true) {
            return false;
        }
        true
    };

    // First look inside the active group (then fresh dual-direction fast nodes outside the active
    // group) for a proven bidirectional healthy node, strictly excluding half-dead download nodes
    // (`down_mbps < 4.0`) and days-old stale non-group snapshots.
    let now_utc = Utc::now();
    let snapshot_age_secs = |snap: &ProbeSnapshot| -> Option<i64> {
        let raw_ts = snap
            .per_probe_tested_at
            .get("builtin_upload")
            .or_else(|| snap.per_probe_tested_at.get("builtin_download"))
            .map(String::as_str)
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                let t = snap.tested_at.trim();
                (!t.is_empty()).then_some(t)
            })?;
        DateTime::parse_from_rfc3339(raw_ts)
            .ok()
            .map(|dt| now_utc.signed_duration_since(dt.with_timezone(&Utc)).num_seconds().max(0))
    };
    let is_known_half_dead_down = |snap: &ProbeSnapshot| -> bool {
        snap.per_probe_ok.get("builtin_download") == Some(&false)
            || snap
                .down_mbps
                .is_some_and(|d| !d.is_finite() || d < POOL_MAINT_RELAY_REF_MIN_DOWN_MBPS)
    };

    let mut best_fast: Option<(f64, &ProxyNode)> = None;
    let active_group_members: HashSet<&str> = active_group_id
        .and_then(|aid| groups.iter().find(|g| g.id == aid))
        .map(|g| g.member_node_ids.iter().map(String::as_str).collect())
        .unwrap_or_default();

    for n in nodes {
        if !is_eligible_ref(n) {
            continue;
        }
        let Some(snap) = snaps.get(&n.id) else {
            continue;
        };
        if !snap.ok
            || snap.per_probe_ok.get("builtin_upload") == Some(&false)
            || is_known_half_dead_down(snap)
            || snap.google_clean == Some(false)
            || snap.ip_risk_level.as_deref() == Some("proxy_risk")
        {
            continue;
        }
        let in_active_group = active_group_members.contains(n.id.as_str());
        let age_secs = snapshot_age_secs(snap);
        let min_up = if in_active_group {
            POOL_MAINT_RELAY_REF_ACTIVE_MIN_UP_MBPS
        } else {
            POOL_MAINT_RELAY_REF_MIN_UP_MBPS
        };
        let Some(up) = snap.up_mbps.filter(|v| v.is_finite() && *v >= min_up) else {
            continue;
        };
        let proven_down_ok = snap
            .down_mbps
            .is_some_and(|d| d.is_finite() && d >= POOL_MAINT_RELAY_REF_MIN_DOWN_MBPS);

        let tier_bonus = if in_active_group {
            let freshness = match age_secs {
                None => 3000.0,
                Some(age) if age <= POOL_MAINT_RELAY_REF_FRESH_ACTIVE_SECS => 3000.0,
                Some(age) if age <= POOL_MAINT_RELAY_REF_MAX_OUTSIDE_AGE_SECS => 2000.0,
                Some(_) => 500.0,
            };
            freshness + if proven_down_ok { 200.0 } else { 0.0 }
        } else {
            // Outside-active-group reference candidates MUST be fresh (<= 24h) AND bidirectionally
            // verified (`down_mbps >= 4.0`) so stale or download-broken library nodes never condemn
            // healthy domestic relays.
            let fresh_enough = age_secs.is_none_or(|age| age <= POOL_MAINT_RELAY_REF_MAX_OUTSIDE_AGE_SECS);
            if !fresh_enough || !proven_down_ok {
                continue;
            }
            1000.0
        };

        let down_bonus = snap
            .down_mbps
            .filter(|v| v.is_finite() && *v > 0.0)
            .unwrap_or(0.0)
            .min(50.0)
            * 0.5;
        let score = tier_bonus + up.min(100.0) + down_bonus;
        if best_fast.is_none_or(|(best_s, _)| score > best_s) {
            best_fast = Some((score, n));
        }
    }

    if let Some((_, fast_node)) = best_fast {
        return Some(fast_node.clone());
    }

    let non_chain_healthy_down_nodes: Vec<ProxyNode> = nodes
        .iter()
        .filter(|n| {
            !n.has_effective_chain_dialer()
                && snaps.get(&n.id).is_none_or(|s| !is_known_half_dead_down(s))
        })
        .cloned()
        .collect();
    let fallback_pool: Vec<ProxyNode> = if !non_chain_healthy_down_nodes.is_empty() {
        non_chain_healthy_down_nodes
    } else {
        nodes
            .iter()
            .filter(|n| !n.has_effective_chain_dialer())
            .cloned()
            .collect()
    };
    if fallback_pool.is_empty() {
        return None;
    }

    commands::select_comparison_overseas_node(
        groups,
        &fallback_pool,
        route_mode,
        active_single_node_id,
        active_group_id,
        None,
        relays_support_ipv6,
    )
    .ok()
    .map(|(n, _)| n)
    .filter(|n| !n.has_effective_chain_dialer())
}

/// Select up to `max_relays` enabled relays starting from rotating `cursor` so pools larger than
/// `POOL_MAINT_RELAY_MAX_PER_RUN` receive fair round-robin coverage across cycles.
pub(crate) fn select_rotating_relay_batch(
    all_enabled_sorted: &[PreAccelRelay],
    cursor: &mut usize,
    max_relays: usize,
) -> Vec<PreAccelRelay> {
    let total = all_enabled_sorted.len();
    if total == 0 || max_relays == 0 {
        return Vec::new();
    }
    if total <= max_relays {
        *cursor = 0;
        return all_enabled_sorted.to_vec();
    }
    let start = *cursor % total;
    let mut out = Vec::with_capacity(max_relays);
    for i in 0..max_relays {
        out.push(all_enabled_sorted[(start + i) % total].clone());
    }
    *cursor = (start + max_relays) % total;
    out
}

fn default_upload_probe_def(defs: &[ProbeDefinition]) -> ProbeDefinition {
    defs.iter()
        .find(|d| d.id == "builtin_upload")
        .cloned()
        .unwrap_or_else(|| ProbeDefinition {
            id: "builtin_upload".to_string(),
            name: "Cloudflare Upload Throughput".to_string(),
            kind: ProbeKind::Upload,
            target_url: "https://speed.cloudflare.com/__up".to_string(),
            method: "POST".to_string(),
            expected_status: Some(200),
            body_regex: None,
            payload_bytes: Some(2 * 1024 * 1024),
            timeout_ms: 10_000,
            builtin: true,
        })
}

fn default_download_probe_def(defs: &[ProbeDefinition]) -> ProbeDefinition {
    let mut def = defs
        .iter()
        .find(|d| d.id == "builtin_download")
        .cloned()
        .unwrap_or_else(|| ProbeDefinition {
            id: "builtin_download".to_string(),
            name: "Cloudflare Download Throughput".to_string(),
            kind: ProbeKind::Download,
            target_url: "https://speed.cloudflare.com/__down?bytes=2097152".to_string(),
            method: "GET".to_string(),
            expected_status: Some(200),
            body_regex: None,
            payload_bytes: Some(2 * 1024 * 1024),
            timeout_ms: 10_000,
            builtin: true,
        });
    def.payload_bytes = Some(2 * 1024 * 1024);
    def.timeout_ms = def.timeout_ms.clamp(4_000, 12_000);
    def
}

/// Check whether live user traffic (measured strictly BEFORE spawning an isolated probe core)
/// exceeds 1.5 MiB/s so background L2 checks defer during real large transfers without being
/// falsely tripped by routine chat bursts or the probe core's own TUN-DIRECT traffic.
fn is_heavy_live_traffic_busy(st: &AppState) -> bool {
    let cached = st
        .cached_metrics
        .read()
        .map(|g| *g)
        .unwrap_or_default();
    if cached.up_bps.max(cached.down_bps) >= POOL_MAINT_HEAVY_TRAFFIC_THRESHOLD_BPS {
        return true;
    }
    let now_ms = Utc::now().timestamp_millis();
    let cutoff_ms = now_ms.saturating_sub(POOL_MAINT_HEAVY_TRAFFIC_WINDOW_MS);
    let (peak_up, peak_down) = st.telemetry.traffic_peak_since(cutoff_ms);
    peak_up.max(peak_down) >= POOL_MAINT_HEAVY_TRAFFIC_THRESHOLD_BPS
}

/// Check high-priority preemption signals while a background L2 probe core is active.
/// Deliberately excludes main-core `/traffic` metrics because under Windows TUN mode
/// `catcloud-probe-core.exe` matches `PROCESS-NAME,...,DIRECT` inside Mihomo and its own
/// 2 MiB upload test traffic is counted in `/traffic`, which would otherwise self-cancel!
fn should_yield_background_maintenance(
    st: &AppState,
    cancel_rx: &tokio::sync::watch::Receiver<bool>,
) -> bool {
    *cancel_rx.borrow()
        || st.shutting_down.load(Ordering::SeqCst)
        || st.probe_running.load(Ordering::SeqCst)
        || st.account_guard_running.load(Ordering::SeqCst)
        || st.account_guard_manual_pending.load(Ordering::SeqCst)
}

/// Spawn a lightweight 1-second background watcher that triggers `cancel_tx` immediately if
/// manual speed tests, account-guard, or application shutdown arrive mid-transfer.
fn spawn_yield_watcher(
    app: &AppHandle,
    cancel_tx: tokio::sync::watch::Sender<bool>,
) -> tokio::task::JoinHandle<()> {
    let app_h = app.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            if *cancel_tx.borrow() {
                break;
            }
            let Some(st) = app_h.try_state::<AppState>() else {
                let _ = cancel_tx.send(true);
                break;
            };
            if st.shutting_down.load(Ordering::SeqCst)
                || st.probe_running.load(Ordering::SeqCst)
                || st.account_guard_running.load(Ordering::SeqCst)
                || st.account_guard_manual_pending.load(Ordering::SeqCst)
            {
                let _ = cancel_tx.send(true);
                break;
            }
        }
    })
}

async fn run_pool_maintenance_pass(
    app: &AppHandle,
    st: &AppState,
    last_slow_switch_by_group: &mut HashMap<String, Instant>,
    relay_cursor: &mut usize,
) -> bool {
    let cfg = st.snapshot_config();
    // Strict Direct-mode early exit: never fire background relay or node traffic when Direct.
    if cfg.proxy_mode == ProxyMode::Direct {
        return true;
    }
    if cfg.route_mode != RouteTargetMode::Group {
        return run_background_relay_speed_check(app, st, &cfg, relay_cursor).await;
    }

    let extra_candidates = st.extra_binary_candidates();
    let Ok(resolution) = resolve_mihomo_binary(&cfg, &st.paths, &extra_candidates, false) else {
        return false;
    };
    let Some(mihomo_bin) = resolution.path else {
        return false;
    };

    let temp_root = st.paths.runtime_dir.join("probe_sandbox");
    if std::fs::create_dir_all(&temp_root).is_err() {
        return false;
    }

    let now_utc = Utc::now();
    let now_inst = Instant::now();
    let health_pool = st.snapshot_node_health_pool();

    let (active_group_specs, all_nodes, all_groups, all_subs, all_snaps, probe_defs, host_affinities) = {
        let Ok(db) = st.storage.lock() else {
            return false;
        };
        let nodes = db.list_nodes().unwrap_or_default();
        let groups = db.list_multi_groups().unwrap_or_default();
        let subs = db.list_subscriptions().unwrap_or_default();
        let defs = db.list_probe_definitions().unwrap_or_default();
        let node_ids: Vec<String> = nodes.iter().map(|n| n.id.clone()).collect();
        let snaps = db
            .get_probe_snapshots_batch(&node_ids, None)
            .unwrap_or_default();
        let affinities = db.list_host_relay_affinities().ok();

        let primary_gid = cfg
            .active_group_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|aid| groups.iter().find(|g| g.id == aid).map(|g| g.id.clone()))
            .or_else(|| groups.first().map(|g| g.id.clone()));

        let mut specs: Vec<(MultiGroup, ProxyNode, Vec<AccountGuardService>)> = Vec::new();
        let mut seen_gids: HashSet<String> = HashSet::new();
        for g in &groups {
            let is_primary = primary_gid.as_deref() == Some(g.id.as_str());
            if !(is_primary || g.independent_routing) || !seen_gids.insert(g.id.clone()) {
                continue;
            }
            // Never touch or implicitly revive a strictly circuit-broken (`REJECT`) group.
            if g.state == MultiGroupState::CircuitOpen {
                continue;
            }
            if let Some(active) = commands::resolve_valid_group_active_node(g, &nodes) {
                let req_svcs = AccountGuardService::collect_from_tokens_and_gates(
                    &cfg.account_guard.protected_services,
                    &g.hard_gates,
                );
                specs.push((g.clone(), active.clone(), req_svcs));
            }
        }
        (specs, nodes, groups, subs, snaps, defs, affinities)
    };

    let active_node_ids_set: HashSet<String> = active_group_specs
        .iter()
        .map(|(_, active, _)| active.id.clone())
        .collect();
    let active_refs: Vec<(&MultiGroup, &ProxyNode, Vec<AccountGuardService>)> = active_group_specs
        .iter()
        .map(|(g, a, req)| (g, a, req.clone()))
        .collect();
    // Exclude nodes belonging to exhausted/expired subscriptions or broken chains from wasting
    // background L2 maintenance traffic while keeping `all_nodes` intact for chain affinity lookup.
    let maint_nodes = commands::effective_nodes_for_single_selection(
        &all_nodes,
        &all_subs,
        &all_groups,
        now_utc,
    );
    let target_nodes = select_l2_maintenance_candidates(
        &active_refs,
        &maint_nodes,
        &all_snaps,
        Some(&health_pool),
        now_inst,
        now_utc,
        POOL_MAINT_STALE_SPEED_SECS,
        POOL_MAINT_MAX_NODES_PER_RUN,
    );

    let mut fresh_samples: HashMap<String, SustainedUploadSample> = HashMap::new();
    let mut yielded_early = false;

    if !target_nodes.is_empty() {
        let Ok(_iso_guard) = st.isolated_probe_lock.try_lock() else {
            return false;
        };
        let (cancel_tx, mut cancel_rx) = tokio::sync::watch::channel(false);
        let watcher = spawn_yield_watcher(app, cancel_tx.clone());
        if let Ok(mut slot) = st.pool_maintenance_cancel_tx.lock() {
            *slot = Some(cancel_tx);
        }
        let _cancel_slot_guard = PoolMaintCancelSlotGuard { st };

        if should_yield_background_maintenance(st, &cancel_rx) {
            watcher.abort();
            return false;
        }

        let (preaccel_relays, dispatch_strategy) = load_preaccel_probe_plan(st, &cfg);
        let bucket_inputs: Vec<(ProxyNode, ())> =
            target_nodes.iter().map(|node| (node.clone(), ())).collect();
        let buckets = partition_probe_nodes_with_chain_affinity(
            &bucket_inputs,
            &all_nodes,
            &all_groups,
            &preaccel_relays,
            dispatch_strategy,
            cfg.preaccel.skip_443_native,
            host_affinities.as_ref(),
        );

        let up_def = default_upload_probe_def(&probe_defs);
        let dl_def = default_download_probe_def(&probe_defs);
        let up_cfg_pass1 = ThroughputProbeConfig {
            fuse_bytes: 512 * 1024,
            fuse_min_mbps: 0.2,
            max_payload_bytes: 2 * 1024 * 1024,
        };
        let up_cfg_pass2 = ThroughputProbeConfig {
            fuse_bytes: 2 * 1024 * 1024,
            fuse_min_mbps: 0.2,
            max_payload_bytes: 2 * 1024 * 1024,
        };
        let dl_cfg = ThroughputProbeConfig {
            fuse_bytes: 512 * 1024,
            fuse_min_mbps: 0.2,
            max_payload_bytes: 2 * 1024 * 1024,
        };

        let mut any_written = false;
        let mut probed_summary: Vec<String> = Vec::new();

        for bucket in buckets {
            if should_yield_background_maintenance(st, &cancel_rx) {
                yielded_early = true;
                break;
            }
            let bucket_nodes: Vec<ProxyNode> =
                bucket.items.into_iter().map(|(n, _)| n).collect();
            let probe_core = match tokio::select! {
                biased;
                _ = cancel_rx.wait_for(|&c| c) => {
                    yielded_early = true;
                    break;
                }
                res = IsolatedProbeCore::spawn_with_options_and_preaccel_pool_and_chain(
                    &mihomo_bin,
                    &temp_root,
                    &st.job_guard,
                    &bucket_nodes,
                    &[],
                    DEFAULT_READY_TIMEOUT,
                    &bucket.relays,
                    bucket.strategy,
                    cfg.preaccel.lb_strategy,
                    cfg.preaccel.skip_443_native,
                    Some(&bucket.chain_ctx),
                ) => res,
            } {
                Ok(core) => core,
                Err(err) => {
                    tracing::debug!("pool maintenance isolated core spawn failed: {err}");
                    continue;
                }
            };

            // Measure strictly serially (1 node at a time) so background maintenance NEVER
            // competes for local uplink bandwidth.
            for node in &bucket_nodes {
                if should_yield_background_maintenance(st, &cancel_rx) {
                    yielded_early = true;
                    break;
                }
                let Some(port) = probe_core.port_for_node(&node.id) else {
                    continue;
                };
                let Ok(client) = build_isolated_http_client(port, Duration::from_secs(12)) else {
                    continue;
                };

                let pass1 = tokio::select! {
                    biased;
                    _ = cancel_rx.wait_for(|&c| c) => {
                        yielded_early = true;
                        break;
                    }
                    rec = run_upload_probe_with_config(&client, &node.id, &up_def, &up_cfg_pass1) => rec,
                };

                let pass2 = if pass1.ok
                    && pass1
                        .up_mbps
                        .is_some_and(|v| v.is_finite() && v >= POOL_MAINT_SUSTAINED_PASS2_TRIGGER_MBPS)
                    && !should_yield_background_maintenance(st, &cancel_rx)
                {
                    let mut p2_def = up_def.clone();
                    p2_def.payload_bytes = Some(2 * 1024 * 1024);
                    p2_def.timeout_ms = p2_def.timeout_ms.clamp(5_000, 10_000);
                    let rec = tokio::select! {
                        biased;
                        _ = cancel_rx.wait_for(|&c| c) => {
                            yielded_early = true;
                            break;
                        }
                        rec = run_upload_probe_with_config(&client, &node.id, &p2_def, &up_cfg_pass2) => rec,
                    };
                    Some(rec)
                } else {
                    None
                };
                if yielded_early {
                    break;
                }

                let mut up_rec = combine_sustained_upload_passes(pass1, pass2);

                // If an active node looks severely slow or failed sustained pass-2, run ONE
                // confirmation 2 MiB upload check before declaring `confirmed_slow = true` so a
                // momentary Cloudflare hiccup never triggers an unnecessary smooth switch.
                let initially_slow = !up_rec.ok
                    || up_rec
                        .up_mbps
                        .is_none_or(|v| !v.is_finite() || v < POOL_MAINT_SUSTAINED_SLOW_UP_MBPS);
                let mut confirmed_slow = false;
                if initially_slow
                    && active_node_ids_set.contains(&node.id)
                    && !should_yield_background_maintenance(st, &cancel_rx)
                {
                    let mut recheck_def = up_def.clone();
                    recheck_def.payload_bytes = Some(2 * 1024 * 1024);
                    recheck_def.timeout_ms = recheck_def.timeout_ms.clamp(6_000, 10_000);
                    let recheck_rec = tokio::select! {
                        biased;
                        _ = cancel_rx.wait_for(|&c| c) => {
                            yielded_early = true;
                            break;
                        }
                        rec = run_upload_probe_with_config(&client, &node.id, &recheck_def, &up_cfg_pass2) => rec,
                    };
                    let recheck_slow = !recheck_rec.ok
                        || recheck_rec
                            .up_mbps
                            .is_none_or(|v| !v.is_finite() || v < POOL_MAINT_SUSTAINED_SLOW_UP_MBPS);
                    if recheck_slow {
                        confirmed_slow = true;
                    } else {
                        // Active node recovered on confirmation recheck -> adopt healthy rate.
                        up_rec = recheck_rec;
                    }
                }
                if yielded_early {
                    break;
                }

                let dl_rec = if !should_yield_background_maintenance(st, &cancel_rx) {
                    let rec = tokio::select! {
                        biased;
                        _ = cancel_rx.wait_for(|&c| c) => {
                            yielded_early = true;
                            None
                        }
                        rec = run_download_probe_with_config(&client, &node.id, &dl_def, &dl_cfg) => Some(rec),
                    };
                    rec
                } else {
                    yielded_early = true;
                    None
                };

                // Persist completed upload (and optional download) consistently before yielding.
                let mut recs = vec![up_rec.clone()];
                if let Some(ref d) = dl_rec {
                    recs.push(d.clone());
                }
                if let Ok(mut db) = st.storage.lock() {
                    if db.insert_probe_results_batch(&recs).is_ok() {
                        any_written = true;
                        let _ = db.prune_old_probe_results(POOL_MAINT_PRUNE_KEEP_PER_PROBE);
                    }
                }

                let down_ok = dl_rec.as_ref().is_none_or(|d| d.ok);
                let down_mbps = dl_rec
                    .as_ref()
                    .and_then(|d| d.down_mbps.filter(|v| d.ok && v.is_finite() && *v > 0.0));
                fresh_samples.insert(
                    node.id.clone(),
                    SustainedUploadSample {
                        ok: up_rec.ok,
                        up_mbps: up_rec.up_mbps,
                        down_ok,
                        down_mbps,
                        latency_ms: up_rec.latency_ms,
                        confirmed_slow,
                    },
                );

                let up_txt = up_rec
                    .up_mbps
                    .filter(|v| up_rec.ok && v.is_finite() && *v > 0.0)
                    .map(|v| format!("↑{v:.1}M"))
                    .unwrap_or_else(|| "↑失速/超时".to_string());
                let dl_txt = dl_rec
                    .as_ref()
                    .and_then(|d| d.down_mbps.filter(|v| d.ok && v.is_finite() && *v > 0.0))
                    .map(|v| format!("↓{v:.1}M"))
                    .unwrap_or_else(|| "↓--".to_string());
                probed_summary.push(format!("{}({up_txt}/{dl_txt})", node.name));

                if yielded_early {
                    break;
                }
            }

            let _ = probe_core.shutdown().await;
            if yielded_early {
                break;
            }
        }

        watcher.abort();
        drop(_cancel_slot_guard);
        drop(_iso_guard);

        if any_written {
            commands::emit_nodes_updated(app);
        }
        if !probed_summary.is_empty() {
            st.log_app_event(
                "info",
                "后台体检",
                &format!(
                    "错峰持续上下行体检完成（{} 个候选{}）：{}",
                    probed_summary.len(),
                    if yielded_early {
                        "，遇高优任务或大流量提前让路"
                    } else {
                        ""
                    },
                    probed_summary.join("、")
                ),
            );
        }
    }

    // Evaluate optional zero-disconnect smooth switch if an explicitly active node in a healthy
    // group was double-confirmed severely upload-throttled while a Tier-0 clean standby passing
    // all group gates measures >= 10 Mbps (>= 3x). Note: smooth switch preserves all in-flight
    // connections (`close_old_override = Some(false)`) and never checks main-core `/traffic` right
    // after our own probe just pushed 2 MiB through TUN-DIRECT.
    if !yielded_early && !active_group_specs.is_empty() {
        let latest_snaps = st
            .storage
            .lock()
            .ok()
            .map(|db| {
                let ids: Vec<String> = all_nodes.iter().map(|n| n.id.clone()).collect();
                db.get_probe_snapshots_batch(&ids, None).unwrap_or_default()
            })
            .unwrap_or(all_snaps);
        let latest_pool = st.snapshot_node_health_pool();
        let now_switch_inst = Instant::now();
        let now_switch_utc = Utc::now();

        for (group, active_node, required_services) in &active_group_specs {
            let cool_dur = Duration::from_secs(
                group
                    .cooldown_sec
                    .max(POOL_MAINT_SLOW_SWITCH_COOLDOWN_SECS),
            );
            if last_slow_switch_by_group
                .get(&group.id)
                .is_some_and(|t| now_switch_inst.saturating_duration_since(*t) < cool_dur)
                || st
                    .group_last_auto_switch_elapsed(&group.id)
                    .is_some_and(|elapsed| elapsed < cool_dur)
            {
                continue;
            }
            let switch_cooldowns =
                st.active_recently_switched_out_for_group(&group.id, now_switch_inst);
            let (effective_switch_nodes, exclusion) = commands::effective_nodes_for_group_selection(
                group,
                &all_nodes,
                &all_subs,
                &all_groups,
                now_switch_utc,
            );
            if let Some(decision) = decide_slow_active_smooth_switch(
                group,
                active_node,
                &effective_switch_nodes,
                &latest_snaps,
                &fresh_samples,
                Some(&latest_pool),
                required_services,
                cfg.account_guard.stale_snapshot_min,
                &switch_cooldowns,
                now_switch_inst,
                now_switch_utc,
            ) {
                if st.shutting_down.load(Ordering::SeqCst)
                    || st.probe_running.load(Ordering::SeqCst)
                    || st.account_guard_running.load(Ordering::SeqCst)
                {
                    break;
                }

                let keep_existing = matches!(group.switch_mode, SwitchMode::GracefulNewOnly);
                let switch_res = commands::select_group_node_in_place_checked_internal(
                    app,
                    st,
                    group.id.clone(),
                    decision.to_node_id.clone(),
                    None, // Honor group switch_mode (ForceCloseOld drains slow legacy connections on the demoted node).
                    Some(decision.from_node_name.clone()),
                    group.active_node_id.as_deref(),
                )
                .await;

                match switch_res {
                    Ok(_) => {
                        last_slow_switch_by_group.insert(group.id.clone(), Instant::now());
                        st.record_group_auto_switch(&group.id);
                        st.record_recently_switched_out(&group.id, &decision.from_node_id, cool_dur);
                        let active_desc = decision
                            .active_up_mbps
                            .map(|v| format!("{v:.2} Mbps"))
                            .unwrap_or_else(|| "连发超时/失速".to_string());
                        let conn_policy_desc = if keep_existing {
                            "不断开存量连接"
                        } else {
                            "已按组策略清理旧慢节点残留连接"
                        };
                        let msg = format!(
                            "分组「{}」后台持续上行体检二次确认现役节点「{}」严重限速（{active_desc}），已切换至已验净高速热备「{}」（持续上行 {:.2} Mbps，{conn_policy_desc}）",
                            group.name,
                            decision.from_node_name,
                            decision.to_node_name,
                            decision.backup_up_mbps
                        );
                        st.log_app_event("warning", "后台体检", &msg);
                        let wd_event = WatchdogDecisionEvent {
                            timestamp: Utc::now().to_rfc3339(),
                            group_id: group.id.clone(),
                            group_name: group.name.clone(),
                            trigger_reason: format!(
                                "后台错峰持续上行体检二次确认现役限速（{active_desc}）"
                            ),
                            action: "background_sustained_speed_switch".to_string(),
                            from_node_id: Some(decision.from_node_id.clone()),
                            from_node_name: Some(decision.from_node_name.clone()),
                            to_node_id: Some(decision.to_node_id.clone()),
                            to_node_name: Some(decision.to_node_name.clone()),
                            current_probe_summary: format!(
                                "原持续上行 {active_desc} -> 热备 {:.2} Mbps",
                                decision.backup_up_mbps
                            ),
                            candidates: Vec::new(),
                            next_recheck_at: None,
                            keep_existing_connections: keep_existing,
                        };
                        let _ = st.record_watchdog_decision_event(wd_event, None, None);
                        let _ = app.emit(
                            EVENT_STRATEGY_SWITCH,
                            serde_json::json!({
                                "group_name": group.name,
                                "from_node": decision.from_node_name,
                                "to_node": decision.to_node_name,
                                "reason": format!("后台持续上行体检二次确认现役限速（{active_desc}），已切至高速热备（{conn_policy_desc}）"),
                            }),
                        );
                    }
                    Err(err) if err.starts_with("ACTIVE_NODE_CHANGED") => {
                        st.log_app_event(
                            "info",
                            "后台体检",
                            &format!("分组「{}」已手动切线，跳过后台慢速平滑切优", group.name),
                        );
                    }
                    Err(err) => {
                        tracing::debug!("pool maintenance smooth switch failed: {err}");
                    }
                }
                continue;
            }

            // Cheap-first (data-saver) groups: when active sits on a higher multiplier,
            // gracefully migrate new traffic back to a recovered strictly-cheaper standby
            // without severing any in-flight streams (`close_old_override = Some(false)`).
            if exclusion.all_excluded_fallback {
                continue;
            }
            let Some(cheap_dec) = decide_cheaper_multiplier_smooth_switch(
                group,
                active_node,
                &effective_switch_nodes,
                &latest_snaps,
                &fresh_samples,
                Some(&latest_pool),
                required_services,
                cfg.account_guard.stale_snapshot_min,
                &switch_cooldowns,
                now_switch_inst,
                now_switch_utc,
            ) else {
                continue;
            };

            if st.shutting_down.load(Ordering::SeqCst)
                || st.probe_running.load(Ordering::SeqCst)
                || st.account_guard_running.load(Ordering::SeqCst)
            {
                break;
            }

            let switch_res = commands::select_group_node_in_place_checked_internal(
                app,
                st,
                group.id.clone(),
                cheap_dec.to_node_id.clone(),
                Some(false), // Graceful new-only: never disrupt active streams when returning to cheaper node.
                Some(cheap_dec.from_node_name.clone()),
                group.active_node_id.as_deref(),
            )
            .await;

            match switch_res {
                Ok(_) => {
                    last_slow_switch_by_group.insert(group.id.clone(), Instant::now());
                    st.record_group_auto_switch(&group.id);
                    let msg = format!(
                        "分组「{}」开启省流优先：检测到更低倍率健康节点「{}」（{:.2}x，持续上行 {:.2} Mbps）已就绪，已温和从「{}」（{:.2}x）回切省流（不中断存量连接）",
                        group.name,
                        cheap_dec.to_node_name,
                        cheap_dec.to_multiplier,
                        cheap_dec.to_up_mbps,
                        cheap_dec.from_node_name,
                        cheap_dec.from_multiplier
                    );
                    st.log_app_event("info", "省流切优", &msg);
                    let wd_event = WatchdogDecisionEvent {
                        timestamp: Utc::now().to_rfc3339(),
                        group_id: group.id.clone(),
                        group_name: group.name.clone(),
                        trigger_reason: format!(
                            "省流低倍率优先：更便宜健康节点（{:.2}x）已恢复可用",
                            cheap_dec.to_multiplier
                        ),
                        action: "background_cheap_multiplier_return".to_string(),
                        from_node_id: Some(cheap_dec.from_node_id.clone()),
                        from_node_name: Some(cheap_dec.from_node_name.clone()),
                        to_node_id: Some(cheap_dec.to_node_id.clone()),
                        to_node_name: Some(cheap_dec.to_node_name.clone()),
                        current_probe_summary: format!(
                            "{:.2}x -> {:.2}x（持续上行 {:.2} Mbps，温和不踢断旧连）",
                            cheap_dec.from_multiplier, cheap_dec.to_multiplier, cheap_dec.to_up_mbps
                        ),
                        candidates: Vec::new(),
                        next_recheck_at: None,
                        keep_existing_connections: true,
                    };
                    let _ = st.record_watchdog_decision_event(wd_event, None, None);
                    let _ = app.emit(
                        EVENT_STRATEGY_SWITCH,
                        serde_json::json!({
                            "group_name": group.name,
                            "from_node": cheap_dec.from_node_name,
                            "to_node": cheap_dec.to_node_name,
                            "reason": format!(
                                "省流低倍率优先：已温和切回更便宜健康节点（{:.2}x，不断开存量连接）",
                                cheap_dec.to_multiplier
                            ),
                        }),
                    );
                }
                Err(err) if err.starts_with("ACTIVE_NODE_CHANGED") => {
                    st.log_app_event(
                        "info",
                        "省流切优",
                        &format!("分组「{}」已手动切线，跳过省流低倍率回切", group.name),
                    );
                }
                Err(err) => {
                    tracing::debug!("pool maintenance cheap-return smooth switch failed: {err}");
                }
            }
        }
    }

    if yielded_early {
        return false;
    }

    // Re-check mode right before Part 2 in case the user switched to Direct mid-pass.
    let latest_cfg = st.snapshot_config();
    if latest_cfg.proxy_mode == ProxyMode::Direct {
        return true;
    }

    // Part 2: Off-peak domestic pre-acceleration relay end-to-end throughput health check.
    run_background_relay_speed_check(app, st, &latest_cfg, relay_cursor).await
}

async fn run_background_relay_speed_check(
    app: &AppHandle,
    st: &AppState,
    cfg: &catcloud_core::models::AppConfig,
    relay_cursor: &mut usize,
) -> bool {
    if !cfg.preaccel.enabled || cfg.proxy_mode == ProxyMode::Direct {
        return true;
    }
    let (enabled_relays, reference_node) = {
        let Ok(db) = st.storage.lock() else {
            return false;
        };
        let mut relays = db.list_preaccel_relays(true).unwrap_or_default();
        relays.retain(|r| !r.server.trim().is_empty() && r.port > 0);
        relays.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
        let batch_relays =
            select_rotating_relay_batch(&relays, relay_cursor, POOL_MAINT_RELAY_MAX_PER_RUN);
        if batch_relays.is_empty() {
            return true;
        }
        let relays_support_ipv6 = batch_relays.iter().all(|r| r.supports_ipv6);
        let groups = db.list_multi_groups().unwrap_or_default();
        let nodes = db.list_nodes().unwrap_or_default();
        let node_ids: Vec<String> = nodes.iter().map(|n| n.id.clone()).collect();
        let snaps = db
            .get_probe_snapshots_batch(&node_ids, None)
            .unwrap_or_default();
        let ref_node = select_healthy_relay_reference_node(
            &groups,
            &nodes,
            &snaps,
            cfg.route_mode,
            cfg.active_single_node_id.as_deref(),
            cfg.active_group_id.as_deref(),
            relays_support_ipv6,
        );
        (batch_relays, ref_node)
    };

    let Some(ref_node) = reference_node else {
        return true;
    };

    let extra_candidates = st.extra_binary_candidates();
    let Ok(resolution) = resolve_mihomo_binary(cfg, &st.paths, &extra_candidates, false) else {
        return false;
    };
    let Some(mihomo_bin) = resolution.path else {
        return false;
    };
    let temp_root = st.paths.runtime_dir.join("probe_sandbox");
    if std::fs::create_dir_all(&temp_root).is_err() {
        return false;
    }

    let Ok(_iso_guard) = st.isolated_probe_lock.try_lock() else {
        return false;
    };
    let (cancel_tx, mut cancel_rx) = tokio::sync::watch::channel(false);
    let watcher = spawn_yield_watcher(app, cancel_tx.clone());
    if let Ok(mut slot) = st.pool_maintenance_cancel_tx.lock() {
        *slot = Some(cancel_tx);
    }
    let _cancel_slot_guard = PoolMaintCancelSlotGuard { st };

    if should_yield_background_maintenance(st, &cancel_rx) {
        watcher.abort();
        return false;
    }

    let (probe_core, dual_ports) = match tokio::select! {
        biased;
        _ = cancel_rx.wait_for(|&c| c) => {
            watcher.abort();
            return false;
        }
        res = IsolatedProbeCore::spawn_for_preaccel_relay_dual_speeds(
            &mihomo_bin,
            &temp_root,
            &st.job_guard,
            &enabled_relays,
            Some(&ref_node),
            &[],
            DEFAULT_READY_TIMEOUT,
        ) => res,
    } {
        Ok(pair) => pair,
        Err(err) => {
            watcher.abort();
            tracing::debug!("background relay speed probe core spawn failed: {err}");
            return false;
        }
    };

    let port_map: HashMap<String, RelayDualSpeedPorts> = dual_ports
        .into_iter()
        .map(|entry| (entry.relay_id.clone(), entry))
        .collect();

    let tp_cfg = ThroughputProbeConfig {
        fuse_bytes: 512 * 1024,
        fuse_min_mbps: 0.2,
        max_payload_bytes: 2 * 1024 * 1024,
    };
    let up_def = ProbeDefinition {
        id: "bg_relay_upload".to_string(),
        name: "Background Relay Upload".to_string(),
        kind: ProbeKind::Upload,
        target_url: "https://speed.cloudflare.com/__up".to_string(),
        method: "POST".to_string(),
        expected_status: Some(200),
        body_regex: None,
        payload_bytes: Some(2 * 1024 * 1024),
        timeout_ms: 9_000,
        builtin: false,
    };
    let dl_def = ProbeDefinition {
        id: "bg_relay_download".to_string(),
        name: "Background Relay Download".to_string(),
        kind: ProbeKind::Download,
        target_url: "https://speed.cloudflare.com/__down?bytes=2097152".to_string(),
        method: "GET".to_string(),
        expected_status: Some(200),
        body_regex: None,
        payload_bytes: Some(2 * 1024 * 1024),
        timeout_ms: 9_000,
        builtin: false,
    };

    let mut observations: Vec<RelayMaintObservation> = Vec::with_capacity(enabled_relays.len());
    let mut yielded_early = false;

    for relay in &enabled_relays {
        if should_yield_background_maintenance(st, &cancel_rx) {
            yielded_early = true;
            break;
        }
        let Some(ports) = port_map.get(&relay.id) else {
            continue;
        };
        let Some(chain_port) = ports.chain_port else {
            continue;
        };

        let direct_rtt_ms = tokio::select! {
            biased;
            _ = cancel_rx.wait_for(|&c| c) => {
                yielded_early = true;
                break;
            }
            rtt = commands::measure_relay_real_rtt_ms(relay) => rtt.ok(),
        };
        let (recorded_direct_ms, _, _) = commands::split_relay_direct_and_chain_latency(
            direct_rtt_ms,
            relay.last_probe_ms,
            None,
        );

        let Ok(client) = build_isolated_http_client(chain_port, Duration::from_secs(11)) else {
            observations.push(RelayMaintObservation {
                relay_id: relay.id.clone(),
                relay_name: relay.name.clone(),
                direct_rtt_ms: recorded_direct_ms,
                chain_ok: false,
                chain_up_mbps: None,
                chain_down_mbps: None,
            });
            continue;
        };

        let mut up_rec = tokio::select! {
            biased;
            _ = cancel_rx.wait_for(|&c| c) => {
                yielded_early = true;
                break;
            }
            rec = run_upload_probe_with_config(&client, &relay.id, &up_def, &tp_cfg) => rec,
        };
        // Double-confirm any low/failed end-to-end relay upload (< 3.0 Mbps or timeout) with ONE
        // immediate 2 MiB confirmation upload before demoting/failing over the relay so a single
        // transient hiccup never disconnects live streams unnecessarily, always retaining any valid
        // positive recheck speed (`> 0.0 Mbps`) instead of discarding it back to `0.0` sentinel.
        let initial_up_low = !up_rec.ok
            || up_rec
                .up_mbps
                .is_none_or(|v| !v.is_finite() || v < RELAY_DEGRADED_SPEED_THRESHOLD_MBPS);
        if initial_up_low && !should_yield_background_maintenance(st, &cancel_rx) {
            let recheck_rec = tokio::select! {
                biased;
                _ = cancel_rx.wait_for(|&c| c) => {
                    yielded_early = true;
                    break;
                }
                rec = run_upload_probe_with_config(&client, &relay.id, &up_def, &tp_cfg) => rec,
            };
            up_rec = merge_relay_recheck_probe(up_rec, recheck_rec, true);
        }
        let dl_rec = if !should_yield_background_maintenance(st, &cancel_rx) {
            let mut rec = tokio::select! {
                biased;
                _ = cancel_rx.wait_for(|&c| c) => {
                    yielded_early = true;
                    break;
                }
                rec = run_download_probe_with_config(&client, &relay.id, &dl_def, &tp_cfg) => rec,
            };
            // Symmetrically double-confirm any low/failed end-to-end relay download (< 3.0 Mbps or
            // timeout) with ONE immediate 2 MiB confirmation download, retaining any valid positive
            // recheck speed (`> 0.0 Mbps`) rather than falling back to a `0.0` failed sentinel.
            let initial_dl_low = !rec.ok
                || rec
                    .down_mbps
                    .is_none_or(|v| !v.is_finite() || v < RELAY_DEGRADED_SPEED_THRESHOLD_MBPS);
            if initial_dl_low && !should_yield_background_maintenance(st, &cancel_rx) {
                let recheck_dl = tokio::select! {
                    biased;
                    _ = cancel_rx.wait_for(|&c| c) => {
                        yielded_early = true;
                        break;
                    }
                    r = run_download_probe_with_config(&client, &relay.id, &dl_def, &tp_cfg) => r,
                };
                rec = merge_relay_recheck_probe(rec, recheck_dl, false);
            }
            Some(rec)
        } else {
            yielded_early = true;
            break;
        };

        let up_mbps = up_rec
            .up_mbps
            .filter(|v| up_rec.ok && v.is_finite() && *v > 0.0);
        let down_mbps = dl_rec
            .as_ref()
            .and_then(|d| d.down_mbps.filter(|v| d.ok && v.is_finite() && *v > 0.0));
        let chain_ok = up_mbps.is_some() || down_mbps.is_some();

        observations.push(RelayMaintObservation {
            relay_id: relay.id.clone(),
            relay_name: relay.name.clone(),
            direct_rtt_ms: recorded_direct_ms,
            chain_ok,
            chain_up_mbps: up_mbps,
            chain_down_mbps: down_mbps,
        });
    }

    let _ = probe_core.shutdown().await;
    watcher.abort();
    drop(_cancel_slot_guard);
    drop(_iso_guard);

    if yielded_early || observations.is_empty() {
        return !yielded_early;
    }

    let actions = classify_background_relay_batch(&observations);
    let mut any_updated = false;
    let mut summary_parts: Vec<String> = Vec::with_capacity(observations.len());
    let mut debounce_observe_logs: Vec<String> = Vec::new();

    // Snapshot latest DB `last_down_mbps` baselines first (brief lock, released before touching
    // `st.relay_low_down_streaks` to avoid any nested lock ordering).
    let prev_down_by_id: HashMap<String, Option<f64>> = st
        .storage
        .lock()
        .ok()
        .map(|db| {
            db.list_preaccel_relays(false)
                .unwrap_or_default()
                .into_iter()
                .map(|r| (r.id, r.last_down_mbps))
                .collect()
        })
        .unwrap_or_else(|| {
            enabled_relays
                .iter()
                .map(|r| (r.id.clone(), r.last_down_mbps))
                .collect()
        });

    enum ResolvedRelayPersistOp<'a> {
        UpdateE2e {
            relay_id: &'a str,
            direct_rtt_ms: Option<f64>,
            up_mbps: Option<f64>,
            down_mbps: Option<f64>,
        },
        MarkFailed {
            relay_id: &'a str,
            failed_probe_ms: Option<f64>,
        },
        UpdateDirectRttOnly {
            relay_id: &'a str,
            direct_rtt_ms: f64,
        },
    }

    let mut persist_ops: Vec<ResolvedRelayPersistOp<'_>> = Vec::with_capacity(observations.len());

    for (obs, action) in observations.iter().zip(actions.iter()) {
        match action {
            RelayMaintAction::UpdateE2eMetrics {
                relay_id,
                direct_rtt_ms,
                up_mbps,
                down_mbps,
            } => {
                let prev_down = prev_down_by_id.get(relay_id.as_str()).copied().flatten();
                let debounce = apply_relay_low_down_debounce(*up_mbps, *down_mbps, prev_down, || {
                    st.increment_relay_low_down_streak(relay_id)
                });
                let u = up_mbps
                    .map(|v| {
                        if v <= RELAY_FAILED_SPEED_SENTINEL_MBPS {
                            "↑失速0M".to_string()
                        } else {
                            format!("↑{v:.1}M")
                        }
                    })
                    .unwrap_or_else(|| "↑--".to_string());
                match debounce {
                    RelayLowDownDebounceOutcome::HoldBaselineForDebounce {
                        preserved_down_mbps,
                        observed_down_mbps,
                        observed_up_mbps,
                    } => {
                        persist_ops.push(ResolvedRelayPersistOp::UpdateE2e {
                            relay_id: relay_id.as_str(),
                            direct_rtt_ms: *direct_rtt_ms,
                            up_mbps: *up_mbps,
                            down_mbps: preserved_down_mbps,
                        });
                        debounce_observe_logs.push(format!(
                            "中转「{}」首轮纯下行偏低 ({observed_down_mbps:.1}M，上行 {observed_up_mbps:.1}M 正常)，防抖观察暂保留原下行基线，待下轮二次确认",
                            obs.relay_name
                        ));
                        summary_parts.push(format!(
                            "{}({u}/↓{observed_down_mbps:.1}M防抖观察)",
                            obs.relay_name
                        ));
                    }
                    RelayLowDownDebounceOutcome::Persist {
                        effective_down_mbps,
                        confirmed_after_debounce,
                        reset_streak,
                    } => {
                        if reset_streak {
                            st.reset_relay_low_down_streak(relay_id);
                        }
                        persist_ops.push(ResolvedRelayPersistOp::UpdateE2e {
                            relay_id: relay_id.as_str(),
                            direct_rtt_ms: *direct_rtt_ms,
                            up_mbps: *up_mbps,
                            down_mbps: effective_down_mbps,
                        });
                        let d = effective_down_mbps
                            .map(|v| {
                                if v <= RELAY_FAILED_SPEED_SENTINEL_MBPS {
                                    "↓失速0M".to_string()
                                } else if confirmed_after_debounce {
                                    format!("↓{v:.1}M(连续2轮确认)")
                                } else {
                                    format!("↓{v:.1}M")
                                }
                            })
                            .unwrap_or_else(|| "↓--".to_string());
                        summary_parts.push(format!("{}({u}/{d})", obs.relay_name));
                    }
                }
            }
            RelayMaintAction::MarkFailed {
                relay_id,
                failed_probe_ms,
            } => {
                st.reset_relay_low_down_streak(relay_id);
                persist_ops.push(ResolvedRelayPersistOp::MarkFailed {
                    relay_id: relay_id.as_str(),
                    failed_probe_ms: *failed_probe_ms,
                });
                summary_parts.push(format!("{}(端到端失速/失败)", obs.relay_name));
            }
            RelayMaintAction::UpdateDirectRttOnly {
                relay_id,
                direct_rtt_ms,
            } => {
                st.reset_relay_low_down_streak(relay_id);
                persist_ops.push(ResolvedRelayPersistOp::UpdateDirectRttOnly {
                    relay_id: relay_id.as_str(),
                    direct_rtt_ms: *direct_rtt_ms,
                });
                summary_parts.push(format!(
                    "{}(仅更新RTT={:.1}ms，参考节点异常免责)",
                    obs.relay_name, direct_rtt_ms
                ));
            }
            RelayMaintAction::NoOp => {}
        }
    }

    if let Ok(db) = st.storage.lock() {
        for op in persist_ops {
            match op {
                ResolvedRelayPersistOp::UpdateE2e {
                    relay_id,
                    direct_rtt_ms,
                    up_mbps,
                    down_mbps,
                } => {
                    if db
                        .replace_preaccel_e2e_speed_metrics(
                            relay_id,
                            direct_rtt_ms,
                            up_mbps,
                            down_mbps,
                            Some(Some(ref_node.name.as_str())),
                        )
                        .is_ok()
                    {
                        any_updated = true;
                    }
                }
                ResolvedRelayPersistOp::MarkFailed {
                    relay_id,
                    failed_probe_ms,
                } => {
                    if db
                        .mark_preaccel_relay_probe_failed(relay_id, failed_probe_ms)
                        .is_ok()
                    {
                        any_updated = true;
                    }
                }
                ResolvedRelayPersistOp::UpdateDirectRttOnly {
                    relay_id,
                    direct_rtt_ms,
                } => {
                    // Strictly update RTT ONLY without clearing prior 0.0 Mbps failed sentinels
                    // so dead relays are never whitewashed during an overseas reference outage.
                    if db
                        .update_preaccel_probe_rtt_only(relay_id, direct_rtt_ms)
                        .is_ok()
                    {
                        any_updated = true;
                    }
                }
            }
        }
    }

    for msg in debounce_observe_logs {
        st.log_app_event("info", "后台体检", &msg);
    }
    if any_updated {
        commands::emit_relays_updated(app);
    }
    if !summary_parts.is_empty() {
        st.log_app_event(
            "info",
            "后台体检",
            &format!(
                "国内提速中转错峰上下行体检完成（参考节点「{}」）：{}",
                ref_node.name,
                summary_parts.join("、")
            ),
        );
    }
    if any_updated {
        if let Some(failover) =
            commands::maybe_auto_failover_degraded_preaccel_relay(app, st, "后台错峰中转体检").await
        {
            st.reset_relay_low_down_streak(&failover.departed_relay_id);
        }
    }

    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_node(id: &str, name: &str) -> ProxyNode {
        ProxyNode {
            id: id.to_string(),
            name: name.to_string(),
            protocol: "vless".to_string(),
            enabled: true,
            ..Default::default()
        }
    }

    fn mk_clean_fresh_snap(
        node_id: &str,
        now: DateTime<Utc>,
        l2_age_mins: Option<i64>,
    ) -> ProbeSnapshot {
        let l1_ts = (now - chrono::Duration::minutes(5)).to_rfc3339();
        let mut snap = ProbeSnapshot {
            node_id: node_id.to_string(),
            ok: true,
            google_clean: Some(true),
            ip_risk_level: Some("clean".to_string()),
            recent_google_dirty_count: 0,
            tested_at: l1_ts.clone(),
            ..Default::default()
        };
        snap.per_probe_tested_at
            .insert("builtin_google_cn".to_string(), l1_ts.clone());
        snap.per_probe_tested_at
            .insert("builtin_unlock_gemini".to_string(), l1_ts);
        snap.unlocked_sites.insert("gemini".to_string(), true);
        if let Some(mins) = l2_age_mins {
            let l2_ts = (now - chrono::Duration::minutes(mins)).to_rfc3339();
            snap.per_probe_tested_at
                .insert("builtin_upload".to_string(), l2_ts.clone());
            snap.per_probe_tested_at
                .insert("builtin_download".to_string(), l2_ts);
            snap.per_probe_ok.insert("builtin_upload".to_string(), true);
            snap.per_probe_ok
                .insert("builtin_download".to_string(), true);
        }
        snap
    }

    #[test]
    fn select_l2_candidates_honors_group_required_services_and_skips_dirty_or_fresh() {
        let now = Utc::now();
        let now_inst = Instant::now();
        let active = mk_node("n-active", "Active");
        let missing = mk_node("n-missing", "MissingL2");
        let unguarded_site_fail = mk_node("n-no-claude", "NoClaudeButOk");
        let stale = mk_node("n-stale", "StaleL2");
        let fresh = mk_node("n-fresh", "FreshL2");
        let dirty = mk_node("n-dirty", "DirtyNode");
        let repeat_dirty = mk_node("n-repeat", "RepeatDirty");

        let nodes = vec![
            active.clone(),
            missing.clone(),
            unguarded_site_fail.clone(),
            stale.clone(),
            fresh.clone(),
            dirty.clone(),
            repeat_dirty.clone(),
        ];
        let group = MultiGroup {
            id: "g1".to_string(),
            name: "TW".to_string(),
            member_node_ids: nodes.iter().map(|n| n.id.clone()).collect(),
            active_node_id: Some("n-active".to_string()),
            ..Default::default()
        };
        let req = vec![AccountGuardService::GoogleClean, AccountGuardService::Gemini];

        let mut snaps = HashMap::new();
        snaps.insert(
            "n-active".into(),
            mk_clean_fresh_snap("n-active", now, Some(45)),
        );
        snaps.insert("n-missing".into(), mk_clean_fresh_snap("n-missing", now, None));
        // Claude is false, but this group only guards GoogleClean + Gemini -> MUST remain eligible!
        let mut s_no_claude = mk_clean_fresh_snap("n-no-claude", now, None);
        s_no_claude.unlocked_sites.insert("claude".into(), false);
        snaps.insert("n-no-claude".into(), s_no_claude);

        snaps.insert("n-stale".into(), mk_clean_fresh_snap("n-stale", now, Some(90)));
        snaps.insert("n-fresh".into(), mk_clean_fresh_snap("n-fresh", now, Some(10)));

        let mut s_dirty = mk_clean_fresh_snap("n-dirty", now, None);
        s_dirty.google_clean = Some(false);
        snaps.insert("n-dirty".into(), s_dirty);

        let mut s_rep = mk_clean_fresh_snap("n-repeat", now, None);
        s_rep.recent_google_dirty_count = 3;
        snaps.insert("n-repeat".into(), s_rep);

        let picked = select_l2_maintenance_candidates(
            &[(&group, &active, req)],
            &nodes,
            &snaps,
            None,
            now_inst,
            now,
            POOL_MAINT_STALE_SPEED_SECS,
            6,
        );
        let ids: Vec<&str> = picked.iter().map(|n| n.id.as_str()).collect();
        assert_eq!(ids, vec!["n-active", "n-missing", "n-no-claude", "n-stale"]);
    }

    #[test]
    fn combine_sustained_upload_catches_burst_decay_and_pass2_timeout() {
        let p1 = ProbeResultRecord {
            node_id: "n1".into(),
            probe_id: "builtin_upload".into(),
            tested_at: "2026-12-08T00:00:00Z".into(),
            ok: true,
            latency_ms: Some(600.0),
            up_mbps: Some(25.1),
            ..Default::default()
        };

        let p2_slow = ProbeResultRecord {
            node_id: "n1".into(),
            probe_id: "builtin_upload".into(),
            tested_at: "2026-12-08T00:00:03Z".into(),
            ok: true,
            latency_ms: Some(3800.0),
            up_mbps: Some(4.2),
            ..Default::default()
        };
        let combined_slow = combine_sustained_upload_passes(p1.clone(), Some(p2_slow));
        assert!(combined_slow.ok);
        assert_eq!(combined_slow.up_mbps, Some(4.2));

        let p2_fail = ProbeResultRecord {
            node_id: "n1".into(),
            probe_id: "builtin_upload".into(),
            tested_at: "2026-12-08T00:00:10Z".into(),
            ok: false,
            detail: Some("upload timed out".into()),
            ..Default::default()
        };
        let combined_fail = combine_sustained_upload_passes(p1, Some(p2_fail));
        assert!(!combined_fail.ok);
        assert_eq!(combined_fail.up_mbps, None);
    }

    #[test]
    fn slow_active_smooth_switch_blocks_circuit_open_unconfirmed_udp_and_uses_fresh_standby() {
        let now = Utc::now();
        let now_inst = Instant::now();
        let active = mk_node("n-active", "Shark-TW03");
        let fast_fresh_db = mk_node("n-fast-db", "Yesha-TW06");
        let fast_udp = ProxyNode {
            protocol: "hysteria2".into(),
            ..mk_node("n-fast-udp", "PureUDP")
        };
        let fast_bad_dl = mk_node("n-fast-nodl", "NoDownload");

        let nodes = vec![
            active.clone(),
            fast_fresh_db.clone(),
            fast_udp.clone(),
            fast_bad_dl.clone(),
        ];
        let mut group = MultiGroup {
            id: "g1".into(),
            name: "台湾多选组".into(),
            mode: MultiGroupMode::StickyBest,
            state: MultiGroupState::Healthy,
            member_node_ids: nodes.iter().map(|n| n.id.clone()).collect(),
            active_node_id: Some("n-active".into()),
            ..Default::default()
        };
        let req = vec![AccountGuardService::GoogleClean, AccountGuardService::Gemini];

        let mut snaps = HashMap::new();
        snaps.insert("n-active".into(), mk_clean_fresh_snap("n-active", now, Some(1)));
        // `n-fast-db` was probed 10 minutes ago (not in `fresh_samples`) with 48 Mbps upload -> eligible!
        let mut s_db = mk_clean_fresh_snap("n-fast-db", now, Some(10));
        s_db.up_mbps = Some(48.0);
        s_db.down_mbps = Some(60.0);
        snaps.insert("n-fast-db".into(), s_db);
        snaps.insert("n-fast-udp".into(), mk_clean_fresh_snap("n-fast-udp", now, Some(1)));
        snaps.insert("n-fast-nodl".into(), mk_clean_fresh_snap("n-fast-nodl", now, Some(1)));

        let mut samples = HashMap::new();
        // Unconfirmed single hiccup -> must NOT switch.
        samples.insert(
            "n-active".into(),
            SustainedUploadSample {
                ok: false,
                up_mbps: None,
                down_ok: true,
                down_mbps: Some(30.0),
                latency_ms: Some(180.0),
                confirmed_slow: false,
            },
        );
        samples.insert(
            "n-fast-udp".into(),
            SustainedUploadSample {
                ok: true,
                up_mbps: Some(90.0),
                down_ok: true,
                down_mbps: Some(60.0),
                latency_ms: Some(80.0),
                confirmed_slow: false,
            },
        );
        samples.insert(
            "n-fast-nodl".into(),
            SustainedUploadSample {
                ok: true,
                up_mbps: Some(85.0),
                down_ok: false,
                down_mbps: None,
                latency_ms: Some(80.0),
                confirmed_slow: false,
            },
        );

        assert!(
            decide_slow_active_smooth_switch(
                &group,
                &active,
                &nodes,
                &snaps,
                &samples,
                None,
                &req,
                30,
                &HashSet::new(),
                now_inst,
                now,
            )
            .is_none(),
            "unconfirmed single hiccup must never trigger switch"
        );

        // Once confirmed slow -> skips pure-UDP & download-failed nodes and picks fresh DB standby `n-fast-db`!
        samples.get_mut("n-active").unwrap().confirmed_slow = true;
        let dec = decide_slow_active_smooth_switch(
            &group,
            &active,
            &nodes,
            &snaps,
            &samples,
            None,
            &req,
            30,
            &HashSet::new(),
            now_inst,
            now,
        )
        .expect("confirmed slow active should switch to fresh Tier-0 standby");
        assert_eq!(dec.to_node_id, "n-fast-db");

        // CircuitOpen group must NEVER be revived by slow-speed smooth switch.
        group.state = MultiGroupState::CircuitOpen;
        assert!(
            decide_slow_active_smooth_switch(
                &group,
                &active,
                &nodes,
                &snaps,
                &samples,
                None,
                &req,
                30,
                &HashSet::new(),
                now_inst,
                now,
            )
            .is_none()
        );
    }

    #[test]
    fn background_relay_batch_marks_one_way_dead_with_zero_sentinel_and_guards_ref_outage() {
        // Case 1: One-way dead (upload timed out = None, download ok = 12.0 Mbps) MUST write 0.0 sentinel!
        let one_way = vec![RelayMaintObservation {
            relay_id: "r-oneway".into(),
            relay_name: "OneWay".into(),
            direct_rtt_ms: Some(20.0),
            chain_ok: true,
            chain_up_mbps: None,
            chain_down_mbps: Some(12.0),
        }];
        let act = classify_background_relay_batch(&one_way);
        assert_eq!(
            act[0],
            RelayMaintAction::UpdateE2eMetrics {
                relay_id: "r-oneway".into(),
                direct_rtt_ms: Some(20.0),
                up_mbps: Some(RELAY_FAILED_SPEED_SENTINEL_MBPS),
                down_mbps: Some(12.0),
            }
        );

        // Case 2: Reference outage (both fail e2e while domestic RTT healthy) -> UpdateDirectRttOnly.
        let ref_down = vec![
            RelayMaintObservation {
                relay_id: "r1".into(),
                relay_name: "HZ".into(),
                direct_rtt_ms: Some(20.0),
                chain_ok: false,
                chain_up_mbps: None,
                chain_down_mbps: None,
            },
            RelayMaintObservation {
                relay_id: "r2".into(),
                relay_name: "SH".into(),
                direct_rtt_ms: Some(24.0),
                chain_ok: false,
                chain_up_mbps: None,
                chain_down_mbps: None,
            },
        ];
        let safe = classify_background_relay_batch(&ref_down);
        assert!(matches!(safe[0], RelayMaintAction::UpdateDirectRttOnly { .. }));
        assert!(matches!(safe[1], RelayMaintAction::UpdateDirectRttOnly { .. }));

        // Case 3: Half-dead reference node (both relays have healthy domestic RTT, neither reaches
        // >= 3.0 Mbps download, and one timed out to None while the other squeezed 0.7 Mbps) MUST
        // ALSO exempt the whole batch with UpdateDirectRttOnly rather than condemning SH with 0.0!
        let ref_half_dead = vec![
            RelayMaintObservation {
                relay_id: "r-hz".into(),
                relay_name: "HZ".into(),
                direct_rtt_ms: Some(19.0),
                chain_ok: true,
                chain_up_mbps: Some(1.2),
                chain_down_mbps: Some(0.7),
            },
            RelayMaintObservation {
                relay_id: "r-sh".into(),
                relay_name: "SH".into(),
                direct_rtt_ms: Some(19.1),
                chain_ok: true,
                chain_up_mbps: Some(0.52),
                chain_down_mbps: None,
            },
        ];
        let half_dead_safe = classify_background_relay_batch(&ref_half_dead);
        assert!(matches!(
            half_dead_safe[0],
            RelayMaintAction::UpdateDirectRttOnly { .. }
        ));
        assert!(matches!(
            half_dead_safe[1],
            RelayMaintAction::UpdateDirectRttOnly { .. }
        ));

        // Case 4: Real single-relay failure (HZ healthy 18M/8.5M while SH collapsed 0.52M/None)
        // MUST NOT be exempted: SH must still receive 0.0 download sentinel for immediate failover.
        let real_single_fail = vec![
            RelayMaintObservation {
                relay_id: "r-hz".into(),
                relay_name: "HZ".into(),
                direct_rtt_ms: Some(19.0),
                chain_ok: true,
                chain_up_mbps: Some(18.0),
                chain_down_mbps: Some(8.5),
            },
            RelayMaintObservation {
                relay_id: "r-sh".into(),
                relay_name: "SH".into(),
                direct_rtt_ms: Some(19.1),
                chain_ok: true,
                chain_up_mbps: Some(0.52),
                chain_down_mbps: None,
            },
        ];
        let single_fail_act = classify_background_relay_batch(&real_single_fail);
        assert_eq!(
            single_fail_act[1],
            RelayMaintAction::UpdateE2eMetrics {
                relay_id: "r-sh".into(),
                direct_rtt_ms: Some(19.1),
                up_mbps: Some(0.52),
                down_mbps: Some(RELAY_FAILED_SPEED_SENTINEL_MBPS),
            }
        );

        // Case 5: Evening moderate download dip on both relays (both >= 1.0M, neither collapsed)
        // stays in UpdateE2eMetrics so cross-round 2-strike debounce can handle it normally.
        let moderate_both = vec![
            RelayMaintObservation {
                relay_id: "r-hz".into(),
                relay_name: "HZ".into(),
                direct_rtt_ms: Some(19.0),
                chain_ok: true,
                chain_up_mbps: Some(18.0),
                chain_down_mbps: Some(2.1),
            },
            RelayMaintObservation {
                relay_id: "r-sh".into(),
                relay_name: "SH".into(),
                direct_rtt_ms: Some(19.1),
                chain_ok: true,
                chain_up_mbps: Some(20.0),
                chain_down_mbps: Some(1.8),
            },
        ];
        let mod_act = classify_background_relay_batch(&moderate_both);
        assert!(matches!(mod_act[0], RelayMaintAction::UpdateE2eMetrics { .. }));
        assert!(matches!(mod_act[1], RelayMaintAction::UpdateE2eMetrics { .. }));
    }

    #[test]
    fn rotating_relay_batch_covers_pools_larger_than_cap() {
        let relays: Vec<PreAccelRelay> = (1..=8)
            .map(|i| PreAccelRelay {
                id: format!("r{i}"),
                name: format!("R{i}"),
                enabled: true,
                priority: i,
                ..Default::default()
            })
            .collect();
        let mut cursor = 0usize;
        let b1: Vec<String> = select_rotating_relay_batch(&relays, &mut cursor, 6)
            .into_iter()
            .map(|r| r.id)
            .collect();
        let b2: Vec<String> = select_rotating_relay_batch(&relays, &mut cursor, 6)
            .into_iter()
            .map(|r| r.id)
            .collect();
        assert_eq!(b1, vec!["r1", "r2", "r3", "r4", "r5", "r6"]);
        assert_eq!(b2, vec!["r7", "r8", "r1", "r2", "r3", "r4"]);
    }

    #[test]
    fn merge_relay_recheck_retains_positive_sub_3mbps_reading_symmetrically_for_up_and_down() {
        let fail_up = ProbeResultRecord {
            node_id: "r1".into(),
            probe_id: "bg_relay_upload".into(),
            ok: false,
            up_mbps: None,
            detail: Some("timeout".into()),
            ..Default::default()
        };
        let recheck_up_18 = ProbeResultRecord {
            node_id: "r1".into(),
            probe_id: "bg_relay_upload".into(),
            ok: true,
            up_mbps: Some(1.8),
            ..Default::default()
        };
        let merged_up = merge_relay_recheck_probe(fail_up, recheck_up_18, true);
        assert!(merged_up.ok);
        assert_eq!(
            merged_up.up_mbps,
            Some(1.8),
            "initial upload failure + 1.8M recheck must keep 1.8M instead of writing 0.0 sentinel"
        );

        let fail_dl = ProbeResultRecord {
            node_id: "r1".into(),
            probe_id: "bg_relay_download".into(),
            ok: false,
            down_mbps: None,
            detail: Some("timeout".into()),
            ..Default::default()
        };
        let recheck_dl_18 = ProbeResultRecord {
            node_id: "r1".into(),
            probe_id: "bg_relay_download".into(),
            ok: true,
            down_mbps: Some(1.8),
            ..Default::default()
        };
        let merged_dl = merge_relay_recheck_probe(fail_dl, recheck_dl_18, false);
        assert!(merged_dl.ok);
        assert_eq!(
            merged_dl.down_mbps,
            Some(1.8),
            "initial download failure + 1.8M recheck must keep 1.8M instead of writing 0.0 sentinel"
        );

        // When both initial and recheck return positive speeds, keep the max.
        let init_dl_15 = ProbeResultRecord {
            node_id: "r1".into(),
            probe_id: "bg_relay_download".into(),
            ok: true,
            down_mbps: Some(1.5),
            ..Default::default()
        };
        let recheck_dl_26 = ProbeResultRecord {
            node_id: "r1".into(),
            probe_id: "bg_relay_download".into(),
            ok: true,
            down_mbps: Some(2.6),
            ..Default::default()
        };
        let best_dl = merge_relay_recheck_probe(init_dl_15, recheck_dl_26, false);
        assert_eq!(best_dl.down_mbps, Some(2.6));
    }

    #[test]
    fn relay_low_down_debounce_holds_first_moderate_dip_confirms_second_and_never_delays_collapse() {
        let mut streak = 0u32;

        // Round 1: moderate download-only dip (up=15M, down=2.2M) on healthy 14M baseline -> hold 14M.
        let r1 = apply_relay_low_down_debounce(Some(15.0), Some(2.2), Some(14.0), || {
            streak += 1;
            streak
        });
        assert_eq!(
            r1,
            RelayLowDownDebounceOutcome::HoldBaselineForDebounce {
                preserved_down_mbps: Some(14.0),
                observed_down_mbps: 2.2,
                observed_up_mbps: 15.0,
            }
        );
        assert_eq!(streak, 1);

        // Round 2: second consecutive moderate dip -> confirm and persist 2.2M + reset streak.
        let r2 = apply_relay_low_down_debounce(Some(15.0), Some(2.2), Some(14.0), || {
            streak += 1;
            streak
        });
        assert_eq!(
            r2,
            RelayLowDownDebounceOutcome::Persist {
                effective_down_mbps: Some(2.2),
                confirmed_after_debounce: true,
                reset_streak: true,
            }
        );
        if matches!(r2, RelayLowDownDebounceOutcome::Persist { reset_streak: true, .. }) {
            streak = 0;
        }

        // Severe collapse (< 1.0 Mbps) MUST take effect immediately on round 1 without debouncing.
        let collapse = apply_relay_low_down_debounce(Some(15.0), Some(0.6), Some(14.0), || {
            streak += 1;
            streak
        });
        assert_eq!(
            collapse,
            RelayLowDownDebounceOutcome::Persist {
                effective_down_mbps: Some(0.6),
                confirmed_after_debounce: false,
                reset_streak: true,
            }
        );
        assert_eq!(streak, 0, "collapse path must not wait on debounce streak");

        // Mid-window recovery (>= 3.0M) resets streak so a later dip starts fresh at round 1.
        let dip_again = apply_relay_low_down_debounce(Some(15.0), Some(2.4), None, || {
            streak += 1;
            streak
        });
        assert_eq!(
            dip_again,
            RelayLowDownDebounceOutcome::HoldBaselineForDebounce {
                preserved_down_mbps: None,
                observed_down_mbps: 2.4,
                observed_up_mbps: 15.0,
            }
        );
        assert_eq!(streak, 1);

        let recovered = apply_relay_low_down_debounce(Some(15.0), Some(8.5), Some(14.0), || {
            streak += 1;
            streak
        });
        assert_eq!(
            recovered,
            RelayLowDownDebounceOutcome::Persist {
                effective_down_mbps: Some(8.5),
                confirmed_after_debounce: false,
                reset_streak: true,
            }
        );
        streak = 0;

        let post_recovery_dip =
            apply_relay_low_down_debounce(Some(15.0), Some(2.1), Some(8.5), || {
                streak += 1;
                streak
            });
        assert_eq!(
            post_recovery_dip,
            RelayLowDownDebounceOutcome::HoldBaselineForDebounce {
                preserved_down_mbps: Some(8.5),
                observed_down_mbps: 2.1,
                observed_up_mbps: 15.0,
            }
        );
        assert_eq!(streak, 1);
    }

    #[test]
    fn relay_reference_node_selector_strictly_excludes_chained_landing_nodes() {
        use catcloud_core::models::ChainDialerTarget;

        let mut chained_fast = mk_node("n-chained-fast", "TW-Chained-Fast");
        chained_fast.server = "203.0.113.10".into();
        chained_fast.port = 443;
        chained_fast.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: "n-direct-ok".into(),
        });

        let mut direct_ok = mk_node("n-direct-ok", "HK-Direct");
        direct_ok.server = "198.51.100.20".into();
        direct_ok.port = 443;

        let nodes = vec![chained_fast.clone(), direct_ok.clone()];
        let group = MultiGroup {
            id: "g1".into(),
            name: "Main".into(),
            member_node_ids: vec!["n-chained-fast".into(), "n-direct-ok".into()],
            active_node_id: Some("n-chained-fast".into()),
            ..Default::default()
        };

        let mut snaps = HashMap::new();
        snaps.insert(
            "n-chained-fast".into(),
            ProbeSnapshot {
                node_id: "n-chained-fast".into(),
                ok: true,
                up_mbps: Some(85.0),
                google_clean: Some(true),
                ..Default::default()
            },
        );
        snaps.insert(
            "n-direct-ok".into(),
            ProbeSnapshot {
                node_id: "n-direct-ok".into(),
                ok: true,
                up_mbps: Some(15.0),
                google_clean: Some(true),
                ..Default::default()
            },
        );

        let chosen = select_healthy_relay_reference_node(
            &[group.clone()],
            &nodes,
            &snaps,
            RouteTargetMode::Group,
            None,
            Some("g1"),
            false,
        )
        .expect("must fall back to non-chained node");
        assert_eq!(chosen.id, "n-direct-ok");

        // Even when no fast snapshots exist (fallback path), chained active node must NEVER be picked.
        let fallback_chosen = select_healthy_relay_reference_node(
            &[group.clone()],
            &nodes,
            &HashMap::new(),
            RouteTargetMode::Group,
            Some("n-chained-fast"),
            Some("g1"),
            false,
        )
        .expect("fallback must pick non-chained node");
        assert_eq!(fallback_chosen.id, "n-direct-ok");

        // When only chained nodes exist, return None rather than measuring relays through a 3-hop chain.
        assert!(
            select_healthy_relay_reference_node(
                &[group],
                &[chained_fast],
                &snaps,
                RouteTargetMode::Single,
                Some("n-chained-fast"),
                None,
                false,
            )
            .is_none()
        );
    }

    #[test]
    fn relay_reference_node_selector_rejects_stale_and_half_dead_download_nodes() {
        let now_utc = Utc::now();
        let stale_5d = (now_utc - chrono::Duration::days(5)).to_rfc3339();
        let fresh_10m = (now_utc - chrono::Duration::minutes(10)).to_rfc3339();

        let mut stale_outside_half_dead = mk_node("n-stale-halfdead", "TW-Home-12");
        stale_outside_half_dead.server = "203.0.113.12".into();
        stale_outside_half_dead.port = 443;

        let mut stale_outside_fast = mk_node("n-stale-fast", "TW-Stale-Fast");
        stale_outside_fast.server = "203.0.113.13".into();
        stale_outside_fast.port = 443;

        let mut fresh_active = mk_node("n-fresh-active", "TW-06");
        fresh_active.server = "198.51.100.6".into();
        fresh_active.port = 22506;

        let group = MultiGroup {
            id: "g-tw".into(),
            name: "TW".into(),
            member_node_ids: vec!["n-fresh-active".into()],
            active_node_id: Some("n-fresh-active".into()),
            ..Default::default()
        };
        let nodes = vec![
            stale_outside_half_dead.clone(),
            stale_outside_fast.clone(),
            fresh_active.clone(),
        ];

        let mut snaps = HashMap::new();
        snaps.insert(
            "n-stale-halfdead".into(),
            ProbeSnapshot {
                node_id: "n-stale-halfdead".into(),
                ok: true,
                up_mbps: Some(25.0),
                down_mbps: Some(0.7),
                google_clean: Some(true),
                tested_at: stale_5d.clone(),
                ..Default::default()
            },
        );
        snaps.insert(
            "n-stale-fast".into(),
            ProbeSnapshot {
                node_id: "n-stale-fast".into(),
                ok: true,
                up_mbps: Some(30.0),
                down_mbps: Some(28.0),
                google_clean: Some(true),
                tested_at: stale_5d,
                ..Default::default()
            },
        );
        snaps.insert(
            "n-fresh-active".into(),
            ProbeSnapshot {
                node_id: "n-fresh-active".into(),
                ok: true,
                up_mbps: Some(8.4),
                down_mbps: Some(8.8),
                google_clean: Some(true),
                tested_at: fresh_10m,
                ..Default::default()
            },
        );

        let chosen = select_healthy_relay_reference_node(
            &[group.clone()],
            &nodes,
            &snaps,
            RouteTargetMode::Group,
            None,
            Some("g-tw"),
            false,
        )
        .expect("must choose fresh bidirectional active-group node");
        assert_eq!(chosen.id, "n-fresh-active");

        // Even when no active-group candidate qualifies, half-dead (0.7M down) or >24h stale
        // outside nodes must NOT win fast selection; fallback must skip known half-dead down node.
        let mut snaps_no_active = snaps.clone();
        snaps_no_active.remove("n-fresh-active");
        let fallback_only = select_healthy_relay_reference_node(
            &[MultiGroup {
                id: "g-empty".into(),
                name: "Empty".into(),
                ..Default::default()
            }],
            &[stale_outside_half_dead, stale_outside_fast],
            &snaps_no_active,
            RouteTargetMode::Group,
            None,
            Some("g-empty"),
            false,
        )
        .expect("fallback should pick non-half-dead node");
        assert_eq!(
            fallback_only.id, "n-stale-fast",
            "fallback must filter out known down_mbps < 4.0 half-dead reference node"
        );
    }

    #[test]
    fn pool_maintenance_and_slow_switch_exclude_l1_stall_cooldown_nodes() {
        let now_utc = Utc::now();
        let now_inst = Instant::now();
        let active = mk_node("n-active", "Active-Slow");
        let blackhole = mk_node("n-blackhole", "Fast-L1-Stall");
        let healthy = mk_node("n-healthy", "Healthy-Backup");
        let nodes = vec![active.clone(), blackhole.clone(), healthy.clone()];
        let group = MultiGroup {
            id: "g1".into(),
            name: "Main".into(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec!["n-active".into(), "n-blackhole".into(), "n-healthy".into()],
            active_node_id: Some("n-active".into()),
            ..Default::default()
        };

        let mut snaps = HashMap::new();
        let mut s_active = mk_clean_fresh_snap("n-active", now_utc, Some(60));
        s_active.up_mbps = Some(1.2);
        snaps.insert("n-active".into(), s_active);

        let mut s_bh = mk_clean_fresh_snap("n-blackhole", now_utc, Some(60));
        s_bh.up_mbps = Some(45.0);
        snaps.insert("n-blackhole".into(), s_bh);

        let mut s_ok = mk_clean_fresh_snap("n-healthy", now_utc, Some(5));
        s_ok.up_mbps = Some(18.0);
        snaps.insert("n-healthy".into(), s_ok);

        let mut pool = NodeHealthPool::new();
        pool.record_l1_stall_cooldown("n-blackhole", now_inst);

        // 1. Background L2 candidate selector must skip non-active `n-blackhole` during L1 stall cooldown.
        let maint_picks = select_l2_maintenance_candidates(
            &[(&group, &active, vec![AccountGuardService::GoogleClean])],
            &nodes,
            &snaps,
            Some(&pool),
            now_inst,
            now_utc,
            POOL_MAINT_STALE_SPEED_SECS,
            4,
        );
        let maint_ids: Vec<&str> = maint_picks.iter().map(|n| n.id.as_str()).collect();
        assert!(
            !maint_ids.contains(&"n-blackhole"),
            "pool maintenance must skip L1 stall cooldown backup node, got {maint_ids:?}"
        );

        // 2. Slow-active smooth switch must skip 45Mbps `n-blackhole` and pick 18Mbps `n-healthy`.
        let mut fresh_samples = HashMap::new();
        fresh_samples.insert(
            "n-active".into(),
            SustainedUploadSample {
                ok: true,
                up_mbps: Some(1.2),
                down_ok: true,
                down_mbps: Some(25.0),
                latency_ms: Some(60.0),
                confirmed_slow: true,
            },
        );
        fresh_samples.insert(
            "n-blackhole".into(),
            SustainedUploadSample {
                ok: true,
                up_mbps: Some(45.0),
                down_ok: true,
                down_mbps: Some(80.0),
                latency_ms: Some(40.0),
                confirmed_slow: false,
            },
        );
        let decision = decide_slow_active_smooth_switch(
            &group,
            &active,
            &nodes,
            &snaps,
            &fresh_samples,
            Some(&pool),
            &[AccountGuardService::GoogleClean, AccountGuardService::Gemini],
            30,
            &HashSet::new(),
            now_inst,
            now_utc,
        )
        .expect("should switch to healthy backup while excluding L1 stall blackhole");
        assert_eq!(decision.to_node_id, "n-healthy");
    }

    #[test]
    fn per_relay_low_down_streak_reset_never_clears_other_observing_relays() {
        use catcloud_core::models::AppConfig;
        use catcloud_core::process_guard::JobGuard;
        use catcloud_core::storage::Storage;
        use catcloud_core::AppPaths;
        use std::sync::Arc;

        let tmp = std::env::temp_dir().join(format!(
            "catcloud_relay_streak_iso_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let paths = AppPaths::from_data_dir(tmp.clone(), true).expect("create temp AppPaths");
        let storage = Storage::open(&paths.db_path).expect("open temp sqlite storage");
        let job_guard = Arc::new(JobGuard::new().expect("create JobGuard"));
        let state = AppState::new(paths, AppConfig::default(), storage, job_guard);

        // Both `relay-faulty` and `relay-observing` enter round-1 moderate download dip (`streak=1`).
        let r1_faulty = apply_relay_low_down_debounce(Some(16.0), Some(2.2), Some(20.0), || {
            state.increment_relay_low_down_streak("relay-faulty")
        });
        assert!(matches!(
            r1_faulty,
            RelayLowDownDebounceOutcome::HoldBaselineForDebounce { .. }
        ));
        let r1_obs = apply_relay_low_down_debounce(Some(15.0), Some(2.3), Some(18.0), || {
            state.increment_relay_low_down_streak("relay-observing")
        });
        assert!(matches!(
            r1_obs,
            RelayLowDownDebounceOutcome::HoldBaselineForDebounce { .. }
        ));

        // Failing over / editing / deleting `relay-faulty` resets ONLY `relay-faulty`.
        state.reset_relay_low_down_streak("relay-faulty");

        // Next dip on `relay-observing` MUST immediately hit `streak=2` (confirmed after debounce)
        // instead of being reset back to round 1.
        let r2_obs = apply_relay_low_down_debounce(Some(15.0), Some(2.1), Some(18.0), || {
            state.increment_relay_low_down_streak("relay-observing")
        });
        assert_eq!(
            r2_obs,
            RelayLowDownDebounceOutcome::Persist {
                effective_down_mbps: Some(2.1),
                confirmed_after_debounce: true,
                reset_streak: true,
            }
        );

        // Meanwhile `relay-faulty` starts fresh at `streak=1` after its per-ID reset.
        let r_faulty_fresh = apply_relay_low_down_debounce(Some(16.0), Some(2.2), Some(20.0), || {
            state.increment_relay_low_down_streak("relay-faulty")
        });
        assert!(matches!(
            r_faulty_fresh,
            RelayLowDownDebounceOutcome::HoldBaselineForDebounce { .. }
        ));

        drop(state);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn relay_reference_node_selector_excludes_legacy_raw_dialer_proxy_chained_nodes() {
        let mut legacy_hyphen = mk_node("n-legacy-hyphen", "TW-Legacy-Fast");
        legacy_hyphen.server = "203.0.113.30".into();
        legacy_hyphen.port = 443;
        legacy_hyphen.raw_config = serde_json::json!({
            "name": "TW-Legacy-Fast",
            "dialer-proxy": "HK-Direct"
        });

        let mut legacy_underscore = mk_node("n-legacy-under", "JP-Legacy-Fast");
        legacy_underscore.server = "203.0.113.31".into();
        legacy_underscore.port = 443;
        legacy_underscore.raw_config = serde_json::json!({
            "name": "JP-Legacy-Fast",
            "dialer_proxy": "HK-Direct"
        });

        let mut direct_explicit = mk_node("n-direct-ok", "HK-Direct");
        direct_explicit.server = "198.51.100.32".into();
        direct_explicit.port = 443;
        direct_explicit.raw_config = serde_json::json!({
            "name": "HK-Direct",
            "dialer-proxy": "DIRECT"
        });

        let nodes = vec![
            legacy_hyphen.clone(),
            legacy_underscore.clone(),
            direct_explicit.clone(),
        ];
        let group = MultiGroup {
            id: "g1".into(),
            name: "Main".into(),
            member_node_ids: vec![
                "n-legacy-hyphen".into(),
                "n-legacy-under".into(),
                "n-direct-ok".into(),
            ],
            active_node_id: Some("n-legacy-hyphen".into()),
            ..Default::default()
        };

        let mut snaps = HashMap::new();
        for (id, up) in [
            ("n-legacy-hyphen", 90.0),
            ("n-legacy-under", 80.0),
            ("n-direct-ok", 14.0),
        ] {
            snaps.insert(
                id.into(),
                ProbeSnapshot {
                    node_id: id.into(),
                    ok: true,
                    up_mbps: Some(up),
                    down_mbps: Some(20.0),
                    google_clean: Some(true),
                    ..Default::default()
                },
            );
        }

        // Fast snapshot path must skip both legacy dialer-proxy/dialer_proxy nodes and pick DIRECT-marked node.
        let chosen = select_healthy_relay_reference_node(
            &[group.clone()],
            &nodes,
            &snaps,
            RouteTargetMode::Group,
            None,
            Some("g1"),
            false,
        )
        .expect("must pick non-chained DIRECT node");
        assert_eq!(chosen.id, "n-direct-ok");

        // Fallback path without snapshots must also exclude legacy chained nodes.
        let fallback_chosen = select_healthy_relay_reference_node(
            &[group.clone()],
            &nodes,
            &HashMap::new(),
            RouteTargetMode::Group,
            Some("n-legacy-hyphen"),
            Some("g1"),
            false,
        )
        .expect("fallback must pick non-chained node");
        assert_eq!(fallback_chosen.id, "n-direct-ok");

        // When only legacy chained nodes exist, return None.
        assert!(
            select_healthy_relay_reference_node(
                &[group],
                &[legacy_hyphen, legacy_underscore],
                &snaps,
                RouteTargetMode::Single,
                Some("n-legacy-hyphen"),
                None,
                false,
            )
            .is_none()
        );
    }

    #[test]
    fn cheap_first_group_smoothly_returns_to_recovered_cheaper_node_while_guarding_invariants() {
        use catcloud_core::models::DynamicFilterSpec;

        let now_inst = Instant::now();
        let now_utc = Utc::now();

        let make_node = |id: &str, name: &str, mult: f64, proto: &str, region: &str| ProxyNode {
            id: id.into(),
            sub_id: "sub-1".into(),
            name: name.into(),
            protocol: proto.into(),
            server: "203.0.113.10".into(),
            port: 443,
            raw_config: serde_json::json!({}),
            region_code: region.into(),
            multiplier: mult,
            is_443_native: true,
            preaccel_eligible: false,
            preaccel_override: None,
            entry_direct_verified: true,
            tags: Vec::new(),
            enabled: true,
            chain_dialer: None,
            ..ProxyNode::default()
        };

        let active_2x = make_node("n-2x", "TW 2x", 2.0, "trojan", "TW");
        let cheap_05x_clean = make_node("n-05x", "TW 0.5x", 0.5, "trojan", "TW");
        let cheap_02x_slow = make_node("n-02x-slow", "TW 0.2x Slow", 0.2, "trojan", "TW");
        let cheap_02x_low_dl = make_node("n-02x-lowdl", "TW 0.2x LowDL", 0.2, "trojan", "TW");
        let cheap_02x_udp = make_node("n-02x-udp", "TW 0.2x HY2", 0.2, "hysteria2", "TW");
        let cheap_02x_dirty = make_node("n-02x-dirty", "TW 0.2x Dirty", 0.2, "trojan", "TW");
        let cheap_02x_bad_ok = make_node("n-02x-badok", "TW 0.2x BadOk", 0.2, "trojan", "TW");
        let cheap_02x_degraded = make_node("n-02x-deg", "TW 0.2x Deg", 0.2, "trojan", "TW");
        let cheap_02x_l1 = make_node("n-02x-l1", "TW 0.2x L1", 0.2, "trojan", "TW");
        let cheap_01x_jp = make_node("n-01x-jp", "JP 0.1x", 0.1, "trojan", "JP");
        let nodes = vec![
            active_2x.clone(),
            cheap_05x_clean.clone(),
            cheap_02x_slow.clone(),
            cheap_02x_low_dl.clone(),
            cheap_02x_udp.clone(),
            cheap_02x_dirty.clone(),
            cheap_02x_bad_ok.clone(),
            cheap_02x_degraded.clone(),
            cheap_02x_l1.clone(),
            cheap_01x_jp.clone(),
        ];

        let make_clean_snap = |id: &str, up: f64, down: f64, google_clean: bool, ok: bool| {
            let mut snap = mk_clean_fresh_snap(id, now_utc, Some(5));
            snap.ok = ok;
            snap.latency_ms = Some(80.0);
            snap.up_mbps = Some(up);
            snap.down_mbps = Some(down);
            snap.google_clean = Some(google_clean);
            snap
        };

        let mut snaps = HashMap::new();
        snaps.insert("n-2x".into(), make_clean_snap("n-2x", 20.0, 60.0, true, true));
        snaps.insert("n-05x".into(), make_clean_snap("n-05x", 8.5, 30.0, true, true));
        snaps.insert(
            "n-02x-slow".into(),
            make_clean_snap("n-02x-slow", 2.0, 30.0, true, true),
        );
        snaps.insert(
            "n-02x-lowdl".into(),
            make_clean_snap("n-02x-lowdl", 15.0, 2.0, true, true),
        );
        snaps.insert(
            "n-02x-udp".into(),
            make_clean_snap("n-02x-udp", 15.0, 30.0, true, true),
        );
        snaps.insert(
            "n-02x-dirty".into(),
            make_clean_snap("n-02x-dirty", 15.0, 30.0, false, true),
        );
        snaps.insert(
            "n-02x-badok".into(),
            make_clean_snap("n-02x-badok", 15.0, 30.0, true, false),
        );
        snaps.insert(
            "n-02x-deg".into(),
            make_clean_snap("n-02x-deg", 15.0, 30.0, true, true),
        );
        snaps.insert(
            "n-02x-l1".into(),
            make_clean_snap("n-02x-l1", 15.0, 30.0, true, true),
        );
        snaps.insert(
            "n-01x-jp".into(),
            make_clean_snap("n-01x-jp", 18.0, 50.0, true, true),
        );

        let mut pool = NodeHealthPool::default();
        // Degraded runtime health must block cheap return.
        pool.record_probe_result("n-02x-deg", RuntimeDualHealth::Degraded, Some(90.0), now_inst);
        // Unrecovered L1 stall cooldown / recovery-attention state must block cheap return even after expiry.
        pool.record_l1_stall_cooldown("n-02x-l1", now_inst - Duration::from_secs(1200));

        let req = vec![AccountGuardService::GoogleClean];
        let mut group = MultiGroup {
            id: "grp-cheap".into(),
            name: "省流组".into(),
            mode: MultiGroupMode::ConditionalPool,
            dynamic_filter: Some(DynamicFilterSpec {
                region_codes: vec!["TW".into()],
                ..DynamicFilterSpec::default()
            }),
            member_node_ids: Vec::new(),
            active_node_id: Some("n-2x".into()),
            formula_expr: catcloud_core::models::DEFAULT_CHEAP_FIRST_FORMULA.into(),
            ..MultiGroup::default()
        };

        // 1. Cheap-first ConditionalPool respects `dynamic_filter` (excludes `n-01x-jp`), skips
        //    slow upload, low download (<4M), UDP downgrade, Google-dirty, `ok=false`,
        //    `RuntimeDualHealth::Degraded`, and `needs_recovery_attention`, selecting `n-05x`.
        let dec = decide_cheaper_multiplier_smooth_switch(
            &group,
            &active_2x,
            &nodes,
            &snaps,
            &HashMap::new(),
            Some(&pool),
            &req,
            30,
            &HashSet::new(),
            now_inst,
            now_utc,
        )
        .expect("cheap_first group must return to recovered clean 0.5x TW node");
        assert_eq!(dec.to_node_id, "n-05x");
        assert!((dec.to_multiplier - 0.5).abs() < 1e-6);

        // 2. Fresh sample with low download (`2.0 < 4.0`) or missing download (`None`) MUST block
        //    even when DB still holds an older high download reading (`30.0 Mbps`) — never whitewash!
        for bad_fresh_dl in [Some(2.0), None] {
            let mut fresh_bad_dl = HashMap::new();
            fresh_bad_dl.insert(
                "n-05x".into(),
                SustainedUploadSample {
                    ok: true,
                    up_mbps: Some(12.0),
                    down_ok: true,
                    down_mbps: bad_fresh_dl,
                    latency_ms: Some(70.0),
                    confirmed_slow: false,
                },
            );
            assert!(
                decide_cheaper_multiplier_smooth_switch(
                    &group,
                    &active_2x,
                    &nodes,
                    &snaps, // Intentionally keeps DB `down_mbps = Some(30.0)`!
                    &fresh_bad_dl,
                    Some(&pool),
                    &req,
                    30,
                    &HashSet::new(),
                    now_inst,
                    now_utc,
                )
                .is_none(),
                "fresh download={bad_fresh_dl:?} must NOT be whitewashed by stale DB 30.0 Mbps"
            );
        }

        // 3. Mismatched `group.active_node_id` vs `active_node.id` MUST return None.
        let mut mismatched_group = group.clone();
        mismatched_group.active_node_id = Some("other-node".into());
        assert!(
            decide_cheaper_multiplier_smooth_switch(
                &mismatched_group,
                &active_2x,
                &nodes,
                &snaps,
                &HashMap::new(),
                Some(&pool),
                &req,
                30,
                &HashSet::new(),
                now_inst,
                now_utc,
            )
            .is_none()
        );

        // 4. Non-cheap-first groups (e.g., max_perf or experience-first) MUST NEVER trigger cheap return.
        group.formula_expr = catcloud_core::models::DEFAULT_MAX_PERF_FORMULA.into();
        assert!(
            decide_cheaper_multiplier_smooth_switch(
                &group,
                &active_2x,
                &nodes,
                &snaps,
                &HashMap::new(),
                Some(&pool),
                &req,
                30,
                &HashSet::new(),
                now_inst,
                now_utc,
            )
            .is_none()
        );

        // 5. L2 candidate selector respects `dynamic_filter` (excludes `JP`) and prioritizes
        //    strictly-cheaper standbys ahead of same/higher-multiplier ones.
        group.formula_expr = catcloud_core::models::DEFAULT_CHEAP_FIRST_FORMULA.into();
        let active_high = make_node("n-high-active", "TW 2x Active", 2.0, "trojan", "TW");
        let same_mult_standby = make_node("a-same-2x", "TW 2x Standby", 2.0, "trojan", "TW");
        let cheap_standby = make_node("z-cheap-05x", "TW 0.5x Standby", 0.5, "trojan", "TW");
        let filtered_out_jp = make_node("a-cheap-jp", "JP 0.1x Filtered", 0.1, "trojan", "JP");
        let sel_nodes = vec![
            active_high.clone(),
            same_mult_standby.clone(),
            cheap_standby.clone(),
            filtered_out_jp.clone(),
        ];
        let mut sel_group = group.clone();
        sel_group.active_node_id = Some(active_high.id.clone());
        let picked = select_l2_maintenance_candidates(
            &[(&sel_group, &active_high, req)],
            &sel_nodes,
            &HashMap::new(),
            None,
            now_inst,
            now_utc,
            1800,
            2,
        );
        assert_eq!(picked.len(), 2);
        assert_eq!(picked[0].id, "n-high-active");
        assert_eq!(picked[1].id, "z-cheap-05x");
    }
}
