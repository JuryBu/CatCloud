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
use catcloud_core::core_adapter::config_compiler::{CompiledDialerBinding, CompiledRoutingTopology};
use catcloud_core::models::{
    AppConfig, ChainFrontResilienceIndex, MultiGroup, MultiGroupMode, MultiGroupState,
    PreAccelDispatchStrategy, PreAccelRelay, ProbeDefinition, ProbeKind, ProbeResultRecord,
    ProbeSnapshot, ProxyMode, ProxyNode, RouteTargetMode, SubscriptionRecord, SwitchMode,
    is_cheap_multiplier_priority_formula, is_ipv6_only_node, node_instability_tier,
    node_instability_tier_at,
};
use catcloud_core::preaccel::generator::{
    PREACCEL_FALLBACK_GROUP, PREACCEL_SELECT_GROUP,
    RELAY_HIGH_LATENCY_DEGRADED_MS, RelayBatchSpeedObservation,
    build_compiled_relay_id_to_proxy_name, evaluate_relay_batch_reference_health,
    is_likely_upstream_http_status_error, is_relay_observation_individually_dead,
    is_relay_throughput_degraded,
};
#[cfg(test)]
use catcloud_core::preaccel::generator::PREACCEL_LB_GROUP;
use catcloud_core::probe::account_guard::AccountGuardService;
use catcloud_core::probe::{
    DEFAULT_READY_TIMEOUT, IsolatedProbeCore, RelayDualSpeedPorts, ThroughputProbeConfig,
    build_isolated_http_client, run_download_probe_with_config, run_upload_probe_with_config,
};
use catcloud_core::storage::{RELAY_FAILED_SPEED_SENTINEL_MBPS, Storage};
use catcloud_core::strategy::evaluator::{
    evaluate_dynamic_filter_for_probe, evaluate_group_candidates_with_runtime_and_subs_and_groups,
};
use catcloud_core::strategy::health_pool::{
    NodeHealthPool, RuntimeDualHealth, WatchdogDecisionEvent,
};
use chrono::{DateTime, Utc};
use tauri::{AppHandle, Emitter, Manager};

use crate::account_guard::{
    PreSwitchVerifyOutcome, apply_live_relay_guidance_to_probe_relays,
    evaluate_fresh_snapshot_risk, evaluate_pre_switch_fresh_snapshot, load_preaccel_probe_plan,
    partition_probe_nodes_with_chain_affinity,
};
use crate::commands::{self, AppState, EVENT_STRATEGY_SWITCH};
use crate::watchdog::{
    LivePreAccelRelayGuidance, disambiguate_node_display_name_with_map, first_route_entry,
    is_unaccelerated_fallback_active, node_uses_domestic_preaccel,
};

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
/// Short retry defer (20 seconds) when an expedited relay recovery or active-relay throughput
/// audit encounters a transient non-traffic busy lock (e.g. `account_guard` finishing or brief
/// `chain_probe` preemption) so expedited recovery is not starved for 180 seconds.
const POOL_MAINT_EXPEDITED_BUSY_DEFER_SECS: u64 = 20;
/// Maximum enabled domestic pre-accel relays measured per round (with rotating cursor).
const POOL_MAINT_RELAY_MAX_PER_RUN: usize = 6;
/// Minimum known upload speed (Mbps) preferred when choosing a non-active-group reference overseas node for relay checks.
const POOL_MAINT_RELAY_REF_MIN_UP_MBPS: f64 = 10.0;
/// Minimum known upload speed (Mbps) accepted for a fresh active-group reference overseas node.
const POOL_MAINT_RELAY_REF_ACTIVE_MIN_UP_MBPS: f64 = 6.0;
/// Minimum known download speed (Mbps) required for a reference overseas node so a half-dead
/// download-throttled node (e.g. `0.7 Mbps`) can never serve as a relay degradation judge.
const POOL_MAINT_RELAY_REF_MIN_DOWN_MBPS: f64 = 4.0;
/// Minimum known upload speed (Mbps) required by the fallback reference selector so a recently
/// upload-collapsed node (`< 4.0 Mbps`) is not chosen to judge healthy domestic relays.
const POOL_MAINT_RELAY_REF_FALLBACK_MIN_UP_MBPS: f64 = 4.0;
/// Maximum age (6 hours) for treating a historical degraded/slow node snapshot as a recent disqualifier
/// in the fallback reference selector; older bad snapshots naturally expire so Single-mode pools never
/// deadlock permanently after a past outage.
const POOL_MAINT_RELAY_REF_RECENT_BAD_AGE_SECS: i64 = 6 * 3600;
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
/// Active node sustained download below this floor (or sustained failure) qualifies as severely throttled.
const POOL_MAINT_SUSTAINED_SLOW_DOWN_MBPS: f64 = 2.0;
/// Replacement standby must measure at least this sustained upload/download AND `>= 3x` the active node.
const POOL_MAINT_FAST_BACKUP_MIN_UP_MBPS: f64 = 10.0;
const POOL_MAINT_FAST_BACKUP_MIN_DOWN_MBPS: f64 = 10.0;
const POOL_MAINT_FAST_BACKUP_MIN_RATIO: f64 = 3.0;
/// Companion minimum upload (Mbps) required when switching out of a download-collapsed active node.
const POOL_MAINT_FAST_BACKUP_COMPANION_MIN_UP_MBPS: f64 = 5.0;
/// Companion minimum download (Mbps) required when switching out of an upload-collapsed active node.
const POOL_MAINT_FAST_BACKUP_COMPANION_MIN_DOWN_MBPS: f64 = 4.0;
/// Minimum sustained upload (Mbps) required before gracefully returning from a higher-multiplier
/// active node back to a recovered strictly-cheaper standby in cheap-first (data-saver) groups.
const POOL_MAINT_CHEAP_RETURN_MIN_UP_MBPS: f64 = 5.0;
/// Minimum sustained download (Mbps) required before gracefully returning to a strictly-cheaper
/// standby so download-crippled cheap nodes are never selected during background recovery.
const POOL_MAINT_CHEAP_RETURN_MIN_DOWN_MBPS: f64 = 4.0;
/// Minimum billing multiplier delta required to treat a standby as strictly cheaper.
const POOL_MAINT_CHEAP_MULTIPLIER_EPS: f64 = 0.05;
/// Accelerated off-peak check interval (3 minutes) used ONLY when an experience-first group was
/// auto-failed-over onto an unaccelerated bare-direct fallback while domestic pre-accel is healthy
/// and at least one pre-accelerated candidate has exited cooldown.
const POOL_MAINT_PREACCEL_RETURN_INTERVAL_SECS: u64 = 180;
/// Minimum anti-ping-pong cooldown (3 minutes) before gracefully returning from an auto-failover
/// bare-direct fallback back onto a healthy domestic pre-accelerated primary.
const POOL_MAINT_PREACCEL_RETURN_COOLDOWN_SECS: u64 = 180;
/// Accelerated off-peak check interval (3 minutes) used when an active group was auto-failed-over
/// onto an in-group fallback seat (`fallback_member_node_ids`) and at least one primary member has
/// exited cooldown / departure guards.
const POOL_MAINT_FALLBACK_RETURN_INTERVAL_SECS: u64 = 180;
/// Minimum anti-ping-pong cooldown (3 minutes) before gracefully returning from an auto-failover
/// in-group fallback seat back onto a recovered primary seat.
const POOL_MAINT_FALLBACK_RETURN_COOLDOWN_SECS: u64 = 180;
/// Minimum sustained upload/download (Mbps) for Tier-0 primary recovery return from fallback seat.
const POOL_MAINT_FALLBACK_RETURN_MIN_UP_MBPS: f64 = 5.0;
const POOL_MAINT_FALLBACK_RETURN_MIN_DOWN_MBPS: f64 = 4.0;
/// Stricter fresh bidirectional floor (Mbps) for Tier-1 (2h instability window) primary return.
const POOL_MAINT_FALLBACK_RECOVERY_MIN_UP_MBPS: f64 = 8.0;
const POOL_MAINT_FALLBACK_RECOVERY_MIN_DOWN_MBPS: f64 = 8.0;
/// Base interval (3 minutes) for expedited domestic relay throughput recovery checks when EVERY
/// enabled domestic relay is currently flagged throughput-degraded (breaking the 30-minute deadlock).
const POOL_MAINT_FAST_RELAY_RECOVERY_BASE_SECS: u64 = 180;
/// Minimum spacing (60 seconds) when `preaccel_guard` explicitly requests an expedited relay
/// throughput recovery check after all relays became throughput-degraded.
const POOL_MAINT_FAST_RELAY_RECOVERY_EXPLICIT_MIN_SECS: u64 = 60;
/// Post-failover stabilization wait (90 seconds) before auditing a newly pinned backup relay's
/// real bidirectional throughput, preventing immediate post-switch jitter while catching
/// green-204 throughput-collapsed backups (e.g. 0.58 Mbps) in ~2 minutes instead of 30 minutes.
const POOL_MAINT_BACKUP_AUDIT_INITIAL_DELAY_SECS: u64 = 90;
/// Base interval (3 minutes) for expedited active domestic relay throughput audits triggered by
/// backup failover or `account_guard` widespread L1 timeouts (exponentially backed off to 30m).
const POOL_MAINT_ACTIVE_AUDIT_BASE_BACKOFF_SECS: u64 = 180;
/// Focused batch cap (active relay + up to 2 high-priority control relays) for expedited active
/// relay audits so `evaluate_relay_batch_reference_health` always retains reference-outage
/// exemption power while staying fast (~15s).
const POOL_MAINT_ACTIVE_AUDIT_MAX_RELAYS: usize = 3;
/// Active bare-direct fallback L2 snapshot age (5 minutes) considered stale during fast preaccel
/// return checks so severely download-throttled bare-direct fallbacks are detected promptly.
const POOL_MAINT_PREACCEL_ACTIVE_RECHECK_SECS: i64 = 300;
/// Minimum sustained upload/download (Mbps) for Tier-0 (zero recent storm history) preaccel return.
const POOL_MAINT_PREACCEL_RETURN_MIN_UP_MBPS: f64 = 5.0;
const POOL_MAINT_PREACCEL_RETURN_MIN_DOWN_MBPS: f64 = 4.0;
/// Stricter fresh-sample bidirectional floor (Mbps) for Tier-1 preaccel candidates whose hard storm
/// cooldown expired and passed recovery, while still inside the 2-hour memory instability window.
const POOL_MAINT_PREACCEL_RECOVERY_MIN_UP_MBPS: f64 = 8.0;
const POOL_MAINT_PREACCEL_RECOVERY_MIN_DOWN_MBPS: f64 = 8.0;
/// Max age for trusting live `preaccel_guard` relay health when deciding preaccel return eligibility.
const POOL_MAINT_LIVE_PREACCEL_GUIDANCE_MAX_AGE: Duration = Duration::from_secs(180);
/// Minimum anti-ping-pong interval between slow-speed smooth switches on the same group.
const POOL_MAINT_SLOW_SWITCH_COOLDOWN_SECS: u64 = 600;
const POOL_MAINT_PRUNE_KEEP_PER_PROBE: usize = 20;
/// End-to-end relay throughput threshold (Mbps) matching `is_relay_throughput_degraded`.
pub(crate) const RELAY_DEGRADED_SPEED_THRESHOLD_MBPS: f64 =
    catcloud_core::preaccel::generator::RELAY_E2E_MIN_MBPS;
/// Severe directional collapse floor (Mbps): values below this bypass cross-round debounce immediately.
pub(crate) const RELAY_DOWN_COLLAPSE_IMMEDIATE_MBPS: f64 =
    catcloud_core::preaccel::generator::RELAY_E2E_COLLAPSE_MBPS;
/// Consecutive moderate one-way low-speed rounds (`1.0 <= weak < 3.0 && strong >= 3.0`, either
/// download-only or upload-only) required before persisting the low reading and triggering failover.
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

/// Compute compiled Mihomo proxy names of currently usable domestic pre-acceleration relays
/// (not in fresh `hard_unhealthy_relay_names`, positive finite RTT if probed, and not
/// throughput-degraded including `0.0 Mbps` failure sentinels).
fn compute_usable_preaccel_relay_names(
    enabled_relays: &[PreAccelRelay],
    fresh_guidance: Option<&LivePreAccelRelayGuidance>,
) -> (Vec<PreAccelRelay>, HashMap<String, String>, HashSet<String>) {
    let mut valid_relays: Vec<PreAccelRelay> = enabled_relays
        .iter()
        .filter(|r| r.enabled && !r.server.trim().is_empty() && r.port > 0)
        .cloned()
        .collect();
    valid_relays.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
    let id_to_compiled = build_compiled_relay_id_to_proxy_name(&valid_relays);
    let mut usable_names = HashSet::new();
    for r in &valid_relays {
        let compiled_name = id_to_compiled
            .get(&r.id)
            .cloned()
            .unwrap_or_else(|| r.name.clone());
        let hard_unhealthy = fresh_guidance.is_some_and(|g| {
            g.hard_unhealthy_relay_names.contains(&compiled_name)
                || g.hard_unhealthy_relay_names.contains(&r.name)
        });
        let probe_dead = r.last_probe_ms.is_some_and(|ms| !ms.is_finite() || ms <= 0.0);
        if !hard_unhealthy && !probe_dead && !is_relay_throughput_degraded(r) {
            usable_names.insert(compiled_name);
        }
    }
    (valid_relays, id_to_compiled, usable_names)
}

/// Minimum distinct physical entry hosts required before declaring a simultaneous
/// `< 2.0 Mbps` pre-acceleration collapse a shared domestic-relay outage rather than a
/// single-node/single-upstream slowdown.
const POOL_MAINT_DIRTY_PREACCEL_MIN_DISTINCT_HOSTS: usize = 2;
/// Sustained upload ceiling (Mbps) below which a domestic-preaccel sample counts as collapsed.
const POOL_MAINT_DIRTY_PREACCEL_COLLAPSE_UP_MBPS: f64 = 2.0;
/// Minimum prior SQLite upload speed (Mbps) on at least one collapsed node required to prove
/// the pool previously had real high-speed capacity before the shared relay outage.
const POOL_MAINT_DIRTY_PREACCEL_PRIOR_HIGH_UP_MBPS: f64 = 5.0;

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct PreaccelNodeSpeedSampleObs {
    pub(crate) entry_host: String,
    pub(crate) up_ok: bool,
    pub(crate) up_mbps: Option<f64>,
    pub(crate) prior_up_mbps: Option<f64>,
}

/// Guard against overwriting SQLite historical high-speed snapshots with dirty collapsed numbers
/// when the shared domestic pre-acceleration relay degrades during background node maintenance:
/// returns `true` iff this domestic-preaccel bucket measured nodes spanning at least 2 distinct
/// physical entry hosts, 100% of those nodes failed upload or measured `< 2.0 Mbps`, AND at least
/// one of them previously held a valid SQLite upload snapshot `>= 5.0 Mbps`.
pub(crate) fn should_abort_dirty_preaccel_node_speed_writes(
    obs: &[PreaccelNodeSpeedSampleObs],
) -> bool {
    if obs.len() < POOL_MAINT_DIRTY_PREACCEL_MIN_DISTINCT_HOSTS {
        return false;
    }
    let mut distinct_hosts: HashSet<String> = HashSet::new();
    let mut any_prior_high = false;
    for item in obs {
        let collapsed = !item.up_ok
            || item
                .up_mbps
                .is_none_or(|v| !v.is_finite() || v < POOL_MAINT_DIRTY_PREACCEL_COLLAPSE_UP_MBPS);
        if !collapsed {
            return false;
        }
        let host = item.entry_host.trim().to_ascii_lowercase();
        if !host.is_empty() {
            distinct_hosts.insert(host);
        }
        if item
            .prior_up_mbps
            .is_some_and(|v| v.is_finite() && v >= POOL_MAINT_DIRTY_PREACCEL_PRIOR_HIGH_UP_MBPS)
        {
            any_prior_high = true;
        }
    }
    distinct_hosts.len() >= POOL_MAINT_DIRTY_PREACCEL_MIN_DISTINCT_HOSTS && any_prior_high
}

/// Under `cfg.preaccel.enabled && preaccel_relays.is_empty()` (runtime `degraded_direct` mode),
/// filter out nodes whose compiled topology traverses domestic pre-acceleration so bare-direct
/// degraded measurements never overwrite historical high-speed snapshots, pollute `fresh_samples`,
/// or emit false active L2 degradation hints. Native direct nodes continue normal maintenance.
pub(crate) fn filter_pool_maintenance_nodes_for_degraded_direct(
    target_nodes: &[ProxyNode],
    preaccel_enabled: bool,
    preaccel_relays_empty: bool,
    nodes_by_id: &HashMap<&str, &ProxyNode>,
    topology: &CompiledRoutingTopology,
    all_groups: &[MultiGroup],
) -> Vec<ProxyNode> {
    if preaccel_enabled && preaccel_relays_empty {
        target_nodes
            .iter()
            .filter(|node| !node_uses_domestic_preaccel(node, nodes_by_id, topology, all_groups))
            .cloned()
            .collect()
    } else {
        target_nodes.to_vec()
    }
}

/// When background maintenance yields early due to preemption (`yielded_early == true`) after
/// probing fewer than 2 distinct physical entry hosts in a domestic-preaccel bucket, skip writing
/// an unverified isolated collapse (`!up_ok` or `< 2.0 Mbps`) that would overwrite a valid prior
/// high-speed SQLite snapshot (`>= 5.0 Mbps`), while still persisting healthy samples normally.
pub(crate) fn should_skip_preempted_unverified_preaccel_collapse(
    yielded_early: bool,
    obs_batch: &[PreaccelNodeSpeedSampleObs],
    item: &PreaccelNodeSpeedSampleObs,
) -> bool {
    if !yielded_early {
        return false;
    }
    let distinct_hosts: HashSet<String> = obs_batch
        .iter()
        .map(|o| o.entry_host.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .collect();
    if distinct_hosts.len() >= POOL_MAINT_DIRTY_PREACCEL_MIN_DISTINCT_HOSTS {
        return false;
    }
    let collapsed = !item.up_ok
        || item
            .up_mbps
            .is_none_or(|v| !v.is_finite() || v < POOL_MAINT_DIRTY_PREACCEL_COLLAPSE_UP_MBPS);
    let had_prior_high = item
        .prior_up_mbps
        .is_some_and(|v| v.is_finite() && v >= POOL_MAINT_DIRTY_PREACCEL_PRIOR_HIGH_UP_MBPS);
    collapsed && had_prior_high
}

/// Only wake global domestic pre-acceleration E2E/throughput audits after a multi-entry
/// dirty-write abort when at least one blocked node in the batch actually routes through
/// `GlobalPreAccel` (pure affinity-only buckets still keep dirty-write snapshot protection without
/// disturbing global relays).
#[allow(clippy::too_many_arguments)]
pub(crate) fn should_notify_global_preaccel_audit_on_dirty_write(
    has_global_preaccel_evidence: bool,
    already_notified: bool,
    preaccel_enabled: bool,
    preaccel_auto_failover: bool,
    is_direct_mode: bool,
    routing_version_unchanged: bool,
    has_local_network_suppression: bool,
) -> bool {
    has_global_preaccel_evidence
        && !already_notified
        && preaccel_enabled
        && preaccel_auto_failover
        && !is_direct_mode
        && routing_version_unchanged
        && !has_local_network_suppression
}

/// Resolve the normalized physical entry host for a background-probed node (using its outermost
/// chain entry relay server when chained, falling back to `node.server` for direct nodes).
pub(crate) fn resolve_node_physical_entry_host(
    node: &ProxyNode,
    nodes_by_id: &HashMap<&str, &ProxyNode>,
    topology: &CompiledRoutingTopology,
    groups: &[MultiGroup],
) -> String {
    first_route_entry(node, nodes_by_id, topology, groups)
        .map(|entry| entry.server.trim().to_ascii_lowercase())
        .filter(|host| !host.is_empty())
        .unwrap_or_else(|| node.server.trim().to_ascii_lowercase())
}

/// Determine whether a node probed inside a bucket actually traversed domestic pre-acceleration
/// (used to scope the shared-relay dirty-write guard strictly to domestic-preaccel traffic so
/// unaccelerated direct nodes never mask a relay collapse and are never blocked from persisting).
pub(crate) fn probe_node_traverses_domestic_preaccel(
    bucket_has_relays: bool,
    node: &ProxyNode,
    nodes_by_id: &HashMap<&str, &ProxyNode>,
    topology: &CompiledRoutingTopology,
    groups: &[MultiGroup],
) -> bool {
    if !bucket_has_relays {
        return false;
    }
    if topology.bindings.is_empty() {
        return true;
    }
    if node.preaccel_override == Some(true) && !node.has_effective_chain_dialer() {
        return true;
    }
    node_uses_domestic_preaccel(node, nodes_by_id, topology, groups)
}

/// Align canonical enabled pre-acceleration relays with live runtime `preaccel_guard` guidance
/// using the exact same `lb_active` and dispatch-strategy derivation as `account_guard::probe_exec`.
pub(crate) fn align_pool_maintenance_probe_relays(
    cfg: &AppConfig,
    mut enabled_relays: Vec<PreAccelRelay>,
    last_known_degraded_direct: bool,
    live_guidance: Option<&LivePreAccelRelayGuidance>,
) -> (Vec<PreAccelRelay>, PreAccelDispatchStrategy) {
    if !cfg.preaccel.enabled
        || last_known_degraded_direct
        || live_guidance.is_some_and(|g| g.degraded_direct)
    {
        return (Vec::new(), cfg.preaccel.dispatch_strategy);
    }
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
    apply_live_relay_guidance_to_probe_relays(enabled_relays, dispatch, lb_active, live_guidance)
}

/// Pure fail-closed predicate verifying domestic pre-acceleration actually has at least one usable
/// enabled relay right now:
/// - Rejects whenever pre-acceleration is disabled, `ProxyMode::Direct`, `last_known_degraded_direct`
///   is set (even after 180s staleness!), or fresh `preaccel_guard` guidance reports `degraded_direct`.
/// - Rejects whenever a runtime-pinned single relay (`pinned_single_relay == true`) or a static
///   fixed relay (`!cfg.preaccel.auto_failover && active_relay_id` configured) is missing from
///   `valid_relays`, marked hard-unhealthy, has non-positive RTT, or is throughput-degraded
///   (including `0.0 Mbps` failure sentinels written by `mark_preaccel_relay_probe_failed`).
/// Unlike `load_preaccel_probe_plan` (which intentionally falls back to broken relays for probing),
/// this predicate strictly fails closed when active/all relays are broken or stalled.
pub(crate) fn evaluate_domestic_preaccel_live_healthy(
    cfg: &AppConfig,
    enabled_relays: &[PreAccelRelay],
    last_known_degraded_direct: bool,
    fresh_guidance: Option<&LivePreAccelRelayGuidance>,
) -> bool {
    if !cfg.preaccel.enabled || cfg.proxy_mode == ProxyMode::Direct {
        return false;
    }
    if last_known_degraded_direct || fresh_guidance.is_some_and(|g| g.degraded_direct) {
        return false;
    }
    let (valid_relays, id_to_compiled, usable_names) =
        compute_usable_preaccel_relay_names(enabled_relays, fresh_guidance);
    if valid_relays.is_empty() || usable_names.is_empty() {
        return false;
    }
    let relay_usable = |r: &PreAccelRelay| -> bool {
        let cname = id_to_compiled
            .get(&r.id)
            .map(String::as_str)
            .unwrap_or(r.name.as_str());
        usable_names.contains(cname)
    };

    // Fail closed when runtime guard/user pinned a specific single relay: if the pinned relay
    // is DIRECT/REJECT/unhealthy/missing from `valid_relays`, NEVER fall through to other relays.
    if let Some(g) = fresh_guidance
        && g.pinned_single_relay
        && let Some(active_name) = g
            .active_relay_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        if active_name.eq_ignore_ascii_case("DIRECT")
            || active_name.eq_ignore_ascii_case("REJECT")
            || g.hard_unhealthy_relay_names.contains(active_name)
        {
            return false;
        }
        return valid_relays
            .iter()
            .find(|r| {
                id_to_compiled
                    .get(&r.id)
                    .is_some_and(|cname| cname == active_name)
                    || r.name == active_name
            })
            .is_some_and(relay_usable);
    }

    // Static single-relay pin (`auto_failover == false` with explicit `active_relay_id`):
    // `PREACCEL_SELECT_GROUP` points directly to this single relay without fallback, so require
    // that exact relay to be present and usable.
    if !cfg.preaccel.auto_failover
        && let Some(pinned_id) = cfg
            .preaccel
            .active_relay_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        return valid_relays
            .iter()
            .find(|r| r.id == pinned_id)
            .is_some_and(relay_usable);
    }

    true
}

/// Check whether domestic pre-acceleration is currently enabled, NOT degraded to `DIRECT` (even
/// across stale >180s guidance gaps), and backed by at least one genuinely healthy enabled relay.
fn is_domestic_preaccel_live_healthy(st: &AppState, cfg: &AppConfig) -> bool {
    if !cfg.preaccel.enabled || cfg.proxy_mode == ProxyMode::Direct {
        return false;
    }
    let last_known_degraded_direct = st.chain_runtime.last_known_degraded_direct();
    if last_known_degraded_direct {
        return false;
    }
    let fresh_guidance = st
        .chain_runtime
        .live_preaccel_relay_guidance(POOL_MAINT_LIVE_PREACCEL_GUIDANCE_MAX_AGE);
    if fresh_guidance.as_ref().is_some_and(|g| g.degraded_direct) {
        return false;
    }
    let enabled_relays = st
        .storage
        .lock()
        .ok()
        .and_then(|db| db.list_preaccel_relays(true).ok())
        .unwrap_or_default();
    evaluate_domestic_preaccel_live_healthy(
        cfg,
        &enabled_relays,
        last_known_degraded_direct,
        fresh_guidance.as_ref(),
    )
}

/// Pure validation helper for live Mihomo controller selector readback immediately prior to
/// committing a preaccel-return switch:
/// - Rejects `None`, empty, `"DIRECT"`, and `"REJECT"`.
/// - For `GlobalPreAccel`: accepts `PREACCEL_LB_GROUP` (either directly or nested inside
///   `PREACCEL_FALLBACK_GROUP`, which is the default multi-host `Auto`/`LoadBalance` compiled
///   topology) only when `usable_relay_names` is non-empty; for any directly or fallback-selected
///   single relay name, strictly requires it to be in `usable_relay_names` (fail-closed on empty).
/// - For `AffinityPreAccel`: rejects `"DIRECT"` / `"REJECT"` / empty and strictly requires the
///   selected proxy name to be in `usable_relay_names`.
pub(crate) fn is_live_preaccel_selection_usable(
    binding: &CompiledDialerBinding,
    primary_selected: Option<&str>,
    fallback_inner_selected: Option<&str>,
    usable_relay_names: &HashSet<String>,
) -> bool {
    let is_forbidden = |name: &str| {
        name.is_empty()
            || name.eq_ignore_ascii_case("DIRECT")
            || name.eq_ignore_ascii_case("REJECT")
    };
    match binding {
        CompiledDialerBinding::GlobalPreAccel => {
            let Some(sel) = primary_selected.map(str::trim) else {
                return false;
            };
            if is_forbidden(sel) {
                return false;
            }
            if catcloud_core::preaccel::is_preaccel_lb_group_name(sel) {
                return !usable_relay_names.is_empty();
            }
            if sel == PREACCEL_FALLBACK_GROUP {
                let Some(inner) = fallback_inner_selected.map(str::trim) else {
                    return false;
                };
                if is_forbidden(inner) {
                    return false;
                }
                return if catcloud_core::preaccel::is_preaccel_lb_group_name(inner) {
                    !usable_relay_names.is_empty()
                } else {
                    usable_relay_names.contains(inner)
                };
            }
            usable_relay_names.contains(sel)
        }
        CompiledDialerBinding::AffinityPreAccel(_) => {
            let Some(sel) = primary_selected.map(str::trim) else {
                return false;
            };
            if is_forbidden(sel) {
                return false;
            }
            usable_relay_names.contains(sel)
        }
        _ => false,
    }
}

/// Live fail-closed controller check executed immediately before committing a preaccel-return
/// switch: resolves `target_node`'s actual first-hop `CompiledDialerBinding` (`GlobalPreAccel` vs
/// `AffinityPreAccel`) and verifies the exact live Mihomo group backing that target is NOT
/// pointing to `"DIRECT"`, `"REJECT"`, or an unhealthy/stalled single relay.
async fn confirm_live_preaccel_selector_not_direct(
    st: &AppState,
    cfg: &AppConfig,
    target_node: &ProxyNode,
    all_node_by_id: &HashMap<&str, &ProxyNode>,
    topology: &CompiledRoutingTopology,
    all_groups: &[MultiGroup],
) -> bool {
    if !cfg.preaccel.enabled || cfg.proxy_mode == ProxyMode::Direct {
        return false;
    }
    let Some(entry) = first_route_entry(target_node, all_node_by_id, topology, all_groups) else {
        return false;
    };
    let Some(binding) = topology.bindings.get(&entry.id) else {
        return false;
    };
    let fresh_guidance = st
        .chain_runtime
        .live_preaccel_relay_guidance(POOL_MAINT_LIVE_PREACCEL_GUIDANCE_MAX_AGE);
    let enabled_relays = st
        .storage
        .lock()
        .ok()
        .and_then(|db| db.list_preaccel_relays(true).ok())
        .unwrap_or_default();
    let (_, _, usable_relay_names) =
        compute_usable_preaccel_relay_names(&enabled_relays, fresh_guidance.as_ref());
    if usable_relay_names.is_empty() {
        return false;
    }

    match binding {
        CompiledDialerBinding::GlobalPreAccel => {
            let Ok(primary) = st
                .adapter
                .get_group_selected_proxy(PREACCEL_SELECT_GROUP)
                .await
            else {
                return false;
            };
            let fallback_inner = if primary.as_deref().map(str::trim) == Some(PREACCEL_FALLBACK_GROUP) {
                st.adapter
                    .get_group_selected_proxy(PREACCEL_FALLBACK_GROUP)
                    .await
                    .ok()
                    .flatten()
            } else {
                None
            };
            is_live_preaccel_selection_usable(
                binding,
                primary.as_deref(),
                fallback_inner.as_deref(),
                &usable_relay_names,
            )
        }
        CompiledDialerBinding::AffinityPreAccel(aff_group) => {
            let Ok(selected) = st.adapter.get_group_selected_proxy(aff_group).await else {
                return false;
            };
            is_live_preaccel_selection_usable(
                binding,
                selected.as_deref(),
                None,
                &usable_relay_names,
            )
        }
        _ => false,
    }
}

/// Resolve the active primary multi-group ID via the shared verified resolver (excluding pure
/// chain-front groups and never fabricating a primary group from arbitrary DB enumeration order).
fn resolve_primary_non_chain_group_id(
    cfg: &AppConfig,
    groups: &[MultiGroup],
    nodes: &[ProxyNode],
    topology: &CompiledRoutingTopology,
) -> Option<String> {
    commands::resolve_verified_primary_group_id(cfg, groups, nodes, Some(topology))
}

/// Pick the shortest deterministic entity-ID suffix (starting at 6 chars and growing until
/// collision-free across `colliding_ids`, falling back to full `target_id` if needed).
fn unique_stable_node_id_suffix(target_id: &str, colliding_ids: &[&str]) -> String {
    fn strip_prefix(id: &str) -> &str {
        let trimmed = id.trim();
        let stripped = trimmed.strip_prefix("node_").unwrap_or(trimmed);
        if stripped.is_empty() {
            trimmed
        } else {
            stripped
        }
    }
    let target_tok = strip_prefix(target_id);
    let other_toks: Vec<&str> = colliding_ids
        .iter()
        .copied()
        .filter(|id| *id != target_id)
        .map(strip_prefix)
        .collect();
    let target_len = target_tok.chars().count();
    if target_len == 0 {
        return target_id.trim().to_string();
    }
    if other_toks.is_empty() {
        return target_tok.chars().take(6).collect();
    }
    let start_len = 6.min(target_len);
    for len in start_len..=target_len {
        let cand: String = target_tok.chars().take(len).collect();
        let collides = other_toks
            .iter()
            .any(|other| other.chars().take(len).collect::<String>() == cand);
        if !collides {
            return cand;
        }
    }
    target_id.trim().to_string()
}

/// Format a human-readable display name for `node_id` in pool maintenance and relay reference logs:
/// - Keeps unique raw names clean without extra noise.
/// - Disambiguates duplicate raw names by attaching `[订阅名]`, checking final rendered-label
///   collisions across ALL subscriptions (so two distinct `sub_id`s sharing the same subscription
///   display name still collide and get progressively lengthened unique stable entity IDs).
pub(crate) fn format_disambiguated_node_name_for_log(
    node_id: &str,
    nodes: &[ProxyNode],
    subs: &[SubscriptionRecord],
    compiled_name_map: Option<&HashMap<String, String>>,
) -> String {
    let Some(node) = nodes.iter().find(|n| n.id == node_id) else {
        return disambiguate_node_display_name_with_map(node_id, nodes, compiled_name_map);
    };
    let target_name = node.name.trim();
    let peers: Vec<&ProxyNode> = nodes
        .iter()
        .filter(|n| (n.enabled || n.id == node_id) && n.name.trim() == target_name)
        .collect();
    if peers.len() <= 1 {
        return node.name.clone();
    }
    let sub_name_of = |n: &ProxyNode| -> Option<&str> {
        subs.iter()
            .find(|s| s.id == n.sub_id)
            .map(|s| s.name.trim())
            .filter(|s| !s.is_empty())
    };
    if let Some(sub_name) = sub_name_of(node) {
        // Check collision by FINAL rendered label (`[sub_name]`), catching both same-sub duplicates
        // and distinct `sub_id`s that happen to share the same subscription display name.
        let same_label_ids: Vec<&str> = peers
            .iter()
            .filter(|p| sub_name_of(p) == Some(sub_name))
            .map(|p| p.id.as_str())
            .collect();
        if same_label_ids.len() <= 1 {
            return format!("{target_name} [{sub_name}]");
        }
        let unique_id = unique_stable_node_id_suffix(node_id, &same_label_ids);
        if !unique_id.is_empty() {
            return format!("{target_name} [{sub_name} #{unique_id}]");
        }
    }
    if let Some(compiled) = compiled_name_map
        .and_then(|m| m.get(node_id))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && *s != target_name)
    {
        let compiled_collides = peers.iter().any(|p| {
            p.id != node_id
                && compiled_name_map
                    .and_then(|m| m.get(&p.id))
                    .map(|s| s.trim())
                    == Some(compiled)
        });
        if !compiled_collides {
            return compiled.to_string();
        }
    }
    let all_peer_ids: Vec<&str> = peers.iter().map(|p| p.id.as_str()).collect();
    let unique_id = unique_stable_node_id_suffix(node_id, &all_peer_ids);
    if !unique_id.is_empty() {
        return format!("{target_name} (#{unique_id})");
    }
    disambiguate_node_display_name_with_map(node_id, nodes, compiled_name_map)
}

/// Decide whether `group` should occupy a high-frequency L2 maintenance slot (#5):
/// - The primary routing group is always included.
/// - Non-primary `independent_routing` groups are included ONLY when they have at least 2 enabled
///   members (can actually fail over / select better backups); single-node dedicated listener
///   groups (e.g. `grp-bolivia` with 1 member) are skipped so they never crowd out primary/multi-
///   member maintenance slots.
pub(crate) fn should_include_group_in_l2_maintenance(
    group: &MultiGroup,
    is_primary: bool,
    nodes: &[ProxyNode],
    topology: Option<&CompiledRoutingTopology>,
) -> bool {
    if is_primary {
        return true;
    }
    if !group.independent_routing {
        return false;
    }
    let enabled_members = if let Some(mids) = topology.and_then(|t| t.group_members.get(&group.id))
        && !mids.is_empty()
    {
        mids.iter()
            .filter(|mid| nodes.iter().any(|n| n.id == **mid && n.enabled))
            .count()
    } else {
        commands::count_enabled_group_members(group, nodes)
    };
    enabled_members >= 2
}

fn domain_operand_matches_suffix(operand: &str, suffix: &str) -> bool {
    let op = operand.trim().trim_start_matches('.').trim_end_matches('.');
    let suf = suffix.trim().trim_start_matches('.').trim_end_matches('.');
    if op.is_empty() || suf.is_empty() {
        return false;
    }
    op == suf
        || (op.len() > suf.len()
            && op.ends_with(suf)
            && op.as_bytes()[op.len() - suf.len() - 1] == b'.')
}

/// Resolve the exact `AccountGuardService` set required for `group` inside pool maintenance (#10),
/// aligned with `account_guard`'s group-scoped service pruning policy:
/// - Primary group (`is_primary == true`): full global `protected_services` union `group.hard_gates`.
/// - Non-primary `independent_routing` group: only services declared in `group.hard_gates` or
///   matched by `group.match_rules` (using domain-boundary matching on domain operands, and
///   fail-closed union with global `protected_services` when opaque/process rules exist).
/// - Dedicated listener-only or non-AI streaming independent groups return an empty service set
///   (retaining global `proxy_risk` protection without false-rejecting candidates for unrelated AI
///   services).
pub(crate) fn resolve_pool_group_required_services(
    is_primary: bool,
    group: &MultiGroup,
    protected_services: &[String],
) -> Vec<AccountGuardService> {
    if is_primary {
        return AccountGuardService::collect_from_tokens_and_gates(
            protected_services,
            &group.hard_gates,
        );
    }

    let enabled_global: HashSet<AccountGuardService> = if protected_services.is_empty() {
        [
            AccountGuardService::GoogleClean,
            AccountGuardService::Gemini,
            AccountGuardService::Claude,
            AccountGuardService::ChatGpt,
        ]
        .into_iter()
        .collect()
    } else {
        let mut s: HashSet<AccountGuardService> = protected_services
            .iter()
            .filter_map(|t| AccountGuardService::from_token(t))
            .collect();
        if s.is_empty() {
            s.extend([
                AccountGuardService::GoogleClean,
                AccountGuardService::Gemini,
                AccountGuardService::Claude,
                AccountGuardService::ChatGpt,
            ]);
        } else {
            s.insert(AccountGuardService::GoogleClean);
        }
        s
    };

    let mut selected: HashSet<AccountGuardService> = HashSet::new();
    for gate in &group.hard_gates {
        let lower = gate.to_ascii_lowercase();
        if lower.contains("google_clean") {
            selected.insert(AccountGuardService::GoogleClean);
        }
        if lower.contains("gemini") || lower.contains("ai_studio") || lower.contains("google_ai") {
            selected.insert(AccountGuardService::Gemini);
        }
        if lower.contains("claude") || lower.contains("anthropic") {
            selected.insert(AccountGuardService::Claude);
        }
        if lower.contains("chatgpt") || lower.contains("openai") || lower.contains("codex") {
            selected.insert(AccountGuardService::ChatGpt);
        }
        if lower.contains("windsurf") || lower.contains("devin") || lower.contains("codeium") {
            selected.insert(AccountGuardService::Windsurf);
        }
    }

    let mut has_opaque_or_process_rule = false;
    for rule in &group.match_rules {
        let trimmed = rule.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        let mut parts = lower.split(',');
        let rule_type = parts.next().unwrap_or("").trim();
        let operand = parts.next().unwrap_or("").trim();
        if matches!(
            rule_type,
            "process-name"
                | "process-name-regex"
                | "process-path"
                | "process-path-regex"
                | "rule-set"
                | "geosite"
                | "and"
                | "or"
                | "not"
                | "sub-rule"
                | "match"
        ) {
            has_opaque_or_process_rule = true;
            continue;
        }
        let is_domain_exact_or_suffix =
            matches!(rule_type, "domain" | "domain-suffix" | "host" | "host-suffix");
        let match_target = |domains: &[&str]| -> bool {
            if is_domain_exact_or_suffix {
                domains
                    .iter()
                    .any(|d| domain_operand_matches_suffix(operand, d))
            } else {
                domains.iter().any(|d| operand.contains(d))
            }
        };
        if match_target(&[
            "gemini.google.com",
            "generativelanguage.googleapis.com",
            "aistudio.google.com",
            "antigravity.google",
            "cloudcode-pa.googleapis.com",
            "aicode.googleapis.com",
            "aiplatform.googleapis.com",
            "ai.google.dev",
            "makersuite.google.com",
            "deepmind.com",
            "deepmind.google",
            "googleapis.com",
        ]) {
            if enabled_global.contains(&AccountGuardService::Gemini) {
                selected.insert(AccountGuardService::Gemini);
            }
            if enabled_global.contains(&AccountGuardService::GoogleClean) {
                selected.insert(AccountGuardService::GoogleClean);
            }
        }
        if match_target(&[
            "google.com",
            "gstatic.com",
            "googleusercontent.com",
            "accounts.google.com",
        ]) && enabled_global.contains(&AccountGuardService::GoogleClean)
        {
            selected.insert(AccountGuardService::GoogleClean);
        }
        if match_target(&[
            "anthropic.com",
            "claude.ai",
            "claude.com",
            "clau.de",
            "claudeusercontent.com",
        ]) && enabled_global.contains(&AccountGuardService::Claude)
        {
            selected.insert(AccountGuardService::Claude);
        }
        if match_target(&[
            "openai.com",
            "chatgpt.com",
            "oaistatic.com",
            "oaiusercontent.com",
        ]) && enabled_global.contains(&AccountGuardService::ChatGpt)
        {
            selected.insert(AccountGuardService::ChatGpt);
        }
        if match_target(&[
            "windsurf.com",
            "codeium.com",
            "devin.ai",
            "cognition.ai",
            "exafunction.com",
        ]) && enabled_global.contains(&AccountGuardService::Windsurf)
        {
            selected.insert(AccountGuardService::Windsurf);
        }
    }

    if has_opaque_or_process_rule {
        for svc in AccountGuardService::collect_from_tokens_and_gates(
            protected_services,
            &group.hard_gates,
        ) {
            selected.insert(svc);
        }
    }

    if selected.is_empty() {
        return Vec::new();
    }
    let canonical = [
        AccountGuardService::GoogleClean,
        AccountGuardService::Gemini,
        AccountGuardService::Claude,
        AccountGuardService::ChatGpt,
        AccountGuardService::Windsurf,
    ];
    canonical
        .into_iter()
        .filter(|s| selected.contains(s))
        .collect()
}

enum PreAccelReturnGateFilter {
    Unrestricted,
    Allowed(HashSet<String>),
    EvalFailed,
}

/// Evaluate ALL `hard_gates` and `dynamic_filter` for preaccel-return wake/L2-selection while
/// injecting synthetic healthy L2 throughput values ONLY for non-latency-dead, non-penalized
/// candidates whose L2 speed will be freshly verified in this pass:
/// - Compound `hard_gates` (e.g. `"ping_ms <= 120 && up_mbps >= 5"`) and speed-aware
///   `dynamic_filter.expr` (`up_mbps` / `down_mbps` / `probe_up(...)` / `probe_down(...)`) are
///   evaluated natively without fragile substring deletion, so high-latency / wrong-region /
///   missing-unlock nodes are strictly rejected while runtime-recovered primaries carrying a
///   stale failed L2 speed snapshot can still wake and be freshly probed.
/// - Custom non-speed `primary_probe_id` failures are NEVER falsely lifted because L2 background
///   probing only refreshes upload/download speed probes.
/// - Final switch commitment in [`decide_preaccel_return_smooth_switch`] always runs against real
///   post-probe snapshots without any synthetic lift.
#[allow(clippy::too_many_arguments)]
fn compute_preaccel_return_non_speed_gate_filter(
    group: &MultiGroup,
    effective_nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    health_pool: Option<&NodeHealthPool>,
    now_inst: Instant,
    subs: Option<&[SubscriptionRecord]>,
    all_nodes: Option<&[ProxyNode]>,
    now_utc: DateTime<Utc>,
) -> PreAccelReturnGateFilter {
    if group.hard_gates.is_empty() && group.dynamic_filter.is_none() {
        return PreAccelReturnGateFilter::Unrestricted;
    }

    const SYNTHETIC_L2_PASS_MBPS: f64 = 1000.0;
    let primary_probe_id = group
        .primary_probe_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let mut eval_snaps = snaps.clone();

    for (nid, snap) in &mut eval_snaps {
        if snap.per_probe_ok.get("builtin_latency") == Some(&false) {
            continue;
        }
        let hp_entry = health_pool.and_then(|pool| pool.get(nid));
        let hp_blocked = hp_entry.is_some_and(|h| {
            h.is_in_cooldown(now_inst)
                || h.is_in_l1_stall_cooldown(now_inst)
                || h.needs_recovery_attention()
                || matches!(
                    h.last_health,
                    Some(RuntimeDualHealth::Degraded | RuntimeDualHealth::Failed)
                )
        });
        if hp_blocked {
            continue;
        }
        let runtime_full_healthy = hp_entry
            .is_some_and(|h| matches!(h.last_health, Some(RuntimeDualHealth::FullHealthy)));

        // Lift stale L2 throughput fields so compound gates & speed dynamic_filter allow probing.
        snap.up_mbps = Some(SYNTHETIC_L2_PASS_MBPS);
        snap.down_mbps = Some(SYNTHETIC_L2_PASS_MBPS);
        snap.per_probe_ok.insert("builtin_upload".to_string(), true);
        snap.per_probe_ok
            .insert("builtin_download".to_string(), true);
        snap.per_probe_up_mbps
            .insert("builtin_upload".to_string(), SYNTHETIC_L2_PASS_MBPS);
        snap.per_probe_down_mbps
            .insert("builtin_download".to_string(), SYNTHETIC_L2_PASS_MBPS);
        for val in snap.per_probe_up_mbps.values_mut() {
            *val = SYNTHETIC_L2_PASS_MBPS;
        }
        for val in snap.per_probe_down_mbps.values_mut() {
            *val = SYNTHETIC_L2_PASS_MBPS;
        }

        if runtime_full_healthy {
            if !snap.ok {
                snap.ok = true;
            }
            if let Some(pid) = primary_probe_id {
                let primary_is_speed_probe = pid == "builtin_upload"
                    || pid == "builtin_download"
                    || snap.per_probe_up_mbps.contains_key(pid)
                    || snap.per_probe_down_mbps.contains_key(pid);
                if primary_is_speed_probe {
                    snap.per_probe_ok.insert(pid.to_string(), true);
                }
            }
        }
    }

    let Ok(eval) = evaluate_group_candidates_with_runtime_and_subs_and_groups(
        group,
        effective_nodes,
        &eval_snaps,
        health_pool,
        now_inst,
        subs,
        all_nodes,
        None,
        now_utc,
    ) else {
        return PreAccelReturnGateFilter::EvalFailed;
    };
    let allowed = eval
        .healthy_candidates
        .into_iter()
        .chain(eval.gate_passed.into_iter())
        .filter(|c| c.ok && c.passed_hard_gates)
        .map(|c| c.node_id)
        .collect();
    PreAccelReturnGateFilter::Allowed(allowed)
}

/// Shared single-source-of-truth eligibility predicate for both wake detection
/// (`collect_pending_preaccel_return_group_ids`) and L2 probe-slot prioritization
/// (`select_l2_maintenance_candidates_with_preaccel_priority`): rejects unprobed/dead/L1-dirty/
/// cooling/switch-cooldown/wrong-region candidates while permitting runtime-recovered primaries
/// whose DB snapshot only carries a stale L2 speed failure.
#[allow(clippy::too_many_arguments)]
fn is_preaccel_return_candidate_probe_eligible(
    group: &MultiGroup,
    active_id: &str,
    cnode: &ProxyNode,
    effective_nodes: &[ProxyNode],
    topo_node_by_id: &HashMap<&str, &ProxyNode>,
    topology: &CompiledRoutingTopology,
    all_groups: &[MultiGroup],
    snaps: &HashMap<String, ProbeSnapshot>,
    health_pool: Option<&NodeHealthPool>,
    gate_filter: &PreAccelReturnGateFilter,
    req_svcs: &[AccountGuardService],
    stale_snapshot_min: u32,
    switch_cooldowns: &HashSet<String>,
    now_inst: Instant,
    now_utc: DateTime<Utc>,
) -> bool {
    if !cnode.enabled
        || cnode.id == active_id
        || cnode.is_udp_only_transport()
        || switch_cooldowns.contains(&cnode.id)
        || !commands::is_valid_group_member(group, &cnode.id, effective_nodes)
        || !node_uses_domestic_preaccel(cnode, topo_node_by_id, topology, all_groups)
    {
        return false;
    }
    match gate_filter {
        PreAccelReturnGateFilter::Unrestricted => {}
        PreAccelReturnGateFilter::Allowed(allowed) => {
            if !allowed.contains(&cnode.id) {
                return false;
            }
        }
        PreAccelReturnGateFilter::EvalFailed => return false,
    }
    let hp_entry = health_pool.and_then(|pool| pool.get(&cnode.id));
    if hp_entry.is_some_and(|h| {
        h.is_in_cooldown(now_inst)
            || h.is_in_l1_stall_cooldown(now_inst)
            || h.needs_recovery_attention()
            || matches!(
                h.last_health,
                Some(RuntimeDualHealth::Degraded | RuntimeDualHealth::Failed)
            )
    }) {
        return false;
    }
    let Some(csnap) = snaps.get(&cnode.id) else {
        return false;
    };
    if csnap.per_probe_ok.get("builtin_latency") == Some(&false) {
        return false;
    }
    if !csnap.ok {
        let runtime_recovered_healthy = hp_entry
            .is_some_and(|h| matches!(h.last_health, Some(RuntimeDualHealth::FullHealthy)));
        if !runtime_recovered_healthy {
            return false;
        }
    }
    if node_instability_tier(Some(csnap)) > 0 || commands::google_purity_tier(Some(csnap)) != 0 {
        return false;
    }
    matches!(
        evaluate_pre_switch_fresh_snapshot(Some(csnap), req_svcs, stale_snapshot_min, now_utc),
        Some(PreSwitchVerifyOutcome::Clean)
    )
}

/// Load probe snapshot maps keyed by custom `group.primary_probe_id` so groups configured with a
/// custom primary probe are never evaluated against default `None` snapshots.
fn load_custom_primary_probe_snaps(
    db: &Storage,
    node_ids: &[String],
    groups: &[MultiGroup],
) -> HashMap<String, HashMap<String, ProbeSnapshot>> {
    let mut by_probe_id: HashMap<String, HashMap<String, ProbeSnapshot>> = HashMap::new();
    for g in groups {
        let Some(pid) = g
            .primary_probe_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        if by_probe_id.contains_key(pid) {
            continue;
        }
        if let Ok(snaps) = db.get_probe_snapshots_batch(node_ids, Some(pid)) {
            by_probe_id.insert(pid.to_string(), snaps);
        }
    }
    by_probe_id
}

fn snaps_for_group<'a>(
    group: &MultiGroup,
    default_snaps: &'a HashMap<String, ProbeSnapshot>,
    custom_by_probe_id: &'a HashMap<String, HashMap<String, ProbeSnapshot>>,
) -> &'a HashMap<String, ProbeSnapshot> {
    group
        .primary_probe_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|pid| custom_by_probe_id.get(pid))
        .unwrap_or(default_snaps)
}

/// Compute exponential backoff interval (180s -> 360s -> 720s -> 1440s -> 1800s cap) for
/// accelerated preaccel-return passes when consecutive passes measure candidates as still
/// unready, guaranteeing fast 3-minute rescue without busy-looping on chronically degraded pools.
pub(crate) fn compute_fast_preaccel_return_interval_secs(consecutive_no_switch: u32) -> u64 {
    let shift = consecutive_no_switch.min(4);
    POOL_MAINT_PREACCEL_RETURN_INTERVAL_SECS
        .saturating_mul(1u64 << shift)
        .min(POOL_MAINT_INTERVAL_SECS)
}

/// Inspect active multi-groups (read-only) and return IDs of non-cheap-first, non-circuit-open
/// `StickyBest` / `ConditionalPool` groups currently stuck on an auto-failed-over unaccelerated
/// fallback node while domestic pre-acceleration is live & healthy and at least one compliant,
/// clean pre-accelerated standby has exited cooldown and anti-ping-pong guards.
pub(crate) fn collect_pending_preaccel_return_group_ids(
    st: &AppState,
    cfg: &AppConfig,
    last_preaccel_return_by_group: &HashMap<String, Instant>,
    now_inst: Instant,
    now_utc: DateTime<Utc>,
) -> HashSet<String> {
    let mut out = HashSet::new();
    // O(1) lock-light fast-path: skip all SQLite reads during steady state with zero AutoFailover groups.
    // Note: intentionally allow `RouteTargetMode::Single` so independent-routing split groups can
    // still return to recovered pre-accelerated primaries while `primary_gid` remains strictly `None`.
    if !st.has_any_auto_failover_group() || !is_domestic_preaccel_live_healthy(st, cfg) {
        return out;
    }
    let (_, topology) = st.routing_snapshot();
    if topology.bindings.is_empty() {
        return out;
    }
    let (groups, nodes, subs, default_snaps, custom_snaps) = {
        let Ok(db) = st.storage.lock() else {
            return out;
        };
        let groups = db.list_multi_groups().unwrap_or_default();
        let nodes = db.list_nodes().unwrap_or_default();
        let subs = db.list_subscriptions().unwrap_or_default();
        let node_ids: Vec<String> = nodes.iter().map(|n| n.id.clone()).collect();
        let default_snaps = db
            .get_probe_snapshots_batch(&node_ids, None)
            .unwrap_or_default();
        let custom_snaps = load_custom_primary_probe_snaps(&db, &node_ids, &groups);
        (groups, nodes, subs, default_snaps, custom_snaps)
    };
    let primary_gid = resolve_primary_non_chain_group_id(cfg, &groups, &nodes, &topology);

    let health_pool = st.snapshot_node_health_pool();
    let all_node_by_id: HashMap<&str, &ProxyNode> =
        nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let mut seen_gids = HashSet::new();

    for g in &groups {
        let is_primary = primary_gid.as_deref() == Some(g.id.as_str());
        if !(is_primary || g.independent_routing) || !seen_gids.insert(g.id.as_str()) {
            continue;
        }
        if topology.chain_only_group_ids.contains(&g.id)
            || topology.chain_group_dependents.contains_key(&g.id)
        {
            continue;
        }
        if g.state == MultiGroupState::CircuitOpen
            || !matches!(
                g.mode,
                MultiGroupMode::StickyBest | MultiGroupMode::ConditionalPool
            )
            || is_cheap_multiplier_priority_formula(&g.formula_expr)
        {
            continue;
        }
        let Some(active) = commands::resolve_valid_group_active_node(g, &nodes) else {
            continue;
        };
        if g.active_node_id.as_deref().map(str::trim) != Some(active.id.as_str()) {
            continue;
        }
        if !st.is_group_active_auto_failover(&g.id, &active.id) {
            continue;
        }
        if !is_unaccelerated_fallback_active(&active, &all_node_by_id, &topology, &groups, true) {
            continue;
        }
        let cool_dur = Duration::from_secs(
            g.cooldown_sec
                .max(POOL_MAINT_PREACCEL_RETURN_COOLDOWN_SECS),
        );
        if last_preaccel_return_by_group
            .get(&g.id)
            .is_some_and(|t| now_inst.saturating_duration_since(*t) < cool_dur)
            || st
                .group_last_auto_switch_elapsed(&g.id)
                .is_some_and(|elapsed| elapsed < cool_dur)
        {
            continue;
        }

        let switch_cooldowns = st.active_recently_switched_out_for_group(&g.id, now_inst);
        let (effective_nodes, exclusion) =
            commands::effective_nodes_for_group_selection(g, &nodes, &subs, &groups, now_utc);
        if exclusion.all_excluded_fallback {
            continue;
        }
        let req_svcs =
            resolve_pool_group_required_services(is_primary, g, &cfg.account_guard.protected_services);
        let group_snaps = snaps_for_group(g, &default_snaps, &custom_snaps);
        let gate_filter = compute_preaccel_return_non_speed_gate_filter(
            g,
            &effective_nodes,
            group_snaps,
            Some(&health_pool),
            now_inst,
            Some(&subs),
            Some(&nodes),
            now_utc,
        );
        let has_ready_preaccel_candidate = effective_nodes.iter().any(|cnode| {
            if !is_preaccel_return_candidate_probe_eligible(
                g,
                &active.id,
                cnode,
                &effective_nodes,
                &all_node_by_id,
                &topology,
                &groups,
                group_snaps,
                Some(&health_pool),
                &gate_filter,
                &req_svcs,
                cfg.account_guard.stale_snapshot_min,
                &switch_cooldowns,
                now_inst,
                now_utc,
            ) {
                return false;
            }
            // Avoid waking an empty-handed accelerated pass for a Tier-0 candidate that ALREADY
            // completed both L2 speed probes within the last 180s with `ok=true` yet measured below
            // the return floor (`<5M up` or `<4M down`): `select_l2` will not re-probe it until
            // 180s elapse and `decide` will reject it, which would otherwise burn backoff early.
            let rt_instability = health_pool.runtime_instability_tier(&cnode.id, now_inst);
            if rt_instability == 0
                && let Some(csnap) = group_snaps.get(&cnode.id)
                && csnap.ok
                && csnap.per_probe_ok.get("builtin_upload") == Some(&true)
                && csnap.per_probe_ok.get("builtin_download") == Some(&true)
                && let Some(oldest_l2) = oldest_l2_speed_tested_at(Some(csnap))
                && now_utc.signed_duration_since(oldest_l2).num_seconds()
                    < POOL_MAINT_PREACCEL_RETURN_INTERVAL_SECS as i64
            {
                let up_ok = csnap
                    .up_mbps
                    .is_some_and(|v| v.is_finite() && v >= POOL_MAINT_PREACCEL_RETURN_MIN_UP_MBPS);
                let down_ok = csnap.down_mbps.is_some_and(|v| {
                    v.is_finite() && v >= POOL_MAINT_PREACCEL_RETURN_MIN_DOWN_MBPS
                });
                if !up_ok || !down_ok {
                    return false;
                }
            }
            true
        });
        if has_ready_preaccel_candidate {
            out.insert(g.id.clone());
        }
    }
    out
}

/// Shared role/provenance admission guard across all four background maintenance branches:
/// returns `true` when `active_id` is an effective in-group fallback seat selected manually by
/// the user (`!active_is_auto_failover`), in which case slow-speed, cheap-first, preaccel-return,
/// and fallback-return switches MUST ALL refuse to displace the user's manual fallback choice.
pub(crate) fn is_group_active_manual_fallback(
    group: &MultiGroup,
    active_id: &str,
    active_is_auto_failover: bool,
) -> bool {
    !active_is_auto_failover
        && group.is_fallback_member(active_id)
        && !group.primary_member_ids().is_empty()
}

/// Shared role guard preventing non-emergency smooth maintenance switches (slow-active,
/// cheap-multiplier, preaccel-return) from ever demoting an active primary member onto an
/// in-group fallback seat.
pub(crate) fn is_candidate_disallowed_fallback_for_primary_active(
    group: &MultiGroup,
    active_id: &str,
    candidate_id: &str,
) -> bool {
    !group.is_fallback_member(active_id) && group.is_fallback_member(candidate_id)
}

/// Single-source-of-truth eligibility predicate for both fallback-return wake detection
/// (`collect_pending_fallback_return_group_ids`) and L2 probe-slot prioritization
/// (`select_l2_maintenance_candidates_with_return_priorities_with_subs`):
/// strictly targets non-fallback primary members that are enabled, non-cooling, not inside the
/// 10-minute recent failover departure shield, compliant with non-speed hard gates / dynamic
/// filter, and L1-Clean (allowing clean residential primaries that only trigger web `/sorry/index`).
#[allow(clippy::too_many_arguments)]
fn is_fallback_return_candidate_probe_eligible(
    group: &MultiGroup,
    active_id: &str,
    cnode: &ProxyNode,
    effective_nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    health_pool: Option<&NodeHealthPool>,
    gate_filter: &PreAccelReturnGateFilter,
    req_svcs: &[AccountGuardService],
    stale_snapshot_min: u32,
    switch_cooldowns: &HashSet<String>,
    recent_departures: &HashSet<String>,
    now_inst: Instant,
    now_utc: DateTime<Utc>,
) -> bool {
    if !cnode.enabled
        || cnode.id == active_id
        || group.is_fallback_member(&cnode.id)
        || switch_cooldowns.contains(&cnode.id)
        || recent_departures.contains(&cnode.id)
        || !commands::is_valid_group_member(group, &cnode.id, effective_nodes)
    {
        return false;
    }
    match gate_filter {
        PreAccelReturnGateFilter::Unrestricted => {}
        PreAccelReturnGateFilter::Allowed(allowed) => {
            if !allowed.contains(&cnode.id) {
                return false;
            }
        }
        PreAccelReturnGateFilter::EvalFailed => return false,
    }
    let hp_entry = health_pool.and_then(|pool| pool.get(&cnode.id));
    if hp_entry.is_some_and(|h| {
        h.is_in_cooldown(now_inst)
            || h.is_in_l1_stall_cooldown(now_inst)
            || h.needs_recovery_attention()
            || h.ewma_latency_ms.is_some_and(|ewma| {
                ewma.is_finite() && ewma >= crate::watchdog::WATCHDOG_CHRONIC_EWMA_DELAY_MS
            })
            || matches!(
                h.last_health,
                Some(RuntimeDualHealth::Degraded | RuntimeDualHealth::Failed)
            )
    }) {
        return false;
    }
    let Some(csnap) = snaps.get(&cnode.id) else {
        return false;
    };
    if csnap.per_probe_ok.get("builtin_latency") == Some(&false) {
        return false;
    }
    if !csnap.ok {
        let runtime_recovered_healthy = hp_entry
            .is_some_and(|h| matches!(h.last_health, Some(RuntimeDualHealth::FullHealthy)));
        if !runtime_recovered_healthy {
            return false;
        }
    }
    if node_instability_tier(Some(csnap)) > 0 || commands::google_purity_tier(Some(csnap)) != 0 {
        return false;
    }
    matches!(
        evaluate_pre_switch_fresh_snapshot(Some(csnap), req_svcs, stale_snapshot_min, now_utc),
        Some(PreSwitchVerifyOutcome::Clean)
    )
}

/// Inspect active multi-groups (read-only) and return IDs of non-circuit-open `StickyBest` /
/// `ConditionalPool` groups currently running on an auto-failed-over in-group fallback seat while
/// at least one clean primary member has exited cooldown & 10m departure shields and is ready to
/// verify for graceful return. Completely independent of domestic pre-acceleration state and
/// cheap-first billing formulas, while strictly excluding pure chain-front groups and `Manual`.
pub(crate) fn collect_pending_fallback_return_group_ids(
    st: &AppState,
    cfg: &AppConfig,
    last_fallback_return_by_group: &HashMap<String, Instant>,
    now_inst: Instant,
    now_utc: DateTime<Utc>,
) -> HashSet<String> {
    let mut out = HashSet::new();
    if !st.has_any_auto_failover_group() {
        return out;
    }
    let (_, topology) = st.routing_snapshot();
    let (groups, nodes, subs, default_snaps, custom_snaps) = {
        let Ok(db) = st.storage.lock() else {
            return out;
        };
        let groups = db.list_multi_groups().unwrap_or_default();
        let nodes = db.list_nodes().unwrap_or_default();
        let subs = db.list_subscriptions().unwrap_or_default();
        let node_ids: Vec<String> = nodes.iter().map(|n| n.id.clone()).collect();
        let default_snaps = db
            .get_probe_snapshots_batch(&node_ids, None)
            .unwrap_or_default();
        let custom_snaps = load_custom_primary_probe_snaps(&db, &node_ids, &groups);
        (groups, nodes, subs, default_snaps, custom_snaps)
    };
    let primary_gid = resolve_primary_non_chain_group_id(cfg, &groups, &nodes, &topology);
    let health_pool = st.snapshot_node_health_pool();
    let mut seen_gids = HashSet::new();

    for g in &groups {
        let is_primary = primary_gid.as_deref() == Some(g.id.as_str());
        if !(is_primary || g.independent_routing) || !seen_gids.insert(g.id.as_str()) {
            continue;
        }
        if topology.chain_only_group_ids.contains(&g.id)
            || topology.chain_group_dependents.contains_key(&g.id)
        {
            continue;
        }
        if g.state == MultiGroupState::CircuitOpen
            || !matches!(
                g.mode,
                MultiGroupMode::StickyBest | MultiGroupMode::ConditionalPool
            )
            || !g.is_active_in_fallback_mode()
        {
            continue;
        }
        let Some(active) = commands::resolve_valid_group_active_node(g, &nodes) else {
            continue;
        };
        if g.active_node_id.as_deref().map(str::trim) != Some(active.id.as_str()) {
            continue;
        }
        if !st.is_group_active_auto_failover(&g.id, &active.id) {
            continue;
        }
        let cool_dur = Duration::from_secs(
            g.cooldown_sec
                .max(POOL_MAINT_FALLBACK_RETURN_COOLDOWN_SECS),
        );
        if last_fallback_return_by_group
            .get(&g.id)
            .is_some_and(|t| now_inst.saturating_duration_since(*t) < cool_dur)
            || st
                .group_last_auto_switch_elapsed(&g.id)
                .is_some_and(|elapsed| elapsed < cool_dur)
        {
            continue;
        }

        let switch_cooldowns = st.active_recently_switched_out_for_group(&g.id, now_inst);
        let recent_departures = st.active_recent_failover_departures_for_group(&g.id, now_inst);
        let (effective_nodes, exclusion) =
            commands::effective_nodes_for_group_selection(g, &nodes, &subs, &groups, now_utc);
        if exclusion.all_excluded_fallback {
            continue;
        }
        let req_svcs =
            resolve_pool_group_required_services(is_primary, g, &cfg.account_guard.protected_services);
        let group_snaps = snaps_for_group(g, &default_snaps, &custom_snaps);
        let gate_filter = compute_preaccel_return_non_speed_gate_filter(
            g,
            &effective_nodes,
            group_snaps,
            Some(&health_pool),
            now_inst,
            Some(&subs),
            Some(&nodes),
            now_utc,
        );
        let has_ready_primary = effective_nodes.iter().any(|cnode| {
            if !is_fallback_return_candidate_probe_eligible(
                g,
                &active.id,
                cnode,
                &effective_nodes,
                group_snaps,
                Some(&health_pool),
                &gate_filter,
                &req_svcs,
                cfg.account_guard.stale_snapshot_min,
                &switch_cooldowns,
                &recent_departures,
                now_inst,
                now_utc,
            ) {
                return false;
            }
            let rt_instability = health_pool.runtime_instability_tier(&cnode.id, now_inst);
            if rt_instability == 0
                && let Some(csnap) = group_snaps.get(&cnode.id)
                && csnap.ok
                && csnap.per_probe_ok.get("builtin_upload") == Some(&true)
                && csnap.per_probe_ok.get("builtin_download") == Some(&true)
                && let Some(oldest_l2) = oldest_l2_speed_tested_at(Some(csnap))
                && now_utc.signed_duration_since(oldest_l2).num_seconds()
                    < POOL_MAINT_FALLBACK_RETURN_INTERVAL_SECS as i64
            {
                let up_ok = csnap
                    .up_mbps
                    .is_some_and(|v| v.is_finite() && v >= POOL_MAINT_FALLBACK_RETURN_MIN_UP_MBPS);
                let down_ok = csnap.down_mbps.is_some_and(|v| {
                    v.is_finite() && v >= POOL_MAINT_FALLBACK_RETURN_MIN_DOWN_MBPS
                });
                if !up_ok || !down_ok {
                    return false;
                }
            }
            true
        });
        if has_ready_primary {
            out.insert(g.id.clone());
        }
    }
    out
}

/// Spawn the low-frequency off-peak background L2 throughput & relay health maintenance loop.
/// Exponential backoff interval (3m -> 6m -> 12m -> 30m) for expedited domestic relay throughput
/// recovery checks when all enabled domestic relays are currently marked throughput-degraded.
pub(crate) fn compute_fast_relay_recovery_interval_secs(consecutive_no_recovery: u32) -> u64 {
    let shift = consecutive_no_recovery.min(4);
    POOL_MAINT_FAST_RELAY_RECOVERY_BASE_SECS
        .saturating_mul(1u64 << shift)
        .min(POOL_MAINT_INTERVAL_SECS)
}

/// Return `true` when there is at least one reachable enabled domestic relay already confirmed
/// throughput-degraded AND every reachable enabled relay is either throughput-degraded OR held
/// under first-round moderate download-only debounce (`debouncing_relay_ids`) — i.e. zero clean
/// healthy backup exists, breaking the "all degraded + 1 debouncing" 30-minute deadlock without
/// firing on a single freshly debounced relay when no relay is confirmed degraded yet.
pub(crate) fn all_reachable_enabled_relays_throughput_degraded_with_debounce(
    enabled_relays: &[PreAccelRelay],
    fresh_guidance: Option<&LivePreAccelRelayGuidance>,
    debouncing_relay_ids: &HashSet<String>,
) -> bool {
    let mut valid_relays: Vec<PreAccelRelay> = enabled_relays
        .iter()
        .filter(|r| r.enabled && !r.server.trim().is_empty() && r.port > 0)
        .cloned()
        .collect();
    if valid_relays.is_empty() {
        return false;
    }
    valid_relays.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
    let name_by_id = build_compiled_relay_id_to_proxy_name(&valid_relays);
    let mut reachable_count = 0usize;
    let mut has_confirmed_degraded = false;
    for r in &valid_relays {
        let hard_unhealthy = fresh_guidance.is_some_and(|g| {
            name_by_id
                .get(&r.id)
                .is_some_and(|name| g.hard_unhealthy_relay_names.contains(name))
        });
        if hard_unhealthy {
            continue;
        }
        reachable_count += 1;
        let degraded = is_relay_throughput_degraded(r);
        if degraded {
            has_confirmed_degraded = true;
            continue;
        }
        if !debouncing_relay_ids.contains(&r.id) {
            return false;
        }
    }
    reachable_count > 0 && has_confirmed_degraded
}

/// Convenience wrapper without debounce context (preserved for existing tests).
#[cfg(test)]
pub(crate) fn all_reachable_enabled_relays_throughput_degraded(
    enabled_relays: &[PreAccelRelay],
    fresh_guidance: Option<&LivePreAccelRelayGuidance>,
) -> bool {
    let empty = HashSet::new();
    all_reachable_enabled_relays_throughput_degraded_with_debounce(
        enabled_relays,
        fresh_guidance,
        &empty,
    )
}

/// Return `true` when there is at least one valid enabled domestic relay and EVERY such relay is
/// currently classified as throughput-degraded (e.g. `0.0 Mbps` sentinels or `< 3.0 Mbps`).
#[cfg(test)]
pub(crate) fn all_enabled_relays_throughput_degraded(enabled_relays: &[PreAccelRelay]) -> bool {
    all_reachable_enabled_relays_throughput_degraded(enabled_relays, None)
}

/// Pure gate deciding whether `spawn_pool_maintenance` should run an expedited real domestic relay
/// speed check between 30-minute full passes to break an all-degraded relay pool deadlock.
/// `explicit_requested` accelerates the first attempt (`consecutive_no_recovery == 0`) down to 60s;
/// once one or more recovery runs failed to clear the pool, exponential backoff (`180s -> 1800s`)
/// strictly governs subsequent retries so repeated watchdog ticks can never trigger a 60s probe loop.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn should_trigger_fast_relay_recovery(
    cfg: &AppConfig,
    enabled_relays: &[PreAccelRelay],
    last_known_degraded_direct: bool,
    fresh_guidance: Option<&LivePreAccelRelayGuidance>,
    explicit_requested: bool,
    last_attempt_at: Option<Instant>,
    consecutive_no_recovery: u32,
    now: Instant,
) -> bool {
    let empty = HashSet::new();
    should_trigger_fast_relay_recovery_with_debounce(
        cfg,
        enabled_relays,
        last_known_degraded_direct,
        fresh_guidance,
        &empty,
        explicit_requested,
        last_attempt_at,
        consecutive_no_recovery,
        now,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn should_trigger_fast_relay_recovery_with_debounce(
    cfg: &AppConfig,
    enabled_relays: &[PreAccelRelay],
    last_known_degraded_direct: bool,
    fresh_guidance: Option<&LivePreAccelRelayGuidance>,
    debouncing_relay_ids: &HashSet<String>,
    explicit_requested: bool,
    last_attempt_at: Option<Instant>,
    consecutive_no_recovery: u32,
    now: Instant,
) -> bool {
    if !cfg.preaccel.enabled || cfg.proxy_mode == ProxyMode::Direct {
        return false;
    }
    if last_known_degraded_direct || fresh_guidance.is_some_and(|g| g.degraded_direct) {
        return false;
    }
    if !all_reachable_enabled_relays_throughput_degraded_with_debounce(
        enabled_relays,
        fresh_guidance,
        debouncing_relay_ids,
    ) {
        return false;
    }
    let required_wait = if explicit_requested && consecutive_no_recovery == 0 {
        Duration::from_secs(POOL_MAINT_FAST_RELAY_RECOVERY_EXPLICIT_MIN_SECS)
    } else {
        Duration::from_secs(compute_fast_relay_recovery_interval_secs(
            consecutive_no_recovery,
        ))
    };
    last_attempt_at.is_none_or(|prev| now.saturating_duration_since(prev) >= required_wait)
}

/// Explicit outcome of a background domestic relay throughput check so callers distinguish real
/// completion from reference-node skip vs preemption/busy yield.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RelaySpeedCheckOutcome {
    Completed,
    SkippedNoReference,
    YieldedOrBusy,
}

/// Resolve a live relay hint (`active_relay_name` compiled proxy name, raw relay name, or relay ID)
/// to its canonical `PreAccelRelay.id`. Returns `None` when neither fresh guidance nor the request
/// hint identifies a valid enabled relay (NEVER falls back to `relays[0]`, avoiding false backoff
/// resets when `fresh_guidance` expires or LB mode clears `active_relay_name`).
pub(crate) fn resolve_canonical_relay_id(
    sorted_enabled_relays: &[PreAccelRelay],
    fresh_guidance: Option<&LivePreAccelRelayGuidance>,
    audit_hint: Option<&str>,
) -> Option<String> {
    if sorted_enabled_relays.is_empty() {
        return None;
    }
    let name_by_id = build_compiled_relay_id_to_proxy_name(sorted_enabled_relays);
    let find_match = |hint: &str| -> Option<String> {
        let h = hint.trim();
        if h.is_empty() {
            return None;
        }
        sorted_enabled_relays
            .iter()
            .find(|r| {
                r.id == h
                    || r.name == h
                    || name_by_id.get(&r.id).is_some_and(|cname| cname == h)
            })
            .map(|r| r.id.clone())
    };
    fresh_guidance
        .and_then(|g| g.active_relay_name.as_deref())
        .and_then(find_match)
        .or_else(|| audit_hint.and_then(find_match))
}

/// Exponential backoff interval (3m -> 6m -> 12m -> 24m -> 30m) for expedited active domestic
/// relay throughput audits so healthy relays or chronic upstream outages never cause probe storms.
pub(crate) fn compute_active_relay_audit_backoff_secs(consecutive_unchanged: u32) -> u64 {
    let shift = consecutive_unchanged.min(4);
    POOL_MAINT_ACTIVE_AUDIT_BASE_BACKOFF_SECS
        .saturating_mul(1u64 << shift)
        .min(POOL_MAINT_INTERVAL_SECS)
}

/// Pure gate deciding whether `spawn_pool_maintenance` should run a focused expedited throughput
/// audit on the active/newly-pinned domestic relay (plus 1–2 high-priority control relays) between
/// 30-minute full passes.
#[allow(clippy::too_many_arguments)]
pub(crate) fn should_trigger_active_relay_audit(
    cfg: &AppConfig,
    enabled_relays: &[PreAccelRelay],
    last_known_degraded_direct: bool,
    fresh_guidance: Option<&LivePreAccelRelayGuidance>,
    audit_req: Option<&commands::ActiveRelayAuditRequest>,
    last_any_relay_check_at: Option<Instant>,
    last_audit_for_active: Option<(Instant, u32)>,
    now: Instant,
) -> bool {
    if !cfg.preaccel.enabled || !cfg.preaccel.auto_failover || cfg.proxy_mode == ProxyMode::Direct {
        return false;
    }
    if last_known_degraded_direct || fresh_guidance.is_some_and(|g| g.degraded_direct) {
        return false;
    }
    let valid_count = enabled_relays
        .iter()
        .filter(|r| r.enabled && !r.server.trim().is_empty() && r.port > 0)
        .count();
    if valid_count < 2 {
        return false;
    }
    let Some(req) = audit_req else {
        return false;
    };
    if let Some(prev_any) = last_any_relay_check_at
        && now.saturating_duration_since(prev_any)
            < Duration::from_secs(POOL_MAINT_FAST_RELAY_RECOVERY_EXPLICIT_MIN_SECS)
    {
        return false;
    }
    if req.from_backup_pin {
        if now.saturating_duration_since(req.requested_at)
            < Duration::from_secs(POOL_MAINT_BACKUP_AUDIT_INITIAL_DELAY_SECS)
        {
            return false;
        }
        return last_audit_for_active.is_none_or(|(prev, streak)| {
            let wait = Duration::from_secs(compute_active_relay_audit_backoff_secs(streak));
            now.saturating_duration_since(prev) >= wait
        });
    }
    let required_wait = Duration::from_secs(compute_active_relay_audit_backoff_secs(
        last_audit_for_active.map_or(0, |(_, streak)| streak),
    ));
    last_audit_for_active
        .is_none_or(|(prev, _)| now.saturating_duration_since(prev) >= required_wait)
}

/// Build a focused 2–3 relay batch for an expedited active-relay throughput audit without
/// advancing the regular 30-minute rotating `relay_cursor`:
/// - Index 0 is ALWAYS the currently active / requested domestic relay (even if ranked P4+);
/// - Remaining slots pick up to `max_relays - 1` highest-priority non-`hard_unhealthy` control
///   relays (falling back to remaining enabled relays if needed) so batch reference-node exemption
///   (`evaluate_relay_batch_reference_health`) always has multi-relay contrast.
pub(crate) fn select_expedited_audit_relay_batch(
    sorted_enabled_relays: &[PreAccelRelay],
    active_relay_hint: Option<&str>,
    fresh_guidance: Option<&LivePreAccelRelayGuidance>,
    max_relays: usize,
) -> Vec<PreAccelRelay> {
    if sorted_enabled_relays.is_empty() || max_relays == 0 {
        return Vec::new();
    }
    let cap = max_relays.min(sorted_enabled_relays.len());
    let name_by_id = build_compiled_relay_id_to_proxy_name(sorted_enabled_relays);
    let matches_hint = |r: &PreAccelRelay, hint: &str| -> bool {
        let h = hint.trim();
        !h.is_empty()
            && (r.id == h
                || r.name == h
                || name_by_id.get(&r.id).is_some_and(|cname| cname == h))
    };
    let live_hint = fresh_guidance
        .and_then(|g| g.active_relay_name.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let active_idx = live_hint
        .and_then(|h| sorted_enabled_relays.iter().position(|r| matches_hint(r, h)))
        .or_else(|| {
            active_relay_hint.and_then(|h| {
                sorted_enabled_relays
                    .iter()
                    .position(|r| matches_hint(r, h))
            })
        })
        .unwrap_or(0);

    let mut out = Vec::with_capacity(cap);
    let mut picked = HashSet::with_capacity(cap);
    out.push(sorted_enabled_relays[active_idx].clone());
    picked.insert(sorted_enabled_relays[active_idx].id.clone());

    let is_hard_unhealthy = |r: &PreAccelRelay| -> bool {
        fresh_guidance.is_some_and(|g| {
            name_by_id
                .get(&r.id)
                .is_some_and(|cname| g.hard_unhealthy_relay_names.contains(cname))
                || g.hard_unhealthy_relay_names.contains(&r.name)
        })
    };

    for r in sorted_enabled_relays {
        if out.len() >= cap {
            break;
        }
        if !picked.contains(&r.id) && !is_hard_unhealthy(r) {
            picked.insert(r.id.clone());
            out.push(r.clone());
        }
    }
    for r in sorted_enabled_relays {
        if out.len() >= cap {
            break;
        }
        if !picked.contains(&r.id) {
            picked.insert(r.id.clone());
            out.push(r.clone());
        }
    }
    out
}

pub(crate) fn spawn_pool_maintenance(app: &AppHandle) {
    let app_h = app.clone();
    tauri::async_runtime::spawn(async move {
        if !sleep_interruptible(&app_h, Duration::from_secs(POOL_MAINT_COLD_START_SILENT_SECS)).await
        {
            return;
        }

        let mut last_full_run_at: Option<Instant> = None;
        // Per-group backoff keyed by `group_id -> (auto_failover_active_node_id, last_attempt_at, streak)`.
        // Retained across transient `pending` flickers and cleared ONLY when the group exits
        // `AutoFailover`, switches to a different active node, or completes a return switch.
        let mut fast_return_backoff_by_group: HashMap<String, (String, Instant, u32)> =
            HashMap::new();
        // Independent per-group backoff for in-group fallback-seat return passes (3m -> 6m -> 12m
        // -> 24m -> 30m cap), strictly decoupled from preaccel-return backoff so neither starves
        // or pollutes the other.
        let mut fallback_return_backoff_by_group: HashMap<String, (String, Instant, u32)> =
            HashMap::new();
        let mut last_relay_recovery_attempt_at: Option<Instant> = None;
        let mut fast_relay_recovery_streak: u32 = 0;
        let mut active_relay_audit_backoff_by_id: HashMap<String, (Instant, u32)> = HashMap::new();
        let mut last_slow_switch_by_group: HashMap<String, Instant> = HashMap::new();
        let mut last_preaccel_return_by_group: HashMap<String, Instant> = HashMap::new();
        let mut last_fallback_return_by_group: HashMap<String, Instant> = HashMap::new();
        let mut relay_cursor: usize = 0;

        loop {
            let Some(st) = app_h.try_state::<AppState>() else {
                break;
            };
            if st.shutting_down.load(Ordering::SeqCst) {
                break;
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

            let now_inst = Instant::now();
            let interval = Duration::from_secs(POOL_MAINT_INTERVAL_SECS);
            let full_due = last_full_run_at
                .map(|last| now_inst.saturating_duration_since(last) >= interval)
                .unwrap_or(true);

            let (
                fast_relay_recovery_due,
                active_relay_audit_hint,
                active_relay_audit_id,
                active_relay_audit_seq,
            ) = if !cfg.preaccel.enabled {
                fast_relay_recovery_streak = 0;
                active_relay_audit_backoff_by_id.clear();
                let _ = st.take_fast_relay_recovery_requested();
                st.clear_active_relay_throughput_audit();
                (false, None, None, None)
            } else if !full_due {
                let debouncing_ids = st.snapshot_active_low_down_debounce_relay_ids();
                let mut enabled_relays = st
                    .storage
                    .lock()
                    .ok()
                    .and_then(|db| db.list_preaccel_relays(true).ok())
                    .unwrap_or_default();
                enabled_relays.retain(|r| r.enabled && !r.server.trim().is_empty() && r.port > 0);
                enabled_relays
                    .sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
                active_relay_audit_backoff_by_id
                    .retain(|rid, _| enabled_relays.iter().any(|r| &r.id == rid));
                let fresh_guidance = st
                    .chain_runtime
                    .live_preaccel_relay_guidance(POOL_MAINT_LIVE_PREACCEL_GUIDANCE_MAX_AGE);
                let last_known_degraded = st.chain_runtime.last_known_degraded_direct();
                let recovery_due = if !all_reachable_enabled_relays_throughput_degraded_with_debounce(
                    &enabled_relays,
                    fresh_guidance.as_ref(),
                    &debouncing_ids,
                ) {
                    fast_relay_recovery_streak = 0;
                    let _ = st.take_fast_relay_recovery_requested();
                    false
                } else {
                    should_trigger_fast_relay_recovery_with_debounce(
                        &cfg,
                        &enabled_relays,
                        last_known_degraded,
                        fresh_guidance.as_ref(),
                        &debouncing_ids,
                        st.has_fast_relay_recovery_requested(),
                        last_relay_recovery_attempt_at,
                        fast_relay_recovery_streak,
                        now_inst,
                    )
                };
                if recovery_due {
                    (true, None, None, None)
                } else if !cfg.preaccel.auto_failover {
                    active_relay_audit_backoff_by_id.clear();
                    st.clear_active_relay_throughput_audit();
                    (false, None, None, None)
                } else {
                    let audit_req = st.peek_active_relay_throughput_audit();
                    let canonical_id = resolve_canonical_relay_id(
                        &enabled_relays,
                        fresh_guidance.as_ref(),
                        audit_req.as_ref().and_then(|r| r.relay_hint.as_deref()),
                    )
                    .or_else(|| {
                        // Only fall back to priority head when an explicit audit request is
                        // actually pending (never during idle ticks, so backoff is preserved).
                        audit_req
                            .as_ref()
                            .and_then(|_| enabled_relays.first().map(|r| r.id.clone()))
                    });
                    let last_for_active = canonical_id
                        .as_deref()
                        .and_then(|cid| active_relay_audit_backoff_by_id.get(cid).copied());
                    let audit_due = should_trigger_active_relay_audit(
                        &cfg,
                        &enabled_relays,
                        last_known_degraded,
                        fresh_guidance.as_ref(),
                        audit_req.as_ref(),
                        last_relay_recovery_attempt_at,
                        last_for_active,
                        now_inst,
                    );
                    if audit_due {
                        let seq = audit_req.as_ref().map(|r| r.seq);
                        let hint = canonical_id
                            .clone()
                            .or_else(|| audit_req.and_then(|r| r.relay_hint));
                        (false, hint, canonical_id, seq)
                    } else {
                        (false, None, None, None)
                    }
                }
            } else {
                (false, None, None, None)
            };
            let active_relay_audit_due = active_relay_audit_seq.is_some();

            let (fast_preaccel_gids, fast_fallback_gids) =
                if !full_due && !fast_relay_recovery_due && !active_relay_audit_due {
                    if !st.has_any_auto_failover_group() {
                        fast_return_backoff_by_group.clear();
                        fallback_return_backoff_by_group.clear();
                        (HashSet::new(), HashSet::new())
                    } else {
                        // Only retire backoff entries whose group left `AutoFailover` or changed its
                        // active fallback node — transient relay/L1 hiccups must NOT reset backoff.
                        let live_auto_nodes = st.auto_failover_group_nodes();
                        fast_return_backoff_by_group.retain(|gid, (recorded_nid, _, _)| {
                            live_auto_nodes
                                .get(gid)
                                .is_some_and(|cur_nid| cur_nid == recorded_nid)
                        });
                        fallback_return_backoff_by_group.retain(|gid, (recorded_nid, _, _)| {
                            live_auto_nodes
                                .get(gid)
                                .is_some_and(|cur_nid| cur_nid == recorded_nid)
                        });
                        let now_utc_tick = Utc::now();
                        let pending_preaccel: HashSet<String> =
                            collect_pending_preaccel_return_group_ids(
                                &st,
                                &cfg,
                                &last_preaccel_return_by_group,
                                now_inst,
                                now_utc_tick,
                            )
                            .into_iter()
                            .filter(|gid| {
                                fast_return_backoff_by_group
                                    .get(gid)
                                    .is_none_or(|(_, last, streak)| {
                                        let backoff = Duration::from_secs(
                                            compute_fast_preaccel_return_interval_secs(*streak),
                                        );
                                        now_inst.saturating_duration_since(*last) >= backoff
                                    })
                            })
                            .collect();
                        let pending_fallback: HashSet<String> =
                            collect_pending_fallback_return_group_ids(
                                &st,
                                &cfg,
                                &last_fallback_return_by_group,
                                now_inst,
                                now_utc_tick,
                            )
                            .into_iter()
                            .filter(|gid| {
                                fallback_return_backoff_by_group
                                    .get(gid)
                                    .is_none_or(|(_, last, streak)| {
                                        let backoff = Duration::from_secs(
                                            compute_fast_preaccel_return_interval_secs(*streak),
                                        );
                                        now_inst.saturating_duration_since(*last) >= backoff
                                    })
                            })
                            .collect();
                        (pending_preaccel, pending_fallback)
                    }
                } else {
                    (HashSet::new(), HashSet::new())
                };
            let fast_return_gids: HashSet<String> = fast_preaccel_gids
                .iter()
                .chain(fast_fallback_gids.iter())
                .cloned()
                .collect();
            let fast_due = !full_due
                && !fast_relay_recovery_due
                && !active_relay_audit_due
                && !fast_return_gids.is_empty();

            if !full_due && !fast_relay_recovery_due && !active_relay_audit_due && !fast_due {
                let wait = last_full_run_at
                    .map(|last| (last + interval).saturating_duration_since(now_inst))
                    .unwrap_or(interval)
                    .min(Duration::from_secs(30));
                if !sleep_interruptible(&app_h, wait.max(Duration::from_secs(2))).await {
                    break;
                }
                continue;
            }

            let heavy_traffic = is_heavy_live_traffic_busy(&st);
            if st.probe_running.load(Ordering::SeqCst)
                || st.account_guard_running.load(Ordering::SeqCst)
                || st.account_guard_manual_pending.load(Ordering::SeqCst)
                || heavy_traffic
            {
                let defer_secs = if (fast_relay_recovery_due || active_relay_audit_due)
                    && !heavy_traffic
                {
                    POOL_MAINT_EXPEDITED_BUSY_DEFER_SECS
                } else {
                    POOL_MAINT_BUSY_DEFER_SECS
                };
                tracing::debug!(
                    defer_secs,
                    "pool maintenance deferred: live traffic, batch probe, or account guard active"
                );
                if !sleep_interruptible(&app_h, Duration::from_secs(defer_secs)).await {
                    break;
                }
                continue;
            }

            if fast_relay_recovery_due {
                let pre_audit_seq = st.peek_active_relay_throughput_audit().map(|r| r.seq);
                let outcome = run_background_relay_speed_check(
                    &app_h,
                    &st,
                    &cfg,
                    &mut relay_cursor,
                    true,
                    None,
                )
                .await;
                match outcome {
                    RelaySpeedCheckOutcome::Completed => {
                        let _ = st.take_fast_relay_recovery_requested();
                        if let Some(seq) = pre_audit_seq {
                            st.clear_active_relay_throughput_audit_if_seq(seq);
                        }
                        let done_at = Instant::now();
                        last_relay_recovery_attempt_at = Some(done_at);
                        let fresh_guidance = st
                            .chain_runtime
                            .live_preaccel_relay_guidance(POOL_MAINT_LIVE_PREACCEL_GUIDANCE_MAX_AGE);
                        let debouncing_ids = st.snapshot_active_low_down_debounce_relay_ids();
                        let still_all_degraded = st
                            .storage
                            .lock()
                            .ok()
                            .and_then(|db| db.list_preaccel_relays(true).ok())
                            .is_some_and(|relays| {
                                all_reachable_enabled_relays_throughput_degraded_with_debounce(
                                    &relays,
                                    fresh_guidance.as_ref(),
                                    &debouncing_ids,
                                )
                            });
                        if still_all_degraded {
                            fast_relay_recovery_streak = fast_relay_recovery_streak.saturating_add(1);
                        } else {
                            fast_relay_recovery_streak = 0;
                        }
                    }
                    RelaySpeedCheckOutcome::SkippedNoReference => {
                        if !sleep_interruptible(
                            &app_h,
                            Duration::from_secs(POOL_MAINT_BUSY_DEFER_SECS),
                        )
                        .await
                        {
                            break;
                        }
                    }
                    RelaySpeedCheckOutcome::YieldedOrBusy => {
                        let defer_secs = if is_heavy_live_traffic_busy(&st) {
                            POOL_MAINT_BUSY_DEFER_SECS
                        } else {
                            POOL_MAINT_EXPEDITED_BUSY_DEFER_SECS
                        };
                        if !sleep_interruptible(&app_h, Duration::from_secs(defer_secs)).await {
                            break;
                        }
                    }
                }
                continue;
            }

            if active_relay_audit_due {
                let outcome = run_background_relay_speed_check(
                    &app_h,
                    &st,
                    &cfg,
                    &mut relay_cursor,
                    false,
                    active_relay_audit_hint.as_deref(),
                )
                .await;
                match outcome {
                    RelaySpeedCheckOutcome::Completed => {
                        if let Some(seq) = active_relay_audit_seq {
                            st.clear_active_relay_throughput_audit_if_seq(seq);
                        }
                        let done_at = Instant::now();
                        last_relay_recovery_attempt_at = Some(done_at);
                        if let Some(cid) = active_relay_audit_id {
                            let next_streak = active_relay_audit_backoff_by_id
                                .get(&cid)
                                .map_or(1, |(_, s)| s.saturating_add(1));
                            active_relay_audit_backoff_by_id.insert(cid, (done_at, next_streak));
                        }
                    }
                    RelaySpeedCheckOutcome::SkippedNoReference => {
                        if !sleep_interruptible(
                            &app_h,
                            Duration::from_secs(POOL_MAINT_BUSY_DEFER_SECS),
                        )
                        .await
                        {
                            break;
                        }
                    }
                    RelaySpeedCheckOutcome::YieldedOrBusy => {
                        let defer_secs = if is_heavy_live_traffic_busy(&st) {
                            POOL_MAINT_BUSY_DEFER_SECS
                        } else {
                            POOL_MAINT_EXPEDITED_BUSY_DEFER_SECS
                        };
                        if !sleep_interruptible(&app_h, Duration::from_secs(defer_secs)).await {
                            break;
                        }
                    }
                }
                continue;
            }

            let pre_full_audit_seq = if full_due {
                st.peek_active_relay_throughput_audit().map(|r| r.seq)
            } else {
                None
            };

            let was_all_degraded_before_full = if full_due && cfg.preaccel.enabled {
                let fresh_guidance = st
                    .chain_runtime
                    .live_preaccel_relay_guidance(POOL_MAINT_LIVE_PREACCEL_GUIDANCE_MAX_AGE);
                let debouncing_ids = st.snapshot_active_low_down_debounce_relay_ids();
                st.storage
                    .lock()
                    .ok()
                    .and_then(|db| db.list_preaccel_relays(true).ok())
                    .is_some_and(|relays| {
                        all_reachable_enabled_relays_throughput_degraded_with_debounce(
                            &relays,
                            fresh_guidance.as_ref(),
                            &debouncing_ids,
                        )
                    })
            } else {
                false
            };

            let fast_filter = if full_due {
                None
            } else {
                Some(&fast_return_gids)
            };
            let (completed, switched_gids) = run_pool_maintenance_pass(
                &app_h,
                &st,
                &mut last_slow_switch_by_group,
                &mut last_preaccel_return_by_group,
                &mut last_fallback_return_by_group,
                &mut relay_cursor,
                fast_filter,
            )
            .await;
            if completed {
                let done_at = Instant::now();
                let live_auto_nodes = st.auto_failover_group_nodes();
                if full_due {
                    last_full_run_at = Some(done_at);
                    last_relay_recovery_attempt_at = Some(done_at);
                    let _ = st.take_fast_relay_recovery_requested();
                    if let Some(seq) = pre_full_audit_seq {
                        st.clear_active_relay_throughput_audit_if_seq(seq);
                    }
                    active_relay_audit_backoff_by_id.clear();
                    let fresh_guidance = st
                        .chain_runtime
                        .live_preaccel_relay_guidance(POOL_MAINT_LIVE_PREACCEL_GUIDANCE_MAX_AGE);
                    let debouncing_ids = st.snapshot_active_low_down_debounce_relay_ids();
                    let still_all_degraded = st
                        .storage
                        .lock()
                        .ok()
                        .and_then(|db| db.list_preaccel_relays(true).ok())
                        .is_some_and(|relays| {
                            all_reachable_enabled_relays_throughput_degraded_with_debounce(
                                &relays,
                                fresh_guidance.as_ref(),
                                &debouncing_ids,
                            )
                        });
                    if still_all_degraded {
                        // Preserve first-round 60s/180s fast recovery (`streak = 0`) when this
                        // full pass was the one that first moved the pool into all-degraded; only
                        // increment backoff when the pool was ALREADY all-degraded beforehand.
                        if was_all_degraded_before_full {
                            fast_relay_recovery_streak =
                                fast_relay_recovery_streak.saturating_add(1);
                        } else {
                            fast_relay_recovery_streak = 0;
                        }
                    } else {
                        fast_relay_recovery_streak = 0;
                    }
                    fast_return_backoff_by_group.clear();
                    fallback_return_backoff_by_group.clear();
                    // Seed a fresh 180s baseline (`streak = 0`) for any AutoFailover group that
                    // was just evaluated during the full pass without switching so the next 30s
                    // loop tick does not immediately fire a redundant `fast_due` pass.
                    for (gid, active_nid) in live_auto_nodes {
                        if !switched_gids.contains(&gid) {
                            fast_return_backoff_by_group
                                .insert(gid.clone(), (active_nid.clone(), done_at, 0));
                            fallback_return_backoff_by_group.insert(gid, (active_nid, done_at, 0));
                        }
                    }
                } else {
                    for gid in &fast_preaccel_gids {
                        if switched_gids.contains(gid) {
                            fast_return_backoff_by_group.remove(gid);
                        } else if let Some(active_nid) = live_auto_nodes.get(gid) {
                            let next_streak = fast_return_backoff_by_group
                                .get(gid)
                                .filter(|(prev_nid, _, _)| prev_nid == active_nid)
                                .map_or(1, |(_, _, s)| s.saturating_add(1));
                            fast_return_backoff_by_group
                                .insert(gid.clone(), (active_nid.clone(), done_at, next_streak));
                        } else {
                            fast_return_backoff_by_group.remove(gid);
                        }
                    }
                    for gid in &fast_fallback_gids {
                        if switched_gids.contains(gid) {
                            fallback_return_backoff_by_group.remove(gid);
                        } else if let Some(active_nid) = live_auto_nodes.get(gid) {
                            let next_streak = fallback_return_backoff_by_group
                                .get(gid)
                                .filter(|(prev_nid, _, _)| prev_nid == active_nid)
                                .map_or(1, |(_, _, s)| s.saturating_add(1));
                            fallback_return_backoff_by_group
                                .insert(gid.clone(), (active_nid.clone(), done_at, next_streak));
                        } else {
                            fallback_return_backoff_by_group.remove(gid);
                        }
                    }
                }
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
#[cfg(test)]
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
    select_l2_maintenance_candidates_with_preaccel_priority(
        active_groups,
        all_nodes,
        all_nodes,
        &[],
        snaps,
        None,
        health_pool,
        None,
        &HashSet::new(),
        &HashMap::new(),
        30,
        now_inst,
        now_utc,
        stale_secs,
        max_nodes,
    )
}

/// Extended variant of [`select_l2_maintenance_candidates`] that also prioritizes genuinely
/// eligible domestic pre-accelerated standbys for groups currently stuck on auto-failed-over
/// unaccelerated nodes:
/// - Only standbys passing [`is_preaccel_return_candidate_probe_eligible`] (L1-Clean, non-cooling,
///   non-dirty, non-`switch_cooldowns`, passing non-speed `hard_gates` & `dynamic_filter`) earn
///   top `return_priority_rank` so dead/unprobed nodes can never starve real primaries out of the
///   6-node per-run cap.
/// - Eligible Tier-1 pre-accelerated standbys (`runtime_instability_tier > 0`) whose hard cooldown
///   and recovery have cleared are unconditionally force-scheduled for fresh L2 probing even if a
///   `< 180s` DB record exists, eliminating the `0..180s` Tier-1 recovery deadlock.
/// - Active bare-direct fallback nodes in `preaccel_return_group_ids` use a shorter 5-minute stale
///   threshold so download collapse (`< 2.0 Mbps`) is detected and drained promptly.
#[cfg_attr(not(test), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn select_l2_maintenance_candidates_with_preaccel_priority(
    active_groups: &[(&MultiGroup, &ProxyNode, Vec<AccountGuardService>)],
    all_nodes: &[ProxyNode],
    topology_nodes: &[ProxyNode],
    all_groups: &[MultiGroup],
    snaps: &HashMap<String, ProbeSnapshot>,
    custom_snaps_by_probe_id: Option<&HashMap<String, HashMap<String, ProbeSnapshot>>>,
    health_pool: Option<&NodeHealthPool>,
    topology: Option<&CompiledRoutingTopology>,
    preaccel_return_group_ids: &HashSet<String>,
    switch_cooldowns_by_group: &HashMap<String, HashSet<String>>,
    stale_snapshot_min: u32,
    now_inst: Instant,
    now_utc: DateTime<Utc>,
    stale_secs: i64,
    max_nodes: usize,
) -> Vec<ProxyNode> {
    select_l2_maintenance_candidates_with_preaccel_priority_with_subs(
        active_groups,
        all_nodes,
        topology_nodes,
        all_groups,
        snaps,
        custom_snaps_by_probe_id,
        health_pool,
        topology,
        preaccel_return_group_ids,
        switch_cooldowns_by_group,
        stale_snapshot_min,
        now_inst,
        now_utc,
        stale_secs,
        max_nodes,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn select_l2_maintenance_candidates_with_preaccel_priority_with_subs(
    active_groups: &[(&MultiGroup, &ProxyNode, Vec<AccountGuardService>)],
    all_nodes: &[ProxyNode],
    topology_nodes: &[ProxyNode],
    all_groups: &[MultiGroup],
    snaps: &HashMap<String, ProbeSnapshot>,
    custom_snaps_by_probe_id: Option<&HashMap<String, HashMap<String, ProbeSnapshot>>>,
    health_pool: Option<&NodeHealthPool>,
    topology: Option<&CompiledRoutingTopology>,
    preaccel_return_group_ids: &HashSet<String>,
    switch_cooldowns_by_group: &HashMap<String, HashSet<String>>,
    stale_snapshot_min: u32,
    now_inst: Instant,
    now_utc: DateTime<Utc>,
    stale_secs: i64,
    max_nodes: usize,
    subs: Option<&[SubscriptionRecord]>,
) -> Vec<ProxyNode> {
    let empty_fallback_gids = HashSet::new();
    let empty_departures = HashMap::new();
    select_l2_maintenance_candidates_with_return_priorities_with_subs(
        active_groups,
        all_nodes,
        topology_nodes,
        all_groups,
        snaps,
        custom_snaps_by_probe_id,
        health_pool,
        topology,
        preaccel_return_group_ids,
        &empty_fallback_gids,
        switch_cooldowns_by_group,
        &empty_departures,
        stale_snapshot_min,
        now_inst,
        now_utc,
        stale_secs,
        max_nodes,
        subs,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn select_l2_maintenance_candidates_with_return_priorities_with_subs(
    active_groups: &[(&MultiGroup, &ProxyNode, Vec<AccountGuardService>)],
    all_nodes: &[ProxyNode],
    topology_nodes: &[ProxyNode],
    all_groups: &[MultiGroup],
    snaps: &HashMap<String, ProbeSnapshot>,
    custom_snaps_by_probe_id: Option<&HashMap<String, HashMap<String, ProbeSnapshot>>>,
    health_pool: Option<&NodeHealthPool>,
    topology: Option<&CompiledRoutingTopology>,
    preaccel_return_group_ids: &HashSet<String>,
    fallback_return_group_ids: &HashSet<String>,
    switch_cooldowns_by_group: &HashMap<String, HashSet<String>>,
    recent_departures_by_group: &HashMap<String, HashSet<String>>,
    stale_snapshot_min: u32,
    now_inst: Instant,
    now_utc: DateTime<Utc>,
    stale_secs: i64,
    max_nodes: usize,
    subs: Option<&[SubscriptionRecord]>,
) -> Vec<ProxyNode> {
    if max_nodes == 0 || active_groups.is_empty() {
        return Vec::new();
    }

    let empty_custom_snaps: HashMap<String, HashMap<String, ProbeSnapshot>> = HashMap::new();
    let custom_snaps_map = custom_snaps_by_probe_id.unwrap_or(&empty_custom_snaps);
    let empty_switch_cool: HashSet<String> = HashSet::new();
    let empty_departures: HashSet<String> = HashSet::new();
    let topo_node_by_id: HashMap<&str, &ProxyNode> = topology_nodes
        .iter()
        .map(|n| (n.id.as_str(), n))
        .collect();
    let node_by_id: HashMap<&str, &ProxyNode> = all_nodes
        .iter()
        .filter(|n| n.enabled)
        .map(|n| (n.id.as_str(), n))
        .collect();

    // Order-independent global active set: a node actively serving ANY group is never filtered out
    // by standby-only cooldowns or dirty checks when evaluated across sibling groups.
    let global_active_ids: HashSet<&str> = active_groups
        .iter()
        .map(|(_, active_node, _)| active_node.id.as_str())
        .collect();

    // Evaluate each `(group_id, node_id)` pair strictly against that group's own snapshot map
    // (`primary_probe_id`), `required_services`, switch cooldowns, and return eligibility, then
    // union-deduplicate by keeping the minimum (highest-priority) rank key per node ID (#15).
    // Because `min` is commutative and associative, the final candidate set and order are 100%
    // invariant to `active_groups` enumeration order.
    let mut best_rank_by_node_id: HashMap<String, (u8, u8, u8, i64)> = HashMap::new();
    let mut merge_candidate = |node_id: &str, key: (u8, u8, u8, i64)| {
        best_rank_by_node_id
            .entry(node_id.to_string())
            .and_modify(|cur| {
                if key < *cur {
                    *cur = key;
                }
            })
            .or_insert(key);
    };

    for (group, active_node, req_svcs) in active_groups {
        let group_snaps = snaps_for_group(group, snaps, custom_snaps_map);
        let group_switch_cool = switch_cooldowns_by_group
            .get(&group.id)
            .unwrap_or(&empty_switch_cool);
        let group_recent_departures = recent_departures_by_group
            .get(&group.id)
            .unwrap_or(&empty_departures);
        let cheap_first_group = is_cheap_multiplier_priority_formula(&group.formula_expr)
            && active_node.multiplier.is_finite()
            && active_node.multiplier > 0.0;
        let preaccel_return_group =
            !cheap_first_group && preaccel_return_group_ids.contains(&group.id);
        let fallback_return_group = fallback_return_group_ids.contains(&group.id);
        let return_gate_filter = if preaccel_return_group || fallback_return_group {
            Some(compute_preaccel_return_non_speed_gate_filter(
                group,
                all_nodes,
                group_snaps,
                health_pool,
                now_inst,
                subs,
                Some(topology_nodes),
                now_utc,
            ))
        } else {
            None
        };

        // 1. Evaluate this group's active exit node against THIS group's snapshot & stale policy.
        if node_by_id.contains_key(active_node.id.as_str()) {
            let active_snap = group_snaps
                .get(&active_node.id)
                .or_else(|| snaps.get(&active_node.id));
            let oldest_l2 = oldest_l2_speed_tested_at(active_snap);
            let eff_stale_secs = if preaccel_return_group {
                stale_secs.min(POOL_MAINT_PREACCEL_ACTIVE_RECHECK_SECS)
            } else {
                stale_secs
            };
            let needs_probe = match oldest_l2 {
                None => true,
                Some(ts) => now_utc.signed_duration_since(ts).num_seconds() >= eff_stale_secs,
            };
            if needs_probe {
                let missing_rank = if oldest_l2.is_none() { 0u8 } else { 1u8 };
                let oldest_ts = oldest_l2.map(|t| t.timestamp()).unwrap_or(i64::MIN);
                merge_candidate(&active_node.id, (0u8, 1u8, missing_rank, oldest_ts));
            }
        }

        // 2. Evaluate each enabled standby member strictly within `(group, node)` scope.
        for node in all_nodes {
            if !node.enabled || node.id == active_node.id {
                continue;
            }
            if !commands::is_valid_group_member(group, &node.id, all_nodes) {
                continue;
            }
            let is_preaccel_eligible = preaccel_return_group
                && topology.is_some_and(|topo| {
                    return_gate_filter.as_ref().is_some_and(|gate_filter| {
                        is_preaccel_return_candidate_probe_eligible(
                            group,
                            &active_node.id,
                            node,
                            all_nodes,
                            &topo_node_by_id,
                            topo,
                            all_groups,
                            group_snaps,
                            health_pool,
                            gate_filter,
                            req_svcs,
                            stale_snapshot_min,
                            group_switch_cool,
                            now_inst,
                            now_utc,
                        )
                    })
                });
            let is_fallback_return_eligible = fallback_return_group
                && return_gate_filter.as_ref().is_some_and(|gate_filter| {
                    is_fallback_return_candidate_probe_eligible(
                        group,
                        &active_node.id,
                        node,
                        all_nodes,
                        group_snaps,
                        health_pool,
                        gate_filter,
                        req_svcs,
                        stale_snapshot_min,
                        group_switch_cool,
                        group_recent_departures,
                        now_inst,
                        now_utc,
                    )
                });
            let is_expedited_return_eligible = is_preaccel_eligible || is_fallback_return_eligible;
            if !is_expedited_return_eligible
                && let Some(ref filter) = group.dynamic_filter
                && !evaluate_dynamic_filter_for_probe(
                    node,
                    group_snaps.get(&node.id),
                    filter,
                    group.primary_probe_id.as_deref(),
                )
                .unwrap_or(false)
            {
                continue;
            }

            let is_global_active = global_active_ids.contains(node.id.as_str());
            let csnap = group_snaps
                .get(&node.id)
                .or_else(|| snaps.get(&node.id));
            if !is_global_active {
                if group_switch_cool.contains(&node.id) {
                    continue;
                }
                if let Some(s) = csnap {
                    let risk_free = evaluate_fresh_snapshot_risk(s, req_svcs).is_none();
                    let not_chronic_repeater = !req_svcs.contains(&AccountGuardService::GoogleClean)
                        || s.recent_google_dirty_count < 3;
                    if !risk_free || !not_chronic_repeater {
                        continue;
                    }
                }
                if health_pool
                    .and_then(|pool| pool.get(&node.id))
                    .is_some_and(|h| {
                        h.is_in_cooldown(now_inst) || h.is_in_l1_stall_cooldown(now_inst)
                    })
                {
                    continue;
                }
            }

            let is_cheap_return_priority = cheap_first_group
                && !group_switch_cool.contains(&node.id)
                && !is_candidate_disallowed_fallback_for_primary_active(
                    group,
                    &active_node.id,
                    &node.id,
                )
                && node.multiplier.is_finite()
                && node.multiplier >= 0.0
                && node.multiplier + POOL_MAINT_CHEAP_MULTIPLIER_EPS < active_node.multiplier;
            let is_return_priority = is_cheap_return_priority || is_expedited_return_eligible;
            let oldest_l2 = oldest_l2_speed_tested_at(csnap);
            let l2_failed_needs_fresh = is_expedited_return_eligible
                && csnap.is_some_and(|s| {
                    oldest_l2.is_some()
                        && (!s.ok
                            || s.per_probe_ok.get("builtin_upload") == Some(&false)
                            || s.per_probe_ok.get("builtin_download") == Some(&false))
                });
            let force_unconditional = is_expedited_return_eligible
                && (health_pool.is_some_and(|p| p.runtime_instability_tier(&node.id, now_inst) > 0)
                    || l2_failed_needs_fresh);
            let eff_stale_secs = if is_global_active && preaccel_return_group {
                stale_secs.min(POOL_MAINT_PREACCEL_ACTIVE_RECHECK_SECS)
            } else if !is_global_active && is_expedited_return_eligible {
                stale_secs.min(POOL_MAINT_FALLBACK_RETURN_INTERVAL_SECS as i64)
            } else {
                stale_secs
            };
            let needs_probe = if !is_global_active && force_unconditional {
                true
            } else {
                match oldest_l2 {
                    None => true,
                    Some(ts) => now_utc.signed_duration_since(ts).num_seconds() >= eff_stale_secs,
                }
            };
            if !needs_probe {
                continue;
            }

            let active_rank = if is_global_active { 0u8 } else { 1u8 };
            let return_priority_rank = if !is_global_active && is_return_priority {
                0u8
            } else {
                1u8
            };
            let missing_rank = if !is_global_active && is_expedited_return_eligible {
                if oldest_l2.is_some() || force_unconditional {
                    0u8
                } else {
                    1u8
                }
            } else if oldest_l2.is_none() {
                0u8
            } else {
                1u8
            };
            let oldest_ts = oldest_l2.map(|t| t.timestamp()).unwrap_or(i64::MIN);
            merge_candidate(
                &node.id,
                (active_rank, return_priority_rank, missing_rank, oldest_ts),
            );
        }
    }

    let mut scored: Vec<(u8, u8, u8, i64, String, ProxyNode)> = best_rank_by_node_id
        .into_iter()
        .filter_map(|(nid, (a, r, m, ts))| {
            node_by_id
                .get(nid.as_str())
                .map(|node| (a, r, m, ts, nid, (*node).clone()))
        })
        .collect();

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
    /// True only after a slow/failed active upload sample was re-verified on a second upload check.
    pub confirmed_slow: bool,
    /// True only after a slow/failed active download sample (`< 2.0 Mbps` or failure) was
    /// re-verified on a second download check.
    pub confirmed_slow_down: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SlowSwitchDirection {
    Upload,
    Download,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct SlowSwitchDecision {
    pub from_node_id: String,
    pub from_node_name: String,
    pub to_node_id: String,
    pub to_node_name: String,
    pub slow_direction: SlowSwitchDirection,
    pub active_up_mbps: Option<f64>,
    pub backup_up_mbps: f64,
    pub active_down_mbps: Option<f64>,
    pub backup_down_mbps: Option<f64>,
}

/// Decide whether a healthy (non-`CircuitOpen`) `StickyBest` / `ConditionalPool` group whose
/// explicitly active node was double-confirmed severely throttled in EITHER direction:
/// - Upload (`confirmed_slow == true`, `< 2.5 Mbps` or sustained failure) -> standby `>= 10 Mbps`
///   and `>= 3x` upload with `down_ok == true`, OR
/// - Download (`confirmed_slow_down == true`, `< 2.0 Mbps` or sustained failure) -> standby
///   `>= 10 Mbps` and `>= 3x` download with healthy companion upload (`>= 5.0 Mbps`),
/// should migrate to a Tier-0 freshly-verified clean standby passing all `hard_gates` and
/// stability/transport invariants.
#[cfg_attr(not(test), allow(dead_code))]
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
    decide_slow_active_smooth_switch_with_subs(
        group,
        active_node,
        all_nodes,
        snaps,
        fresh_samples,
        health_pool,
        required_services,
        stale_snapshot_min,
        switch_cooldowns,
        now_inst,
        now_utc,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn decide_slow_active_smooth_switch_with_subs(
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
    subs: Option<&[SubscriptionRecord]>,
    full_nodes: Option<&[ProxyNode]>,
) -> Option<SlowSwitchDecision> {
    decide_slow_active_smooth_switch_with_subs_and_groups_and_origin(
        group,
        active_node,
        all_nodes,
        snaps,
        fresh_samples,
        health_pool,
        required_services,
        stale_snapshot_min,
        switch_cooldowns,
        now_inst,
        now_utc,
        subs,
        full_nodes,
        None,
        true,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn decide_slow_active_smooth_switch_with_subs_and_groups_and_origin(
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
    subs: Option<&[SubscriptionRecord]>,
    full_nodes: Option<&[ProxyNode]>,
    all_groups: Option<&[MultiGroup]>,
    active_is_auto_failover: bool,
    blocked_or_failed_ids: Option<&HashSet<String>>,
) -> Option<SlowSwitchDecision> {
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
    if is_group_active_manual_fallback(group, &active_node.id, active_is_auto_failover) {
        return None;
    }
    let active_sample = fresh_samples.get(&active_node.id)?;
    let active_up = active_sample
        .up_mbps
        .filter(|v| v.is_finite() && *v > 0.0);
    let active_down = active_sample
        .down_mbps
        .filter(|v| v.is_finite() && *v > 0.0);
    let active_up_slow = active_sample.confirmed_slow
        && (!active_sample.ok || active_up.is_none_or(|v| v < POOL_MAINT_SUSTAINED_SLOW_UP_MBPS));
    let active_down_slow = active_sample.confirmed_slow_down
        && (!active_sample.down_ok
            || active_down.is_none_or(|v| v < POOL_MAINT_SUSTAINED_SLOW_DOWN_MBPS));
    let mut directions_to_try: Vec<SlowSwitchDirection> = Vec::with_capacity(2);
    if active_up_slow {
        directions_to_try.push(SlowSwitchDirection::Upload);
    }
    if active_down_slow {
        directions_to_try.push(SlowSwitchDirection::Download);
    }
    if directions_to_try.is_empty() {
        return None;
    }

    let min_backup_up = match active_up {
        Some(v) if v > 0.0 => {
            (v * POOL_MAINT_FAST_BACKUP_MIN_RATIO).max(POOL_MAINT_FAST_BACKUP_MIN_UP_MBPS)
        }
        _ => POOL_MAINT_FAST_BACKUP_MIN_UP_MBPS,
    };
    let min_backup_down = match active_down {
        Some(v) if v > 0.0 => {
            (v * POOL_MAINT_FAST_BACKUP_MIN_RATIO).max(POOL_MAINT_FAST_BACKUP_MIN_DOWN_MBPS)
        }
        _ => POOL_MAINT_FAST_BACKUP_MIN_DOWN_MBPS,
    };

    // Enforce group hard_gates and dynamic_filter when configured so smooth slow-speed switches
    // never violate latency, download, region, or custom formula filters.
    let gate_passed_ids: Option<HashSet<String>> =
        if group.hard_gates.is_empty() && group.dynamic_filter.is_none() {
            None
        } else {
            let eval = evaluate_group_candidates_with_runtime_and_subs_and_groups(
                group,
                all_nodes,
                snaps,
                health_pool,
                now_inst,
                subs,
                full_nodes,
                all_groups,
                now_utc,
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

    let chain_resilience = all_groups.map(|groups| {
        ChainFrontResilienceIndex::build(full_nodes.unwrap_or(all_nodes), groups, subs, now_utc)
    });
    let active_is_udp_only = active_node.is_udp_only_transport();

    for slow_direction in directions_to_try {
        // `(is_fallback, is_single_front_demoted, primary_rate, cand_up, cand_down, lat_ms, node)`:
        // when active is primary, fallback seats are completely skipped; when active is already an
        // auto-failed-over fallback seat, healthy primaries strictly precede fallback peers, and
        // multi-front pooled chains compete on equal footing with single-hop nodes.
        let mut best: Option<(bool, bool, f64, f64, Option<f64>, f64, &ProxyNode)> = None;

        for cnode in all_nodes {
            if !cnode.enabled
                || cnode.id == active_node.id
                || switch_cooldowns.contains(&cnode.id)
                || blocked_or_failed_ids.is_some_and(|s| s.contains(&cnode.id))
            {
                continue;
            }
            if is_candidate_disallowed_fallback_for_primary_active(
                group,
                &active_node.id,
                &cnode.id,
            ) {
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
            if commands::google_purity_tier(csnap) != 0
                || csnap.is_some_and(ProbeSnapshot::is_gemini_web_sorry_captcha_only)
            {
                continue;
            }
            if !matches!(
                evaluate_pre_switch_fresh_snapshot(
                    csnap,
                    required_services,
                    stale_snapshot_min,
                    now_utc
                ),
                Some(PreSwitchVerifyOutcome::Clean)
            ) {
                continue;
            }

            // Pull upload/download rates from this round's sample, OR a fresh (< 30m) valid DB snapshot.
            let (cand_up, cand_down, cand_lat) = if let Some(sample) = fresh_samples.get(&cnode.id)
            {
                if !sample.ok || !sample.down_ok {
                    continue;
                }
                let up = sample.up_mbps.filter(|v| v.is_finite() && *v > 0.0);
                let down = sample.down_mbps.filter(|v| v.is_finite() && *v > 0.0);
                match slow_direction {
                    SlowSwitchDirection::Upload => {
                        let Some(u) = up.filter(|&v| v >= min_backup_up) else {
                            continue;
                        };
                        let Some(d) = down
                            .filter(|&v| v >= POOL_MAINT_FAST_BACKUP_COMPANION_MIN_DOWN_MBPS)
                        else {
                            continue;
                        };
                        (u, Some(d), sample.latency_ms)
                    }
                    SlowSwitchDirection::Download => {
                        let Some(u) =
                            up.filter(|&v| v >= POOL_MAINT_FAST_BACKUP_COMPANION_MIN_UP_MBPS)
                        else {
                            continue;
                        };
                        let Some(d) = down.filter(|&v| v >= min_backup_down) else {
                            continue;
                        };
                        (u, Some(d), sample.latency_ms)
                    }
                }
            } else {
                let Some(snap) = csnap else {
                    continue;
                };
                let Some(oldest_l2) = oldest_l2_speed_tested_at(Some(snap)) else {
                    continue;
                };
                if now_utc.signed_duration_since(oldest_l2).num_seconds()
                    >= POOL_MAINT_STALE_SPEED_SECS
                {
                    continue;
                }
                let up = snap.up_mbps.filter(|v| v.is_finite() && *v > 0.0);
                let down = snap.down_mbps.filter(|v| v.is_finite() && *v > 0.0);
                match slow_direction {
                    SlowSwitchDirection::Upload => {
                        if snap.per_probe_ok.get("builtin_upload") != Some(&true)
                            || snap.per_probe_ok.get("builtin_download") != Some(&true)
                        {
                            continue;
                        }
                        let Some(d) =
                            down.filter(|&v| v >= POOL_MAINT_FAST_BACKUP_COMPANION_MIN_DOWN_MBPS)
                        else {
                            continue;
                        };
                        let Some(u) = up.filter(|&v| v >= min_backup_up) else {
                            continue;
                        };
                        (u, Some(d), snap.latency_ms)
                    }
                    SlowSwitchDirection::Download => {
                        if snap.per_probe_ok.get("builtin_upload") != Some(&true)
                            || snap.per_probe_ok.get("builtin_download") != Some(&true)
                        {
                            continue;
                        }
                        let Some(u) =
                            up.filter(|&v| v >= POOL_MAINT_FAST_BACKUP_COMPANION_MIN_UP_MBPS)
                        else {
                            continue;
                        };
                        let Some(d) = down.filter(|&v| v >= min_backup_down) else {
                            continue;
                        };
                        (u, Some(d), snap.latency_ms)
                    }
                }
            };

            let lat = cand_lat
                .or_else(|| csnap.and_then(|s| s.latency_ms))
                .filter(|v| v.is_finite() && *v > 0.0)
                .unwrap_or(9999.0);
            let primary_rate = match slow_direction {
                SlowSwitchDirection::Upload => cand_up,
                SlowSwitchDirection::Download => cand_down.unwrap_or(0.0),
            };
            let is_fallback = group.is_fallback_member(&cnode.id);
            let is_single_front_demoted = chain_resilience.as_ref().map_or_else(
                || cnode.has_effective_chain_dialer(),
                |idx| idx.is_single_front_demoted(cnode),
            );
            let replace = match best {
                None => true,
                Some((b_fb, b_demoted, best_primary, best_up, _, best_lat, _)) => {
                    (!is_fallback && b_fb)
                        || (is_fallback == b_fb
                            && ((!is_single_front_demoted && b_demoted)
                                || (is_single_front_demoted == b_demoted
                                    && (primary_rate > best_primary + 0.05
                                        || ((primary_rate - best_primary).abs() <= 0.05
                                            && (cand_up > best_up + 0.05
                                                || ((cand_up - best_up).abs() <= 0.05
                                                    && lat < best_lat)))))))
                }
            };
            if replace {
                best = Some((
                    is_fallback,
                    is_single_front_demoted,
                    primary_rate,
                    cand_up,
                    cand_down,
                    lat,
                    cnode,
                ));
            }
        }

        if let Some((_, _, _, backup_up_mbps, backup_down_mbps, _, best_node)) = best {
            return Some(SlowSwitchDecision {
                from_node_id: active_node.id.clone(),
                from_node_name: active_node.name.clone(),
                to_node_id: best_node.id.clone(),
                to_node_name: best_node.name.clone(),
                slow_direction,
                active_up_mbps: active_up,
                backup_up_mbps,
                active_down_mbps: active_down,
                backup_down_mbps,
            });
        }
    }

    None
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
#[cfg_attr(not(test), allow(dead_code))]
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
    decide_cheaper_multiplier_smooth_switch_with_subs(
        group,
        active_node,
        all_nodes,
        snaps,
        fresh_samples,
        health_pool,
        required_services,
        stale_snapshot_min,
        switch_cooldowns,
        now_inst,
        now_utc,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn decide_cheaper_multiplier_smooth_switch_with_subs(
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
    subs: Option<&[SubscriptionRecord]>,
    full_nodes: Option<&[ProxyNode]>,
) -> Option<CheapReturnDecision> {
    decide_cheaper_multiplier_smooth_switch_with_subs_and_groups_and_origin(
        group,
        active_node,
        all_nodes,
        snaps,
        fresh_samples,
        health_pool,
        required_services,
        stale_snapshot_min,
        switch_cooldowns,
        now_inst,
        now_utc,
        subs,
        full_nodes,
        None,
        true,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn decide_cheaper_multiplier_smooth_switch_with_subs_and_groups_and_origin(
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
    subs: Option<&[SubscriptionRecord]>,
    full_nodes: Option<&[ProxyNode]>,
    all_groups: Option<&[MultiGroup]>,
    active_is_auto_failover: bool,
    blocked_or_failed_ids: Option<&HashSet<String>>,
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
    if is_group_active_manual_fallback(group, &active_node.id, active_is_auto_failover) {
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
            let eval = evaluate_group_candidates_with_runtime_and_subs_and_groups(
                group,
                all_nodes,
                snaps,
                health_pool,
                now_inst,
                subs,
                full_nodes,
                all_groups,
                now_utc,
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

    let chain_resilience = all_groups.map(|groups| {
        ChainFrontResilienceIndex::build(full_nodes.unwrap_or(all_nodes), groups, subs, now_utc)
    });
    let active_is_udp_only = active_node.is_udp_only_transport();
    // `(is_fallback, is_single_front_demoted, multiplier, cand_up, lat_ms, node)`:
    // never demote a primary active onto a fallback seat; multi-front pooled chains compete equally.
    let mut best: Option<(bool, bool, f64, f64, f64, &ProxyNode)> = None;

    for cnode in all_nodes {
        if !cnode.enabled
            || cnode.id == active_node.id
            || switch_cooldowns.contains(&cnode.id)
            || blocked_or_failed_ids.is_some_and(|s| s.contains(&cnode.id))
        {
            continue;
        }
        if is_candidate_disallowed_fallback_for_primary_active(
            group,
            &active_node.id,
            &cnode.id,
        ) {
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
                || h.ewma_latency_ms.is_some_and(|ewma| {
                    ewma.is_finite() && ewma >= crate::watchdog::WATCHDOG_CHRONIC_EWMA_DELAY_MS
                })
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
        if commands::google_purity_tier(csnap) != 0
            || csnap.is_some_and(ProbeSnapshot::is_gemini_web_sorry_captcha_only)
        {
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
        let is_fallback = group.is_fallback_member(&cnode.id);
        let is_single_front_demoted = chain_resilience.as_ref().map_or_else(
            || cnode.has_effective_chain_dialer(),
            |idx| idx.is_single_front_demoted(cnode),
        );
        let replace = match best {
            None => true,
            Some((b_fb, b_demoted, best_mult, best_up, best_lat, _)) => {
                (!is_fallback && b_fb)
                    || (is_fallback == b_fb
                        && ((!is_single_front_demoted && b_demoted)
                            || (is_single_front_demoted == b_demoted
                                && (cnode.multiplier + POOL_MAINT_CHEAP_MULTIPLIER_EPS < best_mult
                                    || ((cnode.multiplier - best_mult).abs()
                                        <= POOL_MAINT_CHEAP_MULTIPLIER_EPS
                                        && (cand_up > best_up + 0.05
                                            || ((cand_up - best_up).abs() <= 0.05
                                                && lat < best_lat)))))))
            }
        };
        if replace {
            best = Some((
                is_fallback,
                is_single_front_demoted,
                cnode.multiplier,
                cand_up,
                lat,
                cnode,
            ));
        }
    }

    let (_, _, to_multiplier, to_up_mbps, _, best_node) = best?;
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
pub(crate) struct PreAccelReturnDecision {
    pub from_node_id: String,
    pub from_node_name: String,
    pub to_node_id: String,
    pub to_node_name: String,
    pub to_up_mbps: f64,
    pub to_down_mbps: f64,
    pub recovered_from_recent_storm: bool,
}

/// Pure decision function for experience-first (non-`cheap_first`) `StickyBest` / `ConditionalPool`
/// groups that were automatically failed over onto an unaccelerated bare-direct fallback node
/// (e.g. an `entry_direct_verified` `[A]` backup) while domestic pre-acceleration is live & healthy:
/// gracefully migrates new traffic (`close_old_override = Some(false)`) back onto the highest-ranked
/// recovered Tier-0 (or freshly verified bidirectional-fast Tier-1) domestic pre-accelerated
/// standby that passes all `hard_gates`, `dynamic_filter`, purity, cooldown, and throughput guards.
///
/// Strictly refuses to switch when:
/// - domestic pre-acceleration is disabled, empty, or degraded to `DIRECT`;
/// - `active_is_auto_failover == false` (user intentionally pinned the bare-direct node);
/// - the group is `CircuitOpen` or uses a `cheap_first` data-saver formula;
/// - the active node already uses domestic pre-acceleration or has `preaccel_override == Some(false)`.
#[cfg_attr(not(test), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn decide_preaccel_return_smooth_switch(
    group: &MultiGroup,
    active_node: &ProxyNode,
    all_nodes: &[ProxyNode],
    topology_nodes: &[ProxyNode],
    all_groups: &[MultiGroup],
    snaps: &HashMap<String, ProbeSnapshot>,
    fresh_samples: &HashMap<String, SustainedUploadSample>,
    health_pool: Option<&NodeHealthPool>,
    topology: &CompiledRoutingTopology,
    preaccel_live_healthy: bool,
    active_is_auto_failover: bool,
    required_services: &[AccountGuardService],
    stale_snapshot_min: u32,
    switch_cooldowns: &HashSet<String>,
    now_inst: Instant,
    now_utc: DateTime<Utc>,
) -> Option<PreAccelReturnDecision> {
    decide_preaccel_return_smooth_switch_with_subs(
        group,
        active_node,
        all_nodes,
        topology_nodes,
        all_groups,
        snaps,
        fresh_samples,
        health_pool,
        topology,
        preaccel_live_healthy,
        active_is_auto_failover,
        required_services,
        stale_snapshot_min,
        switch_cooldowns,
        now_inst,
        now_utc,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn decide_preaccel_return_smooth_switch_with_subs(
    group: &MultiGroup,
    active_node: &ProxyNode,
    all_nodes: &[ProxyNode],
    topology_nodes: &[ProxyNode],
    all_groups: &[MultiGroup],
    snaps: &HashMap<String, ProbeSnapshot>,
    fresh_samples: &HashMap<String, SustainedUploadSample>,
    health_pool: Option<&NodeHealthPool>,
    topology: &CompiledRoutingTopology,
    preaccel_live_healthy: bool,
    active_is_auto_failover: bool,
    required_services: &[AccountGuardService],
    stale_snapshot_min: u32,
    switch_cooldowns: &HashSet<String>,
    now_inst: Instant,
    now_utc: DateTime<Utc>,
    subs: Option<&[SubscriptionRecord]>,
) -> Option<PreAccelReturnDecision> {
    decide_preaccel_return_smooth_switch_with_subs_and_blocked(
        group,
        active_node,
        all_nodes,
        topology_nodes,
        all_groups,
        snaps,
        fresh_samples,
        health_pool,
        topology,
        preaccel_live_healthy,
        active_is_auto_failover,
        required_services,
        stale_snapshot_min,
        switch_cooldowns,
        now_inst,
        now_utc,
        subs,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn decide_preaccel_return_smooth_switch_with_subs_and_blocked(
    group: &MultiGroup,
    active_node: &ProxyNode,
    all_nodes: &[ProxyNode],
    topology_nodes: &[ProxyNode],
    all_groups: &[MultiGroup],
    snaps: &HashMap<String, ProbeSnapshot>,
    fresh_samples: &HashMap<String, SustainedUploadSample>,
    health_pool: Option<&NodeHealthPool>,
    topology: &CompiledRoutingTopology,
    preaccel_live_healthy: bool,
    active_is_auto_failover: bool,
    required_services: &[AccountGuardService],
    stale_snapshot_min: u32,
    switch_cooldowns: &HashSet<String>,
    now_inst: Instant,
    now_utc: DateTime<Utc>,
    subs: Option<&[SubscriptionRecord]>,
    blocked_or_failed_ids: Option<&HashSet<String>>,
) -> Option<PreAccelReturnDecision> {
    if !preaccel_live_healthy || !active_is_auto_failover {
        return None;
    }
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
    if is_group_active_manual_fallback(group, &active_node.id, active_is_auto_failover) {
        return None;
    }
    if is_cheap_multiplier_priority_formula(&group.formula_expr) {
        return None;
    }

    let topo_node_by_id: HashMap<&str, &ProxyNode> = topology_nodes
        .iter()
        .map(|n| (n.id.as_str(), n))
        .collect();
    if !is_unaccelerated_fallback_active(
        active_node,
        &topo_node_by_id,
        topology,
        all_groups,
        preaccel_live_healthy,
    ) {
        return None;
    }

    let eval_res = evaluate_group_candidates_with_runtime_and_subs_and_groups(
        group,
        all_nodes,
        snaps,
        health_pool,
        now_inst,
        subs,
        Some(topology_nodes),
        Some(all_groups),
        now_utc,
    );
    let (gate_passed_ids, eval_scores): (Option<HashSet<String>>, HashMap<String, f64>) =
        match eval_res {
            Ok(eval) => {
                let mut allowed = HashSet::new();
                let mut scores = HashMap::new();
                for c in eval
                    .healthy_candidates
                    .into_iter()
                    .chain(eval.gate_passed.into_iter())
                {
                    if c.ok && c.passed_hard_gates {
                        allowed.insert(c.node_id.clone());
                    }
                    if c.score.is_finite() {
                        scores.entry(c.node_id).or_insert(c.score);
                    }
                }
                let gate_set = if group.hard_gates.is_empty() && group.dynamic_filter.is_none() {
                    None
                } else {
                    Some(allowed)
                };
                (gate_set, scores)
            }
            Err(_) => {
                if !group.hard_gates.is_empty() || group.dynamic_filter.is_some() {
                    return None;
                }
                (None, HashMap::new())
            }
        };

    let chain_resilience =
        ChainFrontResilienceIndex::build(topology_nodes, all_groups, subs, now_utc);
    // `(is_fallback, tier, is_single_front_demoted, score, up_mbps, down_mbps, lat_ms, node)`
    let mut best: Option<(bool, u8, bool, f64, f64, f64, f64, &ProxyNode)> = None;

    for cnode in all_nodes {
        if !cnode.enabled
            || cnode.id == active_node.id
            || switch_cooldowns.contains(&cnode.id)
            || blocked_or_failed_ids.is_some_and(|s| s.contains(&cnode.id))
        {
            continue;
        }
        if is_candidate_disallowed_fallback_for_primary_active(
            group,
            &active_node.id,
            &cnode.id,
        ) {
            continue;
        }
        if cnode.is_udp_only_transport() {
            continue;
        }
        if !commands::is_valid_group_member(group, &cnode.id, all_nodes) {
            continue;
        }
        if !node_uses_domestic_preaccel(cnode, &topo_node_by_id, topology, all_groups) {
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
                || h.ewma_latency_ms.is_some_and(|ewma| {
                    ewma.is_finite() && ewma >= crate::watchdog::WATCHDOG_CHRONIC_EWMA_DELAY_MS
                })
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
        if node_instability_tier(csnap) > 0 {
            continue;
        }
        if commands::google_purity_tier(csnap) != 0
            || csnap.is_some_and(ProbeSnapshot::is_gemini_web_sorry_captcha_only)
        {
            continue;
        }
        if !matches!(
            evaluate_pre_switch_fresh_snapshot(csnap, required_services, stale_snapshot_min, now_utc),
            Some(PreSwitchVerifyOutcome::Clean)
        ) {
            continue;
        }

        let rt_instability =
            health_pool.map_or(0, |p| p.runtime_instability_tier(&cnode.id, now_inst));
        let (tier, cand_up, cand_down, cand_lat) = if rt_instability > 0 {
            // Tier-1 recovery: node had a storm within 2h (hard cooldown & recovery already clear)
            // -> strictly require a freshly measured bidirectional fast sample (`>= 8 / 8 Mbps`).
            let Some(sample) = fresh_samples.get(&cnode.id) else {
                continue;
            };
            if !sample.ok || !sample.down_ok {
                continue;
            }
            let Some(up) = sample
                .up_mbps
                .filter(|v| v.is_finite() && *v >= POOL_MAINT_PREACCEL_RECOVERY_MIN_UP_MBPS)
            else {
                continue;
            };
            let Some(down) = sample
                .down_mbps
                .filter(|v| v.is_finite() && *v >= POOL_MAINT_PREACCEL_RECOVERY_MIN_DOWN_MBPS)
            else {
                continue;
            };
            (1u8, up, down, sample.latency_ms)
        } else if let Some(sample) = fresh_samples.get(&cnode.id) {
            // Fresh sample present: never let stale DB numbers whitewash a fresh slow/failed check.
            if !sample.ok || !sample.down_ok {
                continue;
            }
            let Some(up) = sample
                .up_mbps
                .filter(|v| v.is_finite() && *v >= POOL_MAINT_PREACCEL_RETURN_MIN_UP_MBPS)
            else {
                continue;
            };
            let Some(down) = sample
                .down_mbps
                .filter(|v| v.is_finite() && *v >= POOL_MAINT_PREACCEL_RETURN_MIN_DOWN_MBPS)
            else {
                continue;
            };
            (0u8, up, down, sample.latency_ms)
        } else {
            // Strictly align DB fallback freshness with the 3-minute L2 probe threshold so a
            // 25-minute-old pre-outage DB snapshot excluded by the 6-node per-run cap can NEVER
            // bypass fresh verification and whitewash a broken primary.
            let Some(snap) = csnap else {
                continue;
            };
            let Some(oldest_l2) = oldest_l2_speed_tested_at(Some(snap)) else {
                continue;
            };
            if now_utc.signed_duration_since(oldest_l2).num_seconds()
                >= POOL_MAINT_PREACCEL_RETURN_INTERVAL_SECS as i64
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
                .filter(|v| v.is_finite() && *v >= POOL_MAINT_PREACCEL_RETURN_MIN_UP_MBPS)
            else {
                continue;
            };
            let Some(down) = snap
                .down_mbps
                .filter(|v| v.is_finite() && *v >= POOL_MAINT_PREACCEL_RETURN_MIN_DOWN_MBPS)
            else {
                continue;
            };
            (0u8, up, down, snap.latency_ms)
        };

        let score = eval_scores
            .get(&cnode.id)
            .copied()
            .filter(|v| v.is_finite())
            .unwrap_or(f64::NEG_INFINITY);
        let lat = cand_lat
            .or_else(|| csnap.and_then(|s| s.latency_ms))
            .filter(|v| v.is_finite() && *v > 0.0)
            .unwrap_or(9999.0);
        let is_fallback = group.is_fallback_member(&cnode.id);
        let is_single_front_demoted = chain_resilience.is_single_front_demoted(cnode);
        let replace = match best {
            None => true,
            Some((b_fb, b_tier, b_demoted, b_score, b_up, b_down, b_lat, _)) => {
                let score_better = (score.is_finite() && !b_score.is_finite())
                    || (score.is_finite() && b_score.is_finite() && score > b_score + 1e-3);
                let score_tied = (score == b_score)
                    || (score.is_finite()
                        && b_score.is_finite()
                        && (score - b_score).abs() <= 1e-3);
                (!is_fallback && b_fb)
                    || (is_fallback == b_fb
                        && (tier < b_tier
                            || (tier == b_tier
                                && ((!is_single_front_demoted && b_demoted)
                                    || (is_single_front_demoted == b_demoted
                                        && (score_better
                                            || (score_tied
                                                && (cand_up > b_up + 0.05
                                                    || ((cand_up - b_up).abs() <= 0.05
                                                        && (cand_down > b_down + 0.05
                                                            || ((cand_down - b_down).abs() <= 0.05
                                                                && lat < b_lat)))))))))))
            }
        };
        if replace {
            best = Some((
                is_fallback,
                tier,
                is_single_front_demoted,
                score,
                cand_up,
                cand_down,
                lat,
                cnode,
            ));
        }
    }

    let (_, tier, _, best_score, to_up_mbps, to_down_mbps, _, best_node) = best?;
    // Guard against bouncing back onto a chronically degraded `[G]` node when the currently active
    // fallback `[A]` node already beats it by the group's hysteresis margin.
    if let Some(&active_score) = eval_scores.get(&active_node.id)
        && active_score.is_finite()
        && best_score.is_finite()
        && catcloud_core::strategy::arbiter::exceeds_hysteresis(
            active_score,
            best_score,
            group.hysteresis_pct,
        )
    {
        return None;
    }
    Some(PreAccelReturnDecision {
        from_node_id: active_node.id.clone(),
        from_node_name: active_node.name.clone(),
        to_node_id: best_node.id.clone(),
        to_node_name: best_node.name.clone(),
        to_up_mbps,
        to_down_mbps,
        recovered_from_recent_storm: tier > 0,
    })
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct FallbackMemberReturnDecision {
    pub from_node_id: String,
    pub from_node_name: String,
    pub to_node_id: String,
    pub to_node_name: String,
    pub to_up_mbps: f64,
    pub to_down_mbps: f64,
    pub recovered_from_recent_storm: bool,
    pub target_web_captcha_only: bool,
}

/// Pure decision function for automatic graceful return from an in-group fallback seat
/// (`fallback_member_node_ids`) back to a recovered primary seat (`!is_fallback_member`):
/// - Runs strictly when `active_is_auto_failover == true`, `group.is_active_in_fallback_mode()`,
///   `group.state != CircuitOpen`, and `group.mode` is `StickyBest | ConditionalPool`.
/// - Completely independent of domestic pre-acceleration state and cheap-first billing formulas.
/// - Respects cooldowns, 10-minute `recent_failover_departures`, and `blocked_or_failed_ids`
///   (nodes whose dirty/preempted L2 samples were aborted this round can never whitewash via old DB).
/// - Clean residential primaries that only hit web `/sorry/index` CAPTCHA are permitted to pull
///   traffic back off an emergency out-of-region fallback seat, while strictly ranking behind
///   zero-CAPTCHA clean primaries when both are healthy.
/// - Multi-front pooled chain primaries compete on equal footing with single-hop primaries.
#[allow(clippy::too_many_arguments)]
pub(crate) fn decide_fallback_member_return_smooth_switch_with_subs(
    group: &MultiGroup,
    active_node: &ProxyNode,
    all_nodes: &[ProxyNode],
    topology_nodes: &[ProxyNode],
    all_groups: &[MultiGroup],
    snaps: &HashMap<String, ProbeSnapshot>,
    fresh_samples: &HashMap<String, SustainedUploadSample>,
    health_pool: Option<&NodeHealthPool>,
    active_is_auto_failover: bool,
    required_services: &[AccountGuardService],
    stale_snapshot_min: u32,
    switch_cooldowns: &HashSet<String>,
    recent_failover_departures: &HashSet<String>,
    blocked_or_failed_ids: Option<&HashSet<String>>,
    now_inst: Instant,
    now_utc: DateTime<Utc>,
    subs: Option<&[SubscriptionRecord]>,
) -> Option<FallbackMemberReturnDecision> {
    if !active_is_auto_failover
        || group.state == MultiGroupState::CircuitOpen
        || group.active_node_id.as_deref().map(str::trim) != Some(active_node.id.as_str())
        || !group.is_active_in_fallback_mode()
    {
        return None;
    }
    if !matches!(
        group.mode,
        MultiGroupMode::StickyBest | MultiGroupMode::ConditionalPool
    ) {
        return None;
    }

    let eval_res = evaluate_group_candidates_with_runtime_and_subs_and_groups(
        group,
        all_nodes,
        snaps,
        health_pool,
        now_inst,
        subs,
        Some(topology_nodes),
        Some(all_groups),
        now_utc,
    );
    let (gate_passed_ids, eval_scores): (Option<HashSet<String>>, HashMap<String, f64>) =
        match eval_res {
            Ok(eval) => {
                let mut allowed = HashSet::new();
                let mut scores = HashMap::new();
                for c in eval
                    .healthy_candidates
                    .into_iter()
                    .chain(eval.gate_passed.into_iter())
                {
                    if c.ok && c.passed_hard_gates {
                        allowed.insert(c.node_id.clone());
                    }
                    if c.score.is_finite() {
                        scores.entry(c.node_id).or_insert(c.score);
                    }
                }
                let gate_set = if group.hard_gates.is_empty() && group.dynamic_filter.is_none() {
                    None
                } else {
                    Some(allowed)
                };
                (gate_set, scores)
            }
            Err(_) => {
                if !group.hard_gates.is_empty() || group.dynamic_filter.is_some() {
                    return None;
                }
                (None, HashMap::new())
            }
        };

    let chain_resilience =
        ChainFrontResilienceIndex::build(topology_nodes, all_groups, subs, now_utc);
    // `(tier, web_captcha_only, is_single_front_demoted, score, up_mbps, down_mbps, lat_ms, node)`
    let mut best: Option<(u8, bool, bool, f64, f64, f64, f64, &ProxyNode)> = None;

    for cnode in all_nodes {
        if !cnode.enabled
            || cnode.id == active_node.id
            || group.is_fallback_member(&cnode.id)
            || switch_cooldowns.contains(&cnode.id)
            || recent_failover_departures.contains(&cnode.id)
            || blocked_or_failed_ids.is_some_and(|s| s.contains(&cnode.id))
        {
            continue;
        }
        if !commands::is_valid_group_member(group, &cnode.id, all_nodes) {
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
                || h.ewma_latency_ms.is_some_and(|ewma| {
                    ewma.is_finite() && ewma >= crate::watchdog::WATCHDOG_CHRONIC_EWMA_DELAY_MS
                })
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
        if node_instability_tier(csnap) > 0 {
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

        let rt_instability =
            health_pool.map_or(0, |p| p.runtime_instability_tier(&cnode.id, now_inst));
        let (tier, cand_up, cand_down, cand_lat) = if rt_instability > 0 {
            let Some(sample) = fresh_samples.get(&cnode.id) else {
                continue;
            };
            if !sample.ok || !sample.down_ok {
                continue;
            }
            let Some(up) = sample
                .up_mbps
                .filter(|v| v.is_finite() && *v >= POOL_MAINT_FALLBACK_RECOVERY_MIN_UP_MBPS)
            else {
                continue;
            };
            let Some(down) = sample
                .down_mbps
                .filter(|v| v.is_finite() && *v >= POOL_MAINT_FALLBACK_RECOVERY_MIN_DOWN_MBPS)
            else {
                continue;
            };
            (1u8, up, down, sample.latency_ms)
        } else if let Some(sample) = fresh_samples.get(&cnode.id) {
            if !sample.ok || !sample.down_ok {
                continue;
            }
            let Some(up) = sample
                .up_mbps
                .filter(|v| v.is_finite() && *v >= POOL_MAINT_FALLBACK_RETURN_MIN_UP_MBPS)
            else {
                continue;
            };
            let Some(down) = sample
                .down_mbps
                .filter(|v| v.is_finite() && *v >= POOL_MAINT_FALLBACK_RETURN_MIN_DOWN_MBPS)
            else {
                continue;
            };
            (0u8, up, down, sample.latency_ms)
        } else {
            let Some(snap) = csnap else {
                continue;
            };
            let Some(oldest_l2) = oldest_l2_speed_tested_at(Some(snap)) else {
                continue;
            };
            if now_utc.signed_duration_since(oldest_l2).num_seconds()
                >= POOL_MAINT_FALLBACK_RETURN_INTERVAL_SECS as i64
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
                .filter(|v| v.is_finite() && *v >= POOL_MAINT_FALLBACK_RETURN_MIN_UP_MBPS)
            else {
                continue;
            };
            let Some(down) = snap
                .down_mbps
                .filter(|v| v.is_finite() && *v >= POOL_MAINT_FALLBACK_RETURN_MIN_DOWN_MBPS)
            else {
                continue;
            };
            (0u8, up, down, snap.latency_ms)
        };

        let web_captcha_only =
            csnap.is_some_and(ProbeSnapshot::is_gemini_web_sorry_captcha_only);
        let is_single_front_demoted = chain_resilience.is_single_front_demoted(cnode);
        let score = eval_scores
            .get(&cnode.id)
            .copied()
            .filter(|v| v.is_finite())
            .unwrap_or(f64::NEG_INFINITY);
        let lat = cand_lat
            .or_else(|| csnap.and_then(|s| s.latency_ms))
            .filter(|v| v.is_finite() && *v > 0.0)
            .unwrap_or(9999.0);
        let replace = match best {
            None => true,
            Some((b_tier, b_captcha, b_demoted, b_score, b_up, b_down, b_lat, _)) => {
                let score_better = (score.is_finite() && !b_score.is_finite())
                    || (score.is_finite() && b_score.is_finite() && score > b_score + 1e-3);
                let score_tied = (score == b_score)
                    || (score.is_finite()
                        && b_score.is_finite()
                        && (score - b_score).abs() <= 1e-3);
                tier < b_tier
                    || (tier == b_tier
                        && ((!web_captcha_only && b_captcha)
                            || (web_captcha_only == b_captcha
                                && ((!is_single_front_demoted && b_demoted)
                                    || (is_single_front_demoted == b_demoted
                                        && (score_better
                                            || (score_tied
                                                && (cand_up > b_up + 0.05
                                                    || ((cand_up - b_up).abs() <= 0.05
                                                        && (cand_down > b_down + 0.05
                                                            || ((cand_down - b_down).abs() <= 0.05
                                                                && lat < b_lat)))))))))))
            }
        };
        if replace {
            best = Some((
                tier,
                web_captcha_only,
                is_single_front_demoted,
                score,
                cand_up,
                cand_down,
                lat,
                cnode,
            ));
        }
    }

    let (tier, web_captcha_only, _, _, to_up_mbps, to_down_mbps, _, best_node) = best?;
    Some(FallbackMemberReturnDecision {
        from_node_id: active_node.id.clone(),
        from_node_name: active_node.name.clone(),
        to_node_id: best_node.id.clone(),
        to_node_name: best_node.name.clone(),
        to_up_mbps,
        to_down_mbps,
        recovered_from_recent_storm: tier > 0,
        target_web_captcha_only: web_captcha_only,
    })
}

/// Gate whether an upload-probe total failure (`!up_ok`) should immediately alert global domestic
/// pre-acceleration (`request_preaccel_suspect_e2e_check` + `request_active_relay_throughput_audit`).
/// Strictly requires the failed node to belong to the **primary** routing group so auxiliary
/// independent-routing groups (e.g. a dedicated niche region group for one app/browser) never
/// trigger whole-host domestic relay speed checks or E2E reviews.
#[allow(clippy::too_many_arguments)]
pub(crate) fn should_trigger_preaccel_upload_stall_review(
    is_primary_active_node: bool,
    up_ok: bool,
    has_enabled_relays: bool,
    preaccel_enabled: bool,
    preaccel_auto_failover: bool,
    is_direct_mode: bool,
    routing_version_unchanged: bool,
    degraded_direct: bool,
    recent_direct_outage: bool,
    uses_global_preaccel: bool,
) -> bool {
    is_primary_active_node
        && !up_ok
        && has_enabled_relays
        && preaccel_enabled
        && preaccel_auto_failover
        && !is_direct_mode
        && routing_version_unchanged
        && !degraded_direct
        && !recent_direct_outage
        && uses_global_preaccel
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct RelayMaintObservation {
    pub relay_id: String,
    pub relay_name: String,
    pub direct_rtt_ms: Option<f64>,
    pub chain_ok: bool,
    pub chain_up_mbps: Option<f64>,
    pub chain_down_mbps: Option<f64>,
    pub chain_http_status_error: bool,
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
    let shared_obs: Vec<RelayBatchSpeedObservation> = observations
        .iter()
        .map(|o| RelayBatchSpeedObservation {
            direct_ok: o.direct_rtt_ms.is_some_and(|v| v.is_finite() && v > 0.0),
            chain_ok: o.chain_ok,
            chain_up_mbps: o.chain_up_mbps,
            chain_down_mbps: o.chain_down_mbps,
            chain_http_status_error: o.chain_http_status_error,
        })
        .collect();
    let reference_node_suspect =
        evaluate_relay_batch_reference_health(&shared_obs).reference_suspect;

    observations
        .iter()
        .zip(shared_obs.iter())
        .map(|(obs, shared)| {
            let valid_rtt = obs.direct_rtt_ms.filter(|v| v.is_finite() && *v > 0.0);
            if reference_node_suspect {
                if is_relay_observation_individually_dead(shared) {
                    RelayMaintAction::MarkFailed {
                        relay_id: obs.relay_id.clone(),
                        failed_probe_ms: None,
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

/// Summarize same-batch relay throughput observations for `ctrl::maybe_auto_failover_*` so
/// batch-wide sub-threshold throttling (`>= 2` comparable `chain_ok` relays with NONE reaching
/// bidirectional `>= 3.0 Mbps`, covering both shared directional ceilings and cross-directional
/// low pairs) cannot trigger blind failover from a still-usable active relay (`>= 1.0 Mbps` both
/// ways) onto a backup that was not freshly proven healthy in the same batch.
pub(crate) fn build_relay_batch_failover_context(
    observations: &[RelayMaintObservation],
) -> commands::RelayBatchFailoverContext {
    let mut ctx = commands::RelayBatchFailoverContext::default();
    let comparable: Vec<&RelayMaintObservation> = observations
        .iter()
        .filter(|o| o.chain_ok)
        .collect();

    for obs in observations {
        if let Some(rtt) = obs.direct_rtt_ms.filter(|v| v.is_finite() && *v > 0.0) {
            ctx.fresh_direct_rtt_ms.insert(obs.relay_id.clone(), rtt);
        }
    }

    for obs in &comparable {
        if let (Some(up), Some(down)) = (
            obs.chain_up_mbps.filter(|v| v.is_finite() && *v > 0.0),
            obs.chain_down_mbps.filter(|v| v.is_finite() && *v > 0.0),
        ) {
            ctx.fresh_e2e_speeds
                .insert(obs.relay_id.clone(), (up, down));
        }
        let up_ok = obs
            .chain_up_mbps
            .is_some_and(|v| v.is_finite() && v >= RELAY_DEGRADED_SPEED_THRESHOLD_MBPS);
        let down_ok = obs
            .chain_down_mbps
            .is_some_and(|v| v.is_finite() && v >= RELAY_DEGRADED_SPEED_THRESHOLD_MBPS);
        if up_ok && down_ok {
            ctx.fresh_healthy_relay_ids.insert(obs.relay_id.clone());
        }
        let up_non_collapsed = obs
            .chain_up_mbps
            .is_some_and(|v| v.is_finite() && v >= RELAY_DOWN_COLLAPSE_IMMEDIATE_MBPS);
        let down_non_collapsed = obs
            .chain_down_mbps
            .is_some_and(|v| v.is_finite() && v >= RELAY_DOWN_COLLAPSE_IMMEDIATE_MBPS);
        if up_non_collapsed && down_non_collapsed {
            ctx.moderate_non_collapsed_relay_ids
                .insert(obs.relay_id.clone());
        }
    }

    ctx.batch_no_fresh_bidirectional_healthy =
        comparable.len() >= 2 && ctx.fresh_healthy_relay_ids.is_empty();

    ctx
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RelayModerateDipDirection {
    UpOnly,
    DownOnly,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum RelayModerateDipDebounceOutcome {
    /// Persist `effective_up_mbps` and `effective_down_mbps` directly into DB.
    Persist {
        effective_up_mbps: Option<f64>,
        effective_down_mbps: Option<f64>,
        confirmed_after_debounce: bool,
        confirmed_direction: Option<RelayModerateDipDirection>,
        reset_streak: bool,
    },
    /// First moderate one-way dip (`1.0 <= weak < 3.0 && strong >= 3.0`, either upload-only or
    /// download-only) on a bidirectionally healthy prior DB baseline: preserve the prior healthy
    /// baseline on the dipped direction while updating the healthy direction and direct RTT until
    /// a second consecutive round confirms.
    HoldBaselineForDebounce {
        direction: RelayModerateDipDirection,
        effective_up_mbps: Option<f64>,
        effective_down_mbps: Option<f64>,
        observed_up_mbps: f64,
        observed_down_mbps: f64,
    },
}

/// Evaluate symmetric cross-round 2-strike debounce for moderate one-way relay throughput dips
/// (either upload-only `down >= 3.0 && 1.0 <= up < 3.0` OR download-only `up >= 3.0 && 1.0 <= down < 3.0`):
/// - Severe collapse on either side (`< 1.0 Mbps`, `0.0` sentinel, or missing), bidirectional
///   sub-3.0 Mbps dips, or bidirectional healthy readings (`>= 3.0 Mbps`) take effect immediately
///   and reset the debounce streak.
/// - `prev_relay_degraded` (authoritative `is_relay_throughput_degraded(r)`, covering BOTH E2E
///   and direct-hop metrics) MUST be `false` so an already-degraded relay (including direct-only
///   degradation) can NEVER be whitewashed by holding a dipped direction.
/// - For upload-only dips (`UpOnly`), require a trustworthy healthy prior E2E upload baseline
///   (`prev_db_up_mbps >= 3.0`) so an unmeasured relay never holds a `None` upload baseline.
/// - Sharing one monotonic streak across both directions prevents oscillating relays
///   (up dip -> down dip -> up dip) from staying debounced indefinitely.
#[cfg(test)]
pub(crate) fn apply_relay_moderate_dip_debounce<F>(
    up_mbps: Option<f64>,
    down_mbps: Option<f64>,
    prev_db_up_mbps: Option<f64>,
    prev_db_down_mbps: Option<f64>,
    prev_relay_degraded: bool,
    increment_streak: F,
) -> RelayModerateDipDebounceOutcome
where
    F: FnOnce() -> u32,
{
    let healthy_up = up_mbps.filter(|v| v.is_finite() && *v >= RELAY_DEGRADED_SPEED_THRESHOLD_MBPS);
    let healthy_down =
        down_mbps.filter(|v| v.is_finite() && *v >= RELAY_DEGRADED_SPEED_THRESHOLD_MBPS);
    let moderate_up = up_mbps.filter(|v| {
        v.is_finite()
            && *v >= RELAY_DOWN_COLLAPSE_IMMEDIATE_MBPS
            && *v < RELAY_DEGRADED_SPEED_THRESHOLD_MBPS
    });
    let moderate_down = down_mbps.filter(|v| {
        v.is_finite()
            && *v >= RELAY_DOWN_COLLAPSE_IMMEDIATE_MBPS
            && *v < RELAY_DEGRADED_SPEED_THRESHOLD_MBPS
    });

    let one_way_dip = match (healthy_up, moderate_up, healthy_down, moderate_down) {
        (Some(obs_up), None, None, Some(obs_down)) => {
            Some((RelayModerateDipDirection::DownOnly, obs_up, obs_down))
        }
        (None, Some(obs_up), Some(obs_down), None) => {
            Some((RelayModerateDipDirection::UpOnly, obs_up, obs_down))
        }
        _ => None,
    };

    let Some((direction, obs_up, obs_down)) = one_way_dip else {
        return RelayModerateDipDebounceOutcome::Persist {
            effective_up_mbps: up_mbps,
            effective_down_mbps: down_mbps,
            confirmed_after_debounce: false,
            confirmed_direction: None,
            reset_streak: true,
        };
    };

    let prev_up_healthy = prev_db_up_mbps
        .filter(|v| v.is_finite() && *v >= 0.0)
        .is_none_or(|v| v >= RELAY_DEGRADED_SPEED_THRESHOLD_MBPS);
    let prev_down_healthy = prev_db_down_mbps
        .filter(|v| v.is_finite() && *v >= 0.0)
        .is_none_or(|v| v >= RELAY_DEGRADED_SPEED_THRESHOLD_MBPS);
    let has_trusted_up_baseline = prev_db_up_mbps
        .is_some_and(|v| v.is_finite() && v >= RELAY_DEGRADED_SPEED_THRESHOLD_MBPS);
    let has_trusted_down_baseline = prev_db_down_mbps
        .is_some_and(|v| v.is_finite() && v >= RELAY_DEGRADED_SPEED_THRESHOLD_MBPS);
    // Symmetrically require a trustworthy healthy baseline for the dipped direction (`UpOnly`
    // requires prior healthy upload; `DownOnly` requires prior healthy download) AND require the
    // prior relay not to be already degraded (including direct-only degradation). Without a
    // trusted healthy baseline, persist the measured low speed directly rather than writing NULL.
    if prev_relay_degraded
        || !prev_up_healthy
        || !prev_down_healthy
        || (direction == RelayModerateDipDirection::UpOnly && !has_trusted_up_baseline)
        || (direction == RelayModerateDipDirection::DownOnly && !has_trusted_down_baseline)
    {
        return RelayModerateDipDebounceOutcome::Persist {
            effective_up_mbps: up_mbps,
            effective_down_mbps: down_mbps,
            confirmed_after_debounce: false,
            confirmed_direction: None,
            reset_streak: true,
        };
    }

    let streak = increment_streak();
    if streak < RELAY_LOW_DOWN_DEBOUNCE_STREAK_REQUIRED {
        let (effective_up_mbps, effective_down_mbps) = match direction {
            RelayModerateDipDirection::DownOnly => (
                up_mbps,
                prev_db_down_mbps
                    .filter(|v| v.is_finite() && *v >= RELAY_DEGRADED_SPEED_THRESHOLD_MBPS),
            ),
            RelayModerateDipDirection::UpOnly => (
                prev_db_up_mbps
                    .filter(|v| v.is_finite() && *v >= RELAY_DEGRADED_SPEED_THRESHOLD_MBPS),
                down_mbps,
            ),
        };
        RelayModerateDipDebounceOutcome::HoldBaselineForDebounce {
            direction,
            effective_up_mbps,
            effective_down_mbps,
            observed_up_mbps: obs_up,
            observed_down_mbps: obs_down,
        }
    } else {
        RelayModerateDipDebounceOutcome::Persist {
            effective_up_mbps: up_mbps,
            effective_down_mbps: down_mbps,
            confirmed_after_debounce: true,
            confirmed_direction: Some(direction),
            reset_streak: true,
        }
    }
}

/// Convert pool-maintenance moderate dip direction to the persisted streak direction stored in
/// `AppState::relay_low_down_streaks`.
pub(crate) fn dip_direction_to_streak_direction(
    dir: RelayModerateDipDirection,
) -> commands::RelayModerateDipStreakDirection {
    match dir {
        RelayModerateDipDirection::UpOnly => commands::RelayModerateDipStreakDirection::UpOnly,
        RelayModerateDipDirection::DownOnly => commands::RelayModerateDipStreakDirection::DownOnly,
    }
}

/// Direction- and 20-minute TTL-aware 2-strike debounce for moderate one-way relay throughput dips
/// (`1.0 <= weak < 3.0 && strong >= 3.0`):
/// - Accumulates `prev_streak` ONLY when `prev_streak > 0`, `prev_elapsed` is within
///   [`commands::RELAY_MODERATE_DIP_STREAK_TTL`] (20 minutes), AND `prev_direction` matches the
///   current dip direction (`UpOnly` vs `DownOnly`).
/// - An opposite-direction glitch (e.g. an upload-only dip followed by a download-only dip) OR an
///   expired observation (`> 20m` ago) resets the effective prior streak to `0` and holds round 1
///   for the new direction instead of falsely declaring "consecutive 2 rounds confirmed".
/// - Returns `(outcome, next_streak_to_persist, next_direction_to_persist)`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_relay_moderate_dip_debounce_with_direction_and_ttl(
    up_mbps: Option<f64>,
    down_mbps: Option<f64>,
    prev_db_up_mbps: Option<f64>,
    prev_db_down_mbps: Option<f64>,
    prev_relay_degraded: bool,
    prev_streak: u32,
    prev_direction: commands::RelayModerateDipStreakDirection,
    prev_elapsed: Option<Duration>,
) -> (
    RelayModerateDipDebounceOutcome,
    u32,
    commands::RelayModerateDipStreakDirection,
) {
    let healthy_up = up_mbps.filter(|v| v.is_finite() && *v >= RELAY_DEGRADED_SPEED_THRESHOLD_MBPS);
    let healthy_down =
        down_mbps.filter(|v| v.is_finite() && *v >= RELAY_DEGRADED_SPEED_THRESHOLD_MBPS);
    let moderate_up = up_mbps.filter(|v| {
        v.is_finite()
            && *v >= RELAY_DOWN_COLLAPSE_IMMEDIATE_MBPS
            && *v < RELAY_DEGRADED_SPEED_THRESHOLD_MBPS
    });
    let moderate_down = down_mbps.filter(|v| {
        v.is_finite()
            && *v >= RELAY_DOWN_COLLAPSE_IMMEDIATE_MBPS
            && *v < RELAY_DEGRADED_SPEED_THRESHOLD_MBPS
    });

    let one_way_dip = match (healthy_up, moderate_up, healthy_down, moderate_down) {
        (Some(obs_up), None, None, Some(obs_down)) => {
            Some((RelayModerateDipDirection::DownOnly, obs_up, obs_down))
        }
        (None, Some(obs_up), Some(obs_down), None) => {
            Some((RelayModerateDipDirection::UpOnly, obs_up, obs_down))
        }
        _ => None,
    };

    let Some((direction, obs_up, obs_down)) = one_way_dip else {
        return (
            RelayModerateDipDebounceOutcome::Persist {
                effective_up_mbps: up_mbps,
                effective_down_mbps: down_mbps,
                confirmed_after_debounce: false,
                confirmed_direction: None,
                reset_streak: true,
            },
            0,
            commands::RelayModerateDipStreakDirection::Any,
        );
    };

    let prev_up_healthy = prev_db_up_mbps
        .filter(|v| v.is_finite() && *v >= 0.0)
        .is_none_or(|v| v >= RELAY_DEGRADED_SPEED_THRESHOLD_MBPS);
    let prev_down_healthy = prev_db_down_mbps
        .filter(|v| v.is_finite() && *v >= 0.0)
        .is_none_or(|v| v >= RELAY_DEGRADED_SPEED_THRESHOLD_MBPS);
    let has_trusted_up_baseline = prev_db_up_mbps
        .is_some_and(|v| v.is_finite() && v >= RELAY_DEGRADED_SPEED_THRESHOLD_MBPS);
    let has_trusted_down_baseline = prev_db_down_mbps
        .is_some_and(|v| v.is_finite() && v >= RELAY_DEGRADED_SPEED_THRESHOLD_MBPS);
    if prev_relay_degraded
        || !prev_up_healthy
        || !prev_down_healthy
        || (direction == RelayModerateDipDirection::UpOnly && !has_trusted_up_baseline)
        || (direction == RelayModerateDipDirection::DownOnly && !has_trusted_down_baseline)
    {
        return (
            RelayModerateDipDebounceOutcome::Persist {
                effective_up_mbps: up_mbps,
                effective_down_mbps: down_mbps,
                confirmed_after_debounce: false,
                confirmed_direction: None,
                reset_streak: true,
            },
            0,
            commands::RelayModerateDipStreakDirection::Any,
        );
    }

    let cur_streak_dir = dip_direction_to_streak_direction(direction);
    let ttl_valid = prev_elapsed.is_none_or(|e| e <= commands::RELAY_MODERATE_DIP_STREAK_TTL);
    let same_dir = prev_direction == cur_streak_dir;
    let effective_prev = if prev_streak > 0 && ttl_valid && same_dir {
        prev_streak
    } else {
        0
    };
    let next_streak = effective_prev.saturating_add(1);
    if next_streak < RELAY_LOW_DOWN_DEBOUNCE_STREAK_REQUIRED {
        let (effective_up_mbps, effective_down_mbps) = match direction {
            RelayModerateDipDirection::DownOnly => (
                up_mbps,
                prev_db_down_mbps
                    .filter(|v| v.is_finite() && *v >= RELAY_DEGRADED_SPEED_THRESHOLD_MBPS),
            ),
            RelayModerateDipDirection::UpOnly => (
                prev_db_up_mbps
                    .filter(|v| v.is_finite() && *v >= RELAY_DEGRADED_SPEED_THRESHOLD_MBPS),
                down_mbps,
            ),
        };
        (
            RelayModerateDipDebounceOutcome::HoldBaselineForDebounce {
                direction,
                effective_up_mbps,
                effective_down_mbps,
                observed_up_mbps: obs_up,
                observed_down_mbps: obs_down,
            },
            next_streak,
            cur_streak_dir,
        )
    } else {
        (
            RelayModerateDipDebounceOutcome::Persist {
                effective_up_mbps: up_mbps,
                effective_down_mbps: down_mbps,
                confirmed_after_debounce: true,
                confirmed_direction: Some(direction),
                reset_streak: true,
            },
            0,
            commands::RelayModerateDipStreakDirection::Any,
        )
    }
}

/// Direction- and TTL-aware planned moderate-dip transition produced from a pre-probe raw
/// streak snapshot evaluated at a shared `now` instant (identical to the CAS commit timestamp).
#[derive(Debug, Clone)]
pub(crate) struct PlannedRelayModerateDipTransition {
    pub outcome: RelayModerateDipDebounceOutcome,
    pub expected_prev_streak: u32,
    pub expected_prev_fp: String,
    pub expected_prev_batch_seq: u64,
    pub expected_prev_gen: u64,
    pub expected_prev_dir: commands::RelayModerateDipStreakDirection,
    pub commit_next_streak: u32,
    pub commit_next_dir: commands::RelayModerateDipStreakDirection,
}

/// Production planning helper shared by `run_background_relay_speed_check` and unit tests:
/// evaluates the pre-probe raw streak entry at the exact same `now` instant passed to
/// `AppState::try_commit_relay_streak_transaction_with_dir`, preserving direction isolation,
/// 20-minute TTL expiry, legacy `Any` non-confirmation, and immediate severe collapse.
#[allow(clippy::too_many_arguments)]
pub(crate) fn plan_relay_moderate_dip_transition_at(
    up_mbps: Option<f64>,
    down_mbps: Option<f64>,
    prev_db_up_mbps: Option<f64>,
    prev_db_down_mbps: Option<f64>,
    prev_relay_degraded: bool,
    pre_probe_raw_entry: Option<&commands::RelayModerateDipStreakEntry>,
    now: Instant,
) -> PlannedRelayModerateDipTransition {
    let (
        expected_prev_streak,
        expected_prev_fp,
        expected_prev_batch_seq,
        expected_prev_gen,
        expected_prev_dir,
        prev_elapsed,
    ) = commands::AppState::effective_relay_low_down_streak_from_raw(pre_probe_raw_entry, now);
    let (outcome, commit_next_streak, commit_next_dir) =
        apply_relay_moderate_dip_debounce_with_direction_and_ttl(
            up_mbps,
            down_mbps,
            prev_db_up_mbps,
            prev_db_down_mbps,
            prev_relay_degraded,
            expected_prev_streak,
            expected_prev_dir,
            prev_elapsed,
        );
    PlannedRelayModerateDipTransition {
        outcome,
        expected_prev_streak,
        expected_prev_fp,
        expected_prev_batch_seq,
        expected_prev_gen,
        expected_prev_dir,
        commit_next_streak,
        commit_next_dir,
    }
}

/// Production transactional E2E + direction-aware streak CAS commit helper invoked while holding
/// `st.storage.lock()` with the exact same `commit_now` instant as
/// [`plan_relay_moderate_dip_transition_at`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn commit_planned_relay_e2e_update_at(
    st: &AppState,
    db: &catcloud_core::storage::Storage,
    relay_id: &str,
    exp_identity: &catcloud_core::storage::PreAccelRelayDialIdentity,
    effective_write_rtt: Option<f64>,
    up_mbps: Option<f64>,
    down_mbps: Option<f64>,
    ref_node_label: &str,
    expected_prev_streak: u32,
    expected_prev_fp: &str,
    expected_prev_batch_seq: u64,
    expected_prev_gen: u64,
    expected_prev_dir: commands::RelayModerateDipStreakDirection,
    commit_next_streak: u32,
    commit_next_dir: commands::RelayModerateDipStreakDirection,
    fp: &str,
    batch_seq: u64,
    commit_now: Instant,
) -> catcloud_core::CatResult<commands::RelayStreakTxOutcome> {
    st.try_commit_relay_streak_transaction_with_dir(
        relay_id,
        expected_prev_streak,
        expected_prev_fp,
        expected_prev_batch_seq,
        expected_prev_gen,
        expected_prev_dir,
        commit_next_streak,
        fp,
        batch_seq,
        commit_next_dir,
        commit_now,
        || {
            db.replace_preaccel_e2e_speed_metrics_if_endpoint_matches(
                relay_id,
                exp_identity,
                effective_write_rtt,
                up_mbps,
                down_mbps,
                Some(Some(ref_node_label)),
            )
        },
    )
}

#[cfg(test)]
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum RelayLowDownDebounceOutcome {
    Persist {
        effective_down_mbps: Option<f64>,
        confirmed_after_debounce: bool,
        reset_streak: bool,
    },
    HoldBaselineForDebounce {
        preserved_down_mbps: Option<f64>,
        observed_down_mbps: f64,
        observed_up_mbps: f64,
    },
}

#[cfg(test)]
pub(crate) fn apply_relay_low_down_debounce<F>(
    up_mbps: Option<f64>,
    down_mbps: Option<f64>,
    prev_db_down_mbps: Option<f64>,
    increment_streak: F,
) -> RelayLowDownDebounceOutcome
where
    F: FnOnce() -> u32,
{
    match apply_relay_moderate_dip_debounce(
        up_mbps,
        down_mbps,
        None,
        prev_db_down_mbps,
        false,
        increment_streak,
    ) {
        RelayModerateDipDebounceOutcome::Persist {
            effective_down_mbps,
            confirmed_after_debounce,
            reset_streak,
            ..
        } => RelayLowDownDebounceOutcome::Persist {
            effective_down_mbps,
            confirmed_after_debounce,
            reset_streak,
        },
        RelayModerateDipDebounceOutcome::HoldBaselineForDebounce {
            direction: RelayModerateDipDirection::DownOnly,
            effective_down_mbps,
            observed_up_mbps,
            observed_down_mbps,
            ..
        } => RelayLowDownDebounceOutcome::HoldBaselineForDebounce {
            preserved_down_mbps: effective_down_mbps,
            observed_down_mbps,
            observed_up_mbps,
        },
        RelayModerateDipDebounceOutcome::HoldBaselineForDebounce {
            direction: RelayModerateDipDirection::UpOnly,
            effective_down_mbps,
            ..
        } => RelayLowDownDebounceOutcome::Persist {
            effective_down_mbps,
            confirmed_after_debounce: false,
            reset_streak: true,
        },
    }
}

/// Filter a mutable node slice in-place to exclude any node belonging to an already-exhausted
/// or expired subscription. Production relay-reference selectors must invoke this on the live DB
/// snapshot before selecting overseas reference nodes.
pub(crate) fn retain_subscription_eligible_nodes(
    nodes: &mut Vec<ProxyNode>,
    unavailable: &HashMap<String, catcloud_core::models::SubscriptionUnavailableReason>,
) {
    if unavailable.is_empty() {
        return;
    }
    nodes.retain(|n| !unavailable.contains_key(&n.sub_id));
}

/// Maximum future clock skew tolerance (5 minutes) before a probe timestamp is rejected from
/// the strong-evidence relay reference tier (#7).
const POOL_MAINT_RELAY_REF_FUTURE_SKEW_SECS: i64 = 5 * 60;
/// Latency tier thresholds (ms) for ranking overseas relay reference exits (#6):
/// `< 200ms` preferred low-latency tier, `200..300ms` (or unknown) neutral, `>= 300ms` demoted.
const POOL_MAINT_RELAY_REF_LOW_LATENCY_MS: f64 = 200.0;
const POOL_MAINT_RELAY_REF_HIGH_LATENCY_MS: f64 = 300.0;

/// Return `true` when `node` belongs to a remote/obscure non-low-latency region (regardless of
/// billing multiplier) so reference selection strictly prefers nearby low-latency regions
/// (`TW/HK/SG/JP/KR/US`) over distant regions (e.g. Bolivia/South America/Europe) (#6).
fn is_remote_non_preferred_ref_region(node: &ProxyNode) -> bool {
    let rc = node.region_code.trim().to_ascii_uppercase();
    if !rc.is_empty() {
        return !matches!(rc.as_str(), "TW" | "HK" | "SG" | "JP" | "KR" | "US");
    }
    let lower = node.name.to_ascii_lowercase();
    const REMOTE_NAME_HINTS: &[&str] = &[
        "bolivia",
        "玻利维亚",
        "玻利維亞",
        "argentina",
        "阿根廷",
        "brazil",
        "巴西",
        "chile",
        "智利",
        "colombia",
        "哥伦比亚",
        "peru",
        "秘鲁",
        "mexico",
        "墨西哥",
        "nigeria",
        "尼日利亚",
        "turkey",
        "土耳其",
        "south africa",
        "南非",
        "egypt",
        "埃及",
        "india",
        "印度",
        "russia",
        "俄罗斯",
        "俄羅斯",
        "germany",
        "德国",
        "德國",
        "france",
        "法国",
        "法國",
        "netherlands",
        "荷兰",
        "荷蘭",
        "united kingdom",
        "英国",
        "英國",
    ];
    REMOTE_NAME_HINTS.iter().any(|h| lower.contains(h))
}

/// Compute strict bidirectional snapshot age (seconds) for the strong-evidence relay reference
/// tier (#7):
/// - When both `builtin_upload` and `builtin_download` timestamps are present in
///   `per_probe_tested_at`, takes the OLDER (`min`) timestamp (matching
///   [`oldest_l2_speed_tested_at`]) AND rejects if EITHER direction is more than 5 minutes in the
///   future relative to `now_utc`.
/// - When only one direction carries a `per_probe_tested_at` key (missing the sibling direction),
///   returns `None` so a fresh upload never masks an unmeasured/stale download.
/// - When neither direction key exists in `per_probe_tested_at` (legacy snapshot format), accepts
///   valid non-future top-level `snap.tested_at`.
/// - Missing, unparseable, or significantly future (`> 5m`) timestamps always return `None`.
pub(crate) fn relay_ref_bidirectional_age_secs(
    snap: &ProbeSnapshot,
    now_utc: DateTime<Utc>,
) -> Option<i64> {
    let parse_non_future = |raw: &str| -> Option<DateTime<Utc>> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let parsed = DateTime::parse_from_rfc3339(trimmed)
            .ok()?
            .with_timezone(&Utc);
        if parsed.signed_duration_since(now_utc).num_seconds()
            > POOL_MAINT_RELAY_REF_FUTURE_SKEW_SECS
        {
            return None;
        }
        Some(parsed)
    };

    let has_up_key = snap.per_probe_tested_at.contains_key("builtin_upload");
    let has_down_key = snap.per_probe_tested_at.contains_key("builtin_download");
    if has_up_key || has_down_key {
        if !(has_up_key && has_down_key) {
            return None;
        }
        let up_ts = parse_non_future(snap.per_probe_tested_at.get("builtin_upload")?)?;
        let down_ts = parse_non_future(snap.per_probe_tested_at.get("builtin_download")?)?;
        let oldest = up_ts.min(down_ts);
        return Some(now_utc.signed_duration_since(oldest).num_seconds().max(0));
    }

    let ts = parse_non_future(&snap.tested_at)?;
    Some(now_utc.signed_duration_since(ts).num_seconds().max(0))
}

/// Snapshot age helper for fallback degraded-history expiration (`> 6h` bad snapshots expire):
/// when `snap.ok` is true and L2 speed timestamps (`builtin_upload` / `builtin_download`) exist,
/// evaluates age strictly from those L2 timestamps so routine L0/L1 latency refreshes updating
/// top-level `tested_at` never immortalize an expired (> 6h) speed dip. Falls back to top-level
/// `tested_at` when `!snap.ok` or when no L2 speed timestamps are recorded.
fn relay_ref_fallback_bad_age_secs(snap: &ProbeSnapshot, now_utc: DateTime<Utc>) -> Option<i64> {
    let newest_of = |candidates: &[Option<&str>]| -> Option<DateTime<Utc>> {
        let mut newest: Option<DateTime<Utc>> = None;
        for raw in candidates.iter().flatten() {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
                let utc = dt.with_timezone(&Utc);
                newest = Some(match newest {
                    Some(cur) if cur >= utc => cur,
                    _ => utc,
                });
            }
        }
        newest
    };

    let l2_newest = newest_of(&[
        snap.per_probe_tested_at
            .get("builtin_upload")
            .map(String::as_str),
        snap.per_probe_tested_at
            .get("builtin_download")
            .map(String::as_str),
    ]);

    let chosen = if !snap.ok {
        newest_of(&[
            snap.per_probe_tested_at
                .get("builtin_upload")
                .map(String::as_str),
            snap.per_probe_tested_at
                .get("builtin_download")
                .map(String::as_str),
            Some(snap.tested_at.as_str()),
        ])
    } else {
        l2_newest.or_else(|| newest_of(&[Some(snap.tested_at.as_str())]))
    };

    chosen.map(|ts| now_utc.signed_duration_since(ts).num_seconds().max(0))
}

/// Stable endpoint fingerprint for an overseas reference node used to verify mid-batch validity
/// before committing negative domestic relay attributions (supplemental audit fix).
pub(crate) fn relay_reference_node_endpoint_fingerprint(node: &ProxyNode) -> String {
    format!(
        "{}|{}|{}|{}",
        node.protocol.trim().to_ascii_lowercase(),
        node.server.trim().to_ascii_lowercase(),
        node.port,
        node.has_effective_chain_dialer()
    )
}

#[derive(Debug, Clone)]
pub(crate) struct RelayReferenceLease {
    pub node_id: String,
    pub sub_id: String,
    pub endpoint_fp: String,
    pub display_name: String,
}

impl RelayReferenceLease {
    pub(crate) fn from_node(node: &ProxyNode, display_name: String) -> Self {
        Self {
            node_id: node.id.clone(),
            sub_id: node.sub_id.clone(),
            endpoint_fp: relay_reference_node_endpoint_fingerprint(node),
            display_name,
        }
    }
}

/// Re-verify immediately before committing negative domestic relay attributions that the overseas
/// reference exit sampled at batch start is still enabled, non-chained, unchanged in endpoint
/// identity, and backed by an available (neither expired nor quota-exhausted) subscription.
pub(crate) fn verify_relay_reference_lease_in_db(
    db: &Storage,
    lease: &RelayReferenceLease,
    now_utc: DateTime<Utc>,
) -> bool {
    let Ok(Some(live_node)) = db.get_node(&lease.node_id) else {
        return false;
    };
    if !live_node.enabled
        || live_node.has_effective_chain_dialer()
        || relay_reference_node_endpoint_fingerprint(&live_node) != lease.endpoint_fp
    {
        return false;
    }
    let Ok(subs) = db.list_subscriptions() else {
        return false;
    };
    let unavailable = catcloud_core::models::collect_unavailable_subscription_ids(&subs, now_utc);
    if unavailable.contains_key(&live_node.sub_id) || unavailable.contains_key(&lease.sub_id) {
        return false;
    }
    true
}

/// Downgrade negative / non-bidirectional-healthy relay actions when the shared overseas reference
/// node became invalid mid-batch: preserves independently verifiable direct-hop RTT measurements
/// (`UpdateDirectRttOnly`) and never penalizes or debounces domestic relays on a dead reference.
pub(crate) fn downgrade_relay_actions_for_invalidated_reference(
    observations: &[RelayMaintObservation],
    actions: Vec<RelayMaintAction>,
) -> Vec<RelayMaintAction> {
    let rtt_by_id: HashMap<&str, f64> = observations
        .iter()
        .filter_map(|o| {
            o.direct_rtt_ms
                .filter(|v| v.is_finite() && *v > 0.0)
                .map(|ms| (o.relay_id.as_str(), ms))
        })
        .collect();
    actions
        .into_iter()
        .map(|action| match action {
            RelayMaintAction::UpdateE2eMetrics {
                relay_id,
                direct_rtt_ms,
                up_mbps,
                down_mbps,
            } => {
                let both_healthy = up_mbps
                    .is_some_and(|v| v.is_finite() && v >= RELAY_DEGRADED_SPEED_THRESHOLD_MBPS)
                    && down_mbps
                        .is_some_and(|v| v.is_finite() && v >= RELAY_DEGRADED_SPEED_THRESHOLD_MBPS);
                if both_healthy {
                    RelayMaintAction::UpdateE2eMetrics {
                        relay_id,
                        direct_rtt_ms,
                        up_mbps,
                        down_mbps,
                    }
                } else if let Some(ms) = direct_rtt_ms
                    .filter(|v| v.is_finite() && *v > 0.0)
                    .or_else(|| rtt_by_id.get(relay_id.as_str()).copied())
                {
                    RelayMaintAction::UpdateDirectRttOnly {
                        relay_id,
                        direct_rtt_ms: ms,
                    }
                } else {
                    RelayMaintAction::NoOp
                }
            }
            RelayMaintAction::MarkFailed { relay_id, .. } => {
                if let Some(ms) = rtt_by_id.get(relay_id.as_str()).copied() {
                    RelayMaintAction::UpdateDirectRttOnly {
                        relay_id,
                        direct_rtt_ms: ms,
                    }
                } else {
                    RelayMaintAction::NoOp
                }
            }
            other => other,
        })
        .collect()
}

/// Choose the healthiest non-UDP, non-chained overseas reference node for domestic relay throughput
/// checks. Prefers a recently verified, stable, low-latency bidirectional TCP node over a high-RTT
/// or obscure-region node so a slow/unstable exit never falsely condemns healthy domestic relays,
/// and strictly excludes chained landing nodes (`has_effective_chain_dialer()`).
#[cfg(test)]
pub(crate) fn select_healthy_relay_reference_node(
    groups: &[MultiGroup],
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    route_mode: RouteTargetMode,
    active_single_node_id: Option<&str>,
    active_group_id: Option<&str>,
    relays_support_ipv6: bool,
) -> Option<ProxyNode> {
    select_healthy_relay_reference_node_with_runtime(
        groups,
        nodes,
        snaps,
        None,
        route_mode,
        active_single_node_id,
        active_group_id,
        relays_support_ipv6,
        false,
        Instant::now(),
        Utc::now(),
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn select_healthy_relay_reference_node_with_recovery_mode(
    groups: &[MultiGroup],
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    route_mode: RouteTargetMode,
    active_single_node_id: Option<&str>,
    active_group_id: Option<&str>,
    relays_support_ipv6: bool,
    allow_degraded_fallback_for_recovery: bool,
) -> Option<ProxyNode> {
    select_healthy_relay_reference_node_with_runtime(
        groups,
        nodes,
        snaps,
        None,
        route_mode,
        active_single_node_id,
        active_group_id,
        relays_support_ipv6,
        allow_degraded_fallback_for_recovery,
        Instant::now(),
        Utc::now(),
    )
}

/// Full stability-, latency-, runtime-health-, and strict-bidirectional-freshness-aware overseas
/// reference selector shared by off-peak relay maintenance and manual batch relay speed checks
/// (#6 & #7):
/// - Excludes runtime-cooling / L1-stall-cooling / `Failed` nodes in `health_pool` from strong
///   evidence and routine fallback tiers.
/// - Ranks strong bidirectional candidates strictly by:
///   `(stability_tier, latency_tier [<200ms < 200..300ms/unknown < >=300ms], region_rank
///    [preferred low-latency region < remote obscure region], group_pref_rank, -speed_score,
///    latency_ms, node_id)`.
/// - Uses the older (`min`) timestamp of `(builtin_upload, builtin_download)` and rejects missing,
///   unparseable, or significantly future (`> 5m`) timestamps from the strong-evidence tier.
/// - In `RouteTargetMode::Single`, completely ignores stale `active_group_id` and honors only
///   `active_single_node_id`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn select_healthy_relay_reference_node_with_runtime(
    groups: &[MultiGroup],
    nodes: &[ProxyNode],
    snaps: &HashMap<String, ProbeSnapshot>,
    health_pool: Option<&NodeHealthPool>,
    route_mode: RouteTargetMode,
    active_single_node_id: Option<&str>,
    active_group_id: Option<&str>,
    relays_support_ipv6: bool,
    allow_degraded_fallback_for_recovery: bool,
    now_inst: Instant,
    now_utc: DateTime<Utc>,
) -> Option<ProxyNode> {
    let is_eligible_ref = |n: &ProxyNode| -> bool {
        if !n.enabled
            || n.is_udp_only_transport()
            || n.has_effective_chain_dialer()
            || commands::is_info_placeholder_node(n)
            || commands::is_obscure_high_multiplier_node(n)
        {
            return false;
        }
        if !relays_support_ipv6 && is_ipv6_only_node(n) {
            return false;
        }
        if n.preaccel_override == Some(false) {
            return false;
        }
        if n.is_443_native && n.entry_is_cn == Some(true) && n.preaccel_override != Some(true) {
            return false;
        }
        if n.entry_direct_verified && n.preaccel_override != Some(true) {
            return false;
        }
        true
    };

    let is_runtime_blocked = |node_id: &str| -> bool {
        health_pool
            .and_then(|pool| pool.get(node_id))
            .is_some_and(|h| {
                h.is_in_cooldown(now_inst)
                    || h.is_in_l1_stall_cooldown(now_inst)
                    || matches!(h.last_health, Some(RuntimeDualHealth::Failed))
            })
    };

    let effective_latency_ms = |node_id: &str, snap: Option<&ProbeSnapshot>| -> Option<f64> {
        health_pool
            .and_then(|pool| pool.get(node_id))
            .and_then(|h| h.ewma_latency_ms.or(h.last_raw_latency_ms))
            .filter(|v| v.is_finite() && *v > 0.0)
            .or_else(|| {
                snap.and_then(|s| s.latency_ms)
                    .filter(|v| v.is_finite() && *v > 0.0)
            })
    };

    let is_known_half_dead_down = |snap: &ProbeSnapshot| -> bool {
        snap.per_probe_ok.get("builtin_download") == Some(&false)
            || snap
                .down_mbps
                .is_some_and(|d| !d.is_finite() || d < POOL_MAINT_RELAY_REF_MIN_DOWN_MBPS)
    };

    // Only honor `active_group_id` in `RouteTargetMode::Group`; in `Single` mode ignore any
    // lingering `active_group_id` and prefer only `active_single_node_id` (#7).
    let effective_active_group_id = if route_mode == RouteTargetMode::Group {
        active_group_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
    } else {
        None
    };
    let active_group_members: HashSet<&str> = effective_active_group_id
        .and_then(|aid| groups.iter().find(|g| g.id == aid))
        .map(|g| g.member_node_ids.iter().map(String::as_str).collect())
        .unwrap_or_default();
    let trimmed_single_id = if route_mode == RouteTargetMode::Single {
        active_single_node_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
    } else {
        None
    };

    #[derive(Clone)]
    struct StrongRefCandidate<'a> {
        stability_tier: u8,
        latency_tier: u8,
        region_rank: u8,
        group_pref_rank: u8,
        speed_score: f64,
        latency_sort_ms: f64,
        node: &'a ProxyNode,
    }

    let mut best_fast: Option<StrongRefCandidate<'_>> = None;

    for n in nodes {
        if !is_eligible_ref(n) || is_runtime_blocked(&n.id) {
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
        // Strong-evidence tier strictly requires valid non-future bidirectional timestamp AND
        // verified download speed (`>= 4.0 Mbps`).
        let Some(age_secs) = relay_ref_bidirectional_age_secs(snap, now_utc) else {
            continue;
        };
        let proven_down_ok = snap
            .down_mbps
            .is_some_and(|d| d.is_finite() && d >= POOL_MAINT_RELAY_REF_MIN_DOWN_MBPS);
        if !proven_down_ok {
            continue;
        }

        let is_preferred_route_member = match route_mode {
            RouteTargetMode::Group => active_group_members.contains(n.id.as_str()),
            RouteTargetMode::Single => trimmed_single_id == Some(n.id.as_str()),
        };
        let min_up = if is_preferred_route_member {
            POOL_MAINT_RELAY_REF_ACTIVE_MIN_UP_MBPS
        } else {
            POOL_MAINT_RELAY_REF_MIN_UP_MBPS
        };
        let Some(up) = snap.up_mbps.filter(|v| v.is_finite() && *v >= min_up) else {
            continue;
        };
        if !is_preferred_route_member && age_secs > POOL_MAINT_RELAY_REF_MAX_OUTSIDE_AGE_SECS {
            continue;
        }

        let hp = health_pool.and_then(|pool| pool.get(&n.id));
        let runtime_degraded_or_unstable = hp.is_some_and(|h| {
            h.runtime_instability_tier(now_inst) > 0
                || h.needs_recovery_attention()
                || h.effective_penalty_score(now_inst) > 1e-6
                || matches!(h.last_health, Some(RuntimeDualHealth::Degraded))
        });
        let stability_tier = if runtime_degraded_or_unstable
            || node_instability_tier_at(Some(snap), now_utc) > 0
            || snap.recent_google_dirty_count > 0
        {
            1u8
        } else {
            0u8
        };

        let eff_lat = effective_latency_ms(&n.id, Some(snap));
        let latency_tier = match eff_lat {
            Some(ms) if ms < POOL_MAINT_RELAY_REF_LOW_LATENCY_MS => 0u8,
            Some(ms) if ms >= POOL_MAINT_RELAY_REF_HIGH_LATENCY_MS => 2u8,
            _ => 1u8,
        };
        let region_rank = if is_remote_non_preferred_ref_region(n) {
            1u8
        } else {
            0u8
        };
        let group_pref_rank = if is_preferred_route_member {
            if age_secs <= POOL_MAINT_RELAY_REF_FRESH_ACTIVE_SECS {
                0u8
            } else if age_secs <= POOL_MAINT_RELAY_REF_MAX_OUTSIDE_AGE_SECS {
                1u8
            } else {
                3u8
            }
        } else {
            2u8
        };

        let down_bonus = snap
            .down_mbps
            .filter(|v| v.is_finite() && *v > 0.0)
            .unwrap_or(0.0)
            .min(50.0)
            * 0.5;
        let non_anytls_bonus = if !n.protocol.eq_ignore_ascii_case("anytls")
            && up >= 15.0
            && snap.down_mbps.is_some_and(|d| d.is_finite() && d >= 10.0)
        {
            25.0
        } else {
            0.0
        };
        let speed_score = up.min(100.0) + down_bonus + non_anytls_bonus;
        let cand = StrongRefCandidate {
            stability_tier,
            latency_tier,
            region_rank,
            group_pref_rank,
            speed_score,
            latency_sort_ms: eff_lat.unwrap_or(f64::INFINITY),
            node: n,
        };

        let is_better = match &best_fast {
            None => true,
            Some(cur) => {
                (
                    cand.stability_tier,
                    cand.latency_tier,
                    cand.region_rank,
                    cand.group_pref_rank,
                )
                    .cmp(&(
                        cur.stability_tier,
                        cur.latency_tier,
                        cur.region_rank,
                        cur.group_pref_rank,
                    ))
                    .then_with(|| cur.speed_score.total_cmp(&cand.speed_score))
                    .then_with(|| cand.latency_sort_ms.total_cmp(&cur.latency_sort_ms))
                    .then_with(|| cand.node.id.cmp(&cur.node.id))
                    .is_lt()
            }
        };
        if is_better {
            best_fast = Some(cand);
        }
    }

    if let Some(best) = best_fast {
        return Some(best.node.clone());
    }

    // Three-tier fallback path:
    // 1. Prefer eligible non-runtime-blocked nodes with NO known degraded snapshot at any age.
    // 2. If none remain, allow non-runtime-blocked nodes whose bad snapshot expired (> 6h old).
    // 3. If all eligible nodes have recent (<6h) bad snapshots AND we are in all-degraded recovery
    //    mode (`allow_degraded_fallback_for_recovery`), fall back to any eligible non-chained node
    //    so recovery can never deadlock permanently (batch reference guard still protects DB).
    let is_any_degraded_ref = |snap: &ProbeSnapshot| -> bool {
        !snap.ok
            || snap.per_probe_ok.get("builtin_upload") == Some(&false)
            || snap.per_probe_ok.get("builtin_download") == Some(&false)
            || snap
                .up_mbps
                .is_some_and(|u| !u.is_finite() || u < POOL_MAINT_RELAY_REF_FALLBACK_MIN_UP_MBPS)
            || is_known_half_dead_down(snap)
    };
    let is_recently_degraded_ref = |snap: &ProbeSnapshot| -> bool {
        let recent = relay_ref_fallback_bad_age_secs(snap, now_utc)
            .is_none_or(|age| age <= POOL_MAINT_RELAY_REF_RECENT_BAD_AGE_SECS);
        recent && is_any_degraded_ref(snap)
    };
    let prefer_healthy_low_latency_subset = |pool: Vec<ProxyNode>| -> Vec<ProxyNode> {
        let preferred: Vec<ProxyNode> = pool
            .iter()
            .filter(|n| {
                !is_remote_non_preferred_ref_region(n)
                    && effective_latency_ms(&n.id, snaps.get(&n.id))
                        .is_none_or(|ms| ms < POOL_MAINT_RELAY_REF_HIGH_LATENCY_MS)
                    && health_pool
                        .and_then(|hp| hp.get(&n.id))
                        .is_none_or(|h| !matches!(h.last_health, Some(RuntimeDualHealth::Degraded)))
            })
            .cloned()
            .collect();
        if !preferred.is_empty() {
            preferred
        } else {
            pool
        }
    };

    let tier1_never_degraded: Vec<ProxyNode> = nodes
        .iter()
        .filter(|n| {
            is_eligible_ref(n)
                && !is_runtime_blocked(&n.id)
                && snaps.get(&n.id).is_none_or(|s| !is_any_degraded_ref(s))
        })
        .cloned()
        .collect();
    let fallback_pool = if !tier1_never_degraded.is_empty() {
        prefer_healthy_low_latency_subset(tier1_never_degraded)
    } else {
        let tier2_expired_bad_ok: Vec<ProxyNode> = nodes
            .iter()
            .filter(|n| {
                is_eligible_ref(n)
                    && !is_runtime_blocked(&n.id)
                    && snaps
                        .get(&n.id)
                        .is_none_or(|s| !is_recently_degraded_ref(s))
            })
            .cloned()
            .collect();
        if !tier2_expired_bad_ok.is_empty() {
            prefer_healthy_low_latency_subset(tier2_expired_bad_ok)
        } else if allow_degraded_fallback_for_recovery {
            let eligible_any: Vec<ProxyNode> = nodes
                .iter()
                .filter(|n| is_eligible_ref(n))
                .cloned()
                .collect();
            if eligible_any.is_empty() {
                return None;
            }
            eligible_any
        } else {
            return None;
        }
    };

    commands::select_comparison_overseas_node(
        groups,
        &fallback_pool,
        route_mode,
        active_single_node_id,
        effective_active_group_id,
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
    last_preaccel_return_by_group: &mut HashMap<String, Instant>,
    last_fallback_return_by_group: &mut HashMap<String, Instant>,
    relay_cursor: &mut usize,
    fast_preaccel_return_filter: Option<&HashSet<String>>,
) -> (bool, HashSet<String>) {
    let cfg = st.snapshot_config();
    // Strict Direct-mode early exit: never fire background relay or node traffic when Direct.
    if cfg.proxy_mode == ProxyMode::Direct {
        return (true, HashSet::new());
    }

    let now_utc = Utc::now();
    let now_inst = Instant::now();
    let health_pool = st.snapshot_node_health_pool();
    // Capture `initial_routing_ver` AND `live_topology` from the exact same generation BEFORE
    // deriving `primary_gid`, `active_group_specs`, and `primary_active_node_ids_set` (#5).
    // Under `RouteTargetMode::Single`, `resolve_primary_non_chain_group_id` strictly returns `None`
    // while `independent_routing == true` split groups still receive L2 maintenance & failover guard.
    let (initial_routing_ver, live_topology) = st.routing_snapshot();
    let preaccel_live_healthy = is_domestic_preaccel_live_healthy(st, &cfg);

    let (
        primary_gid,
        active_group_specs,
        all_nodes,
        all_groups,
        all_subs,
        all_snaps,
        custom_snaps,
        probe_defs,
        host_affinities,
    ) = {
        let Ok(db) = st.storage.lock() else {
            return (false, HashSet::new());
        };
        let nodes = db.list_nodes().unwrap_or_default();
        let groups = db.list_multi_groups().unwrap_or_default();
        let subs = db.list_subscriptions().unwrap_or_default();
        let defs = db.list_probe_definitions().unwrap_or_default();
        let node_ids: Vec<String> = nodes.iter().map(|n| n.id.clone()).collect();
        let snaps = db
            .get_probe_snapshots_batch(&node_ids, None)
            .unwrap_or_default();
        let custom_snaps = load_custom_primary_probe_snaps(&db, &node_ids, &groups);
        let affinities = db.list_host_relay_affinities().ok();

        let primary_gid = resolve_primary_non_chain_group_id(&cfg, &groups, &nodes, &live_topology);

        let mut specs: Vec<(MultiGroup, ProxyNode, Vec<AccountGuardService>)> = Vec::new();
        let mut seen_gids: HashSet<String> = HashSet::new();
        for g in &groups {
            let is_primary = primary_gid.as_deref() == Some(g.id.as_str());
            if !should_include_group_in_l2_maintenance(g, is_primary, &nodes, Some(&live_topology))
                || !seen_gids.insert(g.id.clone())
            {
                continue;
            }
            if let Some(filter) = fast_preaccel_return_filter
                && !filter.contains(&g.id)
            {
                continue;
            }
            // Never touch or implicitly revive a strictly circuit-broken (`REJECT`) group.
            if g.state == MultiGroupState::CircuitOpen {
                continue;
            }
            if let Some(active) = commands::resolve_valid_group_active_node(g, &nodes) {
                let req_svcs = resolve_pool_group_required_services(
                    is_primary,
                    g,
                    &cfg.account_guard.protected_services,
                );
                specs.push((g.clone(), active.clone(), req_svcs));
            }
        }
        (
            primary_gid,
            specs,
            nodes,
            groups,
            subs,
            snaps,
            custom_snaps,
            defs,
            affinities,
        )
    };

    let all_node_by_id: HashMap<&str, &ProxyNode> =
        all_nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let preaccel_return_group_ids: HashSet<String> = if preaccel_live_healthy {
        active_group_specs
            .iter()
            .filter(|(g, active, _)| {
                !live_topology.chain_only_group_ids.contains(&g.id)
                    && !live_topology.chain_group_dependents.contains_key(&g.id)
                    && !is_cheap_multiplier_priority_formula(&g.formula_expr)
                    && matches!(
                        g.mode,
                        MultiGroupMode::StickyBest | MultiGroupMode::ConditionalPool
                    )
                    && g.active_node_id.as_deref().map(str::trim) == Some(active.id.as_str())
                    && st.is_group_active_auto_failover(&g.id, &active.id)
                    && is_unaccelerated_fallback_active(
                        active,
                        &all_node_by_id,
                        &live_topology,
                        &all_groups,
                        preaccel_live_healthy,
                    )
            })
            .map(|(g, _, _)| g.id.clone())
            .collect()
    } else {
        HashSet::new()
    };

    let fallback_return_group_ids: HashSet<String> = active_group_specs
        .iter()
        .filter(|(g, active, _)| {
            !live_topology.chain_only_group_ids.contains(&g.id)
                && !live_topology.chain_group_dependents.contains_key(&g.id)
                && matches!(
                    g.mode,
                    MultiGroupMode::StickyBest | MultiGroupMode::ConditionalPool
                )
                && g.active_node_id.as_deref().map(str::trim) == Some(active.id.as_str())
                && g.is_active_in_fallback_mode()
                && st.is_group_active_auto_failover(&g.id, &active.id)
        })
        .map(|(g, _, _)| g.id.clone())
        .collect();

    let switch_cooldowns_by_group: HashMap<String, HashSet<String>> = active_group_specs
        .iter()
        .map(|(g, _, _)| {
            (
                g.id.clone(),
                st.active_recently_switched_out_for_group(&g.id, now_inst),
            )
        })
        .collect();
    let recent_departures_by_group: HashMap<String, HashSet<String>> = active_group_specs
        .iter()
        .map(|(g, _, _)| {
            (
                g.id.clone(),
                st.active_recent_failover_departures_for_group(&g.id, now_inst),
            )
        })
        .collect();

    let active_node_ids_set: HashSet<String> = active_group_specs
        .iter()
        .map(|(_, active, _)| active.id.clone())
        .collect();
    // Strictly isolate the primary routing group's active node(s) for global domestic-preaccel
    // upload-stall escalation so auxiliary independent-routing groups (e.g. a dedicated niche
    // region group for one browser) never trigger global domestic relay E2E/speed audits.
    let primary_active_node_ids_set: HashSet<String> = active_group_specs
        .iter()
        .filter(|(g, _, _)| primary_gid.as_deref() == Some(g.id.as_str()))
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
    let target_nodes = select_l2_maintenance_candidates_with_return_priorities_with_subs(
        &active_refs,
        &maint_nodes,
        &all_nodes,
        &all_groups,
        &all_snaps,
        Some(&custom_snaps),
        Some(&health_pool),
        Some(&live_topology),
        &preaccel_return_group_ids,
        &fallback_return_group_ids,
        &switch_cooldowns_by_group,
        &recent_departures_by_group,
        cfg.account_guard.stale_snapshot_min,
        now_inst,
        now_utc,
        POOL_MAINT_STALE_SPEED_SECS,
        POOL_MAINT_MAX_NODES_PER_RUN,
        Some(&all_subs),
    );

    let mut fresh_samples: HashMap<String, SustainedUploadSample> = HashMap::new();
    let mut blocked_l2_node_ids: HashSet<String> = HashSet::new();
    let mut yielded_early = false;
    let mut switched_group_ids: HashSet<String> = HashSet::new();

    if !target_nodes.is_empty() {
        let extra_candidates = st.extra_binary_candidates();
        let Ok(resolution) = resolve_mihomo_binary(&cfg, &st.paths, &extra_candidates, false) else {
            return (false, HashSet::new());
        };
        let Some(mihomo_bin) = resolution.path else {
            return (false, HashSet::new());
        };
        let temp_root = st.paths.runtime_dir.join("probe_sandbox");
        if std::fs::create_dir_all(&temp_root).is_err() {
            return (false, HashSet::new());
        }

        let Ok(_iso_guard) = st.isolated_probe_lock.try_lock() else {
            return (false, HashSet::new());
        };
        let (cancel_tx, mut cancel_rx) = tokio::sync::watch::channel(false);
        let watcher = spawn_yield_watcher(app, cancel_tx.clone());
        if let Ok(mut slot) = st.pool_maintenance_cancel_tx.lock() {
            *slot = Some(cancel_tx);
        }
        let _cancel_slot_guard = PoolMaintCancelSlotGuard { st };

        if should_yield_background_maintenance(st, &cancel_rx) {
            watcher.abort();
            return (false, HashSet::new());
        }

        let (mut preaccel_relays, mut dispatch_strategy) = load_preaccel_probe_plan(st, &cfg);
        let live_guidance = st
            .chain_runtime
            .live_preaccel_relay_guidance(POOL_MAINT_LIVE_PREACCEL_GUIDANCE_MAX_AGE);
        let last_known_degraded_direct = st.chain_runtime.last_known_degraded_direct();
        if last_known_degraded_direct
            || live_guidance.as_ref().is_some_and(|g| g.degraded_direct)
        {
            preaccel_relays.clear();
        } else if cfg.preaccel.enabled && live_guidance.is_some() {
            let raw_enabled = st
                .storage
                .lock()
                .ok()
                .and_then(|db| db.list_preaccel_relays(true).ok())
                .unwrap_or_default();
            let (aligned_relays, aligned_strategy) = align_pool_maintenance_probe_relays(
                &cfg,
                raw_enabled,
                last_known_degraded_direct,
                live_guidance.as_ref(),
            );
            preaccel_relays = aligned_relays;
            dispatch_strategy = aligned_strategy;
        }
        let effective_target_nodes = filter_pool_maintenance_nodes_for_degraded_direct(
            &target_nodes,
            cfg.preaccel.enabled,
            preaccel_relays.is_empty(),
            &all_node_by_id,
            &live_topology,
            &all_groups,
        );
        if cfg.preaccel.enabled
            && preaccel_relays.is_empty()
            && effective_target_nodes.len() < target_nodes.len()
        {
            tracing::debug!(
                skipped = target_nodes.len() - effective_target_nodes.len(),
                remaining = effective_target_nodes.len(),
                "skipped domestic-preaccel nodes during degraded_direct pool maintenance to avoid bare-direct snapshot pollution"
            );
        }
        let bucket_inputs: Vec<(ProxyNode, ())> = effective_target_nodes
            .iter()
            .map(|node| (node.clone(), ()))
            .collect();
        let buckets = if bucket_inputs.is_empty() {
            Vec::new()
        } else {
            partition_probe_nodes_with_chain_affinity(
                &bucket_inputs,
                &all_nodes,
                &all_groups,
                &preaccel_relays,
                dispatch_strategy,
                cfg.preaccel.skip_443_native,
                host_affinities.as_ref(),
            )
        };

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

        struct PendingNodeMaintenanceWrite {
            node_id: String,
            obs: PreaccelNodeSpeedSampleObs,
            uses_global_preaccel: bool,
            recs: Vec<ProbeResultRecord>,
            sample: SustainedUploadSample,
            is_primary_active: bool,
            up_ok: bool,
            up_mbps: Option<f64>,
            down_mbps: Option<f64>,
            summary_entry: String,
        }

        let mut any_written = false;
        let mut probed_summary: Vec<String> = Vec::new();
        let initial_topology = live_topology.clone();
        let maint_node_by_id: HashMap<&str, &ProxyNode> =
            all_nodes.iter().map(|n| (n.id.as_str(), n)).collect();
        let mut notified_preaccel_upload_stall = false;

        for bucket in buckets {
            if should_yield_background_maintenance(st, &cancel_rx) {
                yielded_early = true;
                break;
            }
            let bucket_has_relays = !bucket.relays.is_empty();
            let mut pending_preaccel_writes: Vec<PendingNodeMaintenanceWrite> = Vec::new();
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

                // First-hand active upload stall signal: when the PRIMARY routing group's active
                // node traversing the global domestic pre-acceleration domain completes its upload
                // probe with total failure (`!up_rec.ok`, strictly AFTER completion and NOT
                // preempted by `cancel_rx`) while routing version stayed unchanged and the host is
                // not in a local DIRECT outage, immediately alert `preaccel_guard` for a read-only
                // A/B check & throughput audit BEFORE the download phase. Auxiliary independent
                // groups (e.g. single-app/niche region groups) are intentionally excluded so a
                // remote niche node never triggers global relay speed checks.
                if !notified_preaccel_upload_stall
                    && should_trigger_preaccel_upload_stall_review(
                        primary_active_node_ids_set.contains(&node.id),
                        up_rec.ok,
                        bucket_has_relays,
                        cfg.preaccel.enabled,
                        cfg.preaccel.auto_failover,
                        cfg.proxy_mode == catcloud_core::models::ProxyMode::Direct,
                        st.is_routing_version(initial_routing_ver),
                        st.chain_runtime.last_known_degraded_direct(),
                        st.has_local_network_suppression(),
                        crate::watchdog::node_uses_global_domestic_preaccel(
                            node,
                            &maint_node_by_id,
                            &initial_topology,
                            &all_groups,
                        ),
                    )
                {
                    let active_relay_hint = st
                        .chain_runtime
                        .live_preaccel_relay_guidance(POOL_MAINT_LIVE_PREACCEL_GUIDANCE_MAX_AGE)
                        .and_then(|g| g.active_relay_name);
                    st.request_preaccel_suspect_e2e_check();
                    st.request_active_relay_throughput_audit(active_relay_hint, false);
                    notified_preaccel_upload_stall = true;
                    let node_display_name = format_disambiguated_node_name_for_log(
                        &node.id,
                        &all_nodes,
                        &all_subs,
                        Some(&initial_topology.node_names),
                    );
                    st.log_app_event(
                        "info",
                        "后台体检",
                        &format!(
                            "错峰体检实测现役国内提速节点「{node_display_name}」上行失速/超时，已立即联动国内提速看门狗执行端到端轻检与定向吞吐复核",
                        ),
                    );
                }

                let mut dl_rec = if !should_yield_background_maintenance(st, &cancel_rx) {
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

                // If an active node's download looks severely collapsed (`< 2.0 Mbps` or failed),
                // run ONE confirmation 2 MiB download check before declaring `confirmed_slow_down`
                // so a momentary blip never causes a spurious switch, while a sustained 66 KB/s
                // collapse (including dual-slow nodes) is rescued promptly. Never persist an
                // unconfirmed slow/failed `dl_rec` when preempted mid-recheck.
                let mut confirmed_slow_down = false;
                if !yielded_early && active_node_ids_set.contains(&node.id) {
                    let dl_initially_slow = dl_rec.as_ref().is_some_and(|d| {
                        !d.ok
                            || d.down_mbps.is_none_or(|v| {
                                !v.is_finite() || v < POOL_MAINT_SUSTAINED_SLOW_DOWN_MBPS
                            })
                    });
                    if dl_initially_slow {
                        if should_yield_background_maintenance(st, &cancel_rx) {
                            yielded_early = true;
                            dl_rec = None;
                        } else {
                            let recheck_dl = tokio::select! {
                                biased;
                                _ = cancel_rx.wait_for(|&c| c) => {
                                    yielded_early = true;
                                    None
                                }
                                rec = run_download_probe_with_config(&client, &node.id, &dl_def, &dl_cfg) => Some(rec),
                            };
                            if let Some(rd) = recheck_dl {
                                let recheck_slow = !rd.ok
                                    || rd.down_mbps.is_none_or(|v| {
                                        !v.is_finite() || v < POOL_MAINT_SUSTAINED_SLOW_DOWN_MBPS
                                    });
                                if recheck_slow {
                                    confirmed_slow_down = true;
                                }
                                dl_rec = Some(rd);
                            } else {
                                // Preempted mid-confirmation -> drop unconfirmed slow/failed record.
                                dl_rec = None;
                            }
                        }
                    }
                }

                // Build completed upload + download write bundle.
                let mut recs = vec![up_rec.clone()];
                if let Some(ref d) = dl_rec {
                    recs.push(d.clone());
                }
                let down_ok = dl_rec.as_ref().is_some_and(|d| d.ok);
                let down_mbps = dl_rec
                    .as_ref()
                    .and_then(|d| d.down_mbps.filter(|v| d.ok && v.is_finite() && *v > 0.0));
                let sample = SustainedUploadSample {
                    ok: up_rec.ok,
                    up_mbps: up_rec.up_mbps,
                    down_ok,
                    down_mbps,
                    latency_ms: up_rec.latency_ms,
                    confirmed_slow,
                    confirmed_slow_down,
                };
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
                let node_display_name = format_disambiguated_node_name_for_log(
                    &node.id,
                    &all_nodes,
                    &all_subs,
                    Some(&initial_topology.node_names),
                );
                let summary_entry = format!("{node_display_name}({up_txt}/{dl_txt})");

                let node_uses_preaccel_in_bucket = probe_node_traverses_domestic_preaccel(
                    bucket_has_relays,
                    node,
                    &maint_node_by_id,
                    &initial_topology,
                    &all_groups,
                );
                if node_uses_preaccel_in_bucket {
                    // Defer domestic-preaccel SQLite writes until the bucket finishes so a shared
                    // relay outage collapsing >= 2 distinct physical entry hosts (< 2.0 Mbps) can
                    // never poison historical high-speed node snapshots.
                    let entry_host = resolve_node_physical_entry_host(
                        node,
                        &maint_node_by_id,
                        &initial_topology,
                        &all_groups,
                    );
                    let prior_up_mbps = all_snaps
                        .get(&node.id)
                        .and_then(|s| s.up_mbps)
                        .filter(|v| v.is_finite() && *v > 0.0);
                    let uses_global_preaccel = crate::watchdog::node_uses_global_domestic_preaccel(
                        node,
                        &maint_node_by_id,
                        &initial_topology,
                        &all_groups,
                    );
                    pending_preaccel_writes.push(PendingNodeMaintenanceWrite {
                        node_id: node.id.clone(),
                        obs: PreaccelNodeSpeedSampleObs {
                            entry_host,
                            up_ok: up_rec.ok,
                            up_mbps: up_rec.up_mbps,
                            prior_up_mbps,
                        },
                        uses_global_preaccel,
                        recs,
                        sample,
                        is_primary_active: primary_active_node_ids_set.contains(&node.id),
                        up_ok: up_rec.ok,
                        up_mbps: up_rec.up_mbps,
                        down_mbps,
                        summary_entry,
                    });
                } else {
                    // Unaccelerated direct nodes persist immediately without domestic-preaccel guard.
                    if let Ok(mut db) = st.storage.lock() {
                        if db.insert_probe_results_batch(&recs).is_ok() {
                            any_written = true;
                            let _ = db.prune_old_probe_results(POOL_MAINT_PRUNE_KEEP_PER_PROBE);
                        }
                    }
                    fresh_samples.insert(node.id.clone(), sample);
                    if primary_active_node_ids_set.contains(&node.id)
                        && st.is_routing_version(initial_routing_ver)
                    {
                        let soft_up = up_rec
                            .up_mbps
                            .filter(|v| up_rec.ok && v.is_finite() && *v > 0.0);
                        if !up_rec.ok
                            || soft_up
                                .is_some_and(|v| v < crate::watchdog::WATCHDOG_CHRONIC_L2_SOFT_UP_MBPS)
                        {
                            st.record_active_l2_degradation_hint(&node.id, soft_up, down_mbps);
                        } else if soft_up.is_some() {
                            st.clear_active_l2_degradation_hint(&node.id);
                        }
                    }
                    probed_summary.push(summary_entry);
                }

                if yielded_early {
                    break;
                }
            }

            // Flush or abort buffered domestic-preaccel node writes for this bucket.
            if !pending_preaccel_writes.is_empty() {
                let obs_batch: Vec<PreaccelNodeSpeedSampleObs> = pending_preaccel_writes
                    .iter()
                    .map(|p| p.obs.clone())
                    .collect();
                if should_abort_dirty_preaccel_node_speed_writes(&obs_batch) {
                    for pending in &pending_preaccel_writes {
                        blocked_l2_node_ids.insert(pending.node_id.clone());
                    }
                    let distinct_hosts: HashSet<String> = obs_batch
                        .iter()
                        .map(|o| o.entry_host.trim().to_ascii_lowercase())
                        .filter(|h| !h.is_empty())
                        .collect();
                    let blocked_entries: Vec<String> = pending_preaccel_writes
                        .iter()
                        .map(|p| p.summary_entry.clone())
                        .collect();
                    let has_global_preaccel_evidence = pending_preaccel_writes
                        .iter()
                        .any(|p| p.uses_global_preaccel);
                    let notified_global_now = should_notify_global_preaccel_audit_on_dirty_write(
                        has_global_preaccel_evidence,
                        notified_preaccel_upload_stall,
                        cfg.preaccel.enabled,
                        cfg.preaccel.auto_failover,
                        cfg.proxy_mode == ProxyMode::Direct,
                        st.is_routing_version(initial_routing_ver),
                        st.has_local_network_suppression(),
                    );
                    if notified_global_now {
                        let active_relay_hint = st
                            .chain_runtime
                            .live_preaccel_relay_guidance(POOL_MAINT_LIVE_PREACCEL_GUIDANCE_MAX_AGE)
                            .and_then(|g| g.active_relay_name);
                        st.request_preaccel_suspect_e2e_check();
                        st.request_active_relay_throughput_audit(active_relay_hint, false);
                        notified_preaccel_upload_stall = true;
                    }
                    let audit_note = if has_global_preaccel_evidence {
                        "并联动提速看门狗复核"
                    } else {
                        "（仅涉及亲和独立中转池，未触发全局提速复核）"
                    };
                    st.log_app_event(
                        "warning",
                        "后台体检",
                        &format!(
                            "国内提速错峰体检防脏写拦截：{} 个节点（覆盖 {} 个独立物理入口主机）全部上行失速或低于 {:.1} Mbps 且存在历史高速快照，疑似共享国内中转劣化，已跳过本批落库与样本覆盖{audit_note}：{}",
                            pending_preaccel_writes.len(),
                            distinct_hosts.len(),
                            POOL_MAINT_DIRTY_PREACCEL_COLLAPSE_UP_MBPS,
                            blocked_entries.join("、"),
                        ),
                    );
                } else {
                    let mut kept_writes: Vec<PendingNodeMaintenanceWrite> =
                        Vec::with_capacity(pending_preaccel_writes.len());
                    let mut skipped_preempted: Vec<String> = Vec::new();
                    for pending in pending_preaccel_writes {
                        if should_skip_preempted_unverified_preaccel_collapse(
                            yielded_early,
                            &obs_batch,
                            &pending.obs,
                        ) {
                            blocked_l2_node_ids.insert(pending.node_id.clone());
                            skipped_preempted.push(pending.summary_entry);
                        } else {
                            kept_writes.push(pending);
                        }
                    }
                    if !skipped_preempted.is_empty() {
                        st.log_app_event(
                            "info",
                            "后台体检",
                            &format!(
                                "国内提速错峰体检因抢占提前让路仅测得单入口样本，已跳过覆盖存在历史高速快照的孤立失速/低速样本：{}",
                                skipped_preempted.join("、"),
                            ),
                        );
                    }
                    let batch_recs: Vec<ProbeResultRecord> = kept_writes
                        .iter()
                        .flat_map(|p| p.recs.iter().cloned())
                        .collect();
                    if !batch_recs.is_empty()
                        && let Ok(mut db) = st.storage.lock()
                        && db.insert_probe_results_batch(&batch_recs).is_ok()
                    {
                        any_written = true;
                        let _ = db.prune_old_probe_results(POOL_MAINT_PRUNE_KEEP_PER_PROBE);
                    }
                    for pending in kept_writes {
                        fresh_samples.insert(pending.node_id.clone(), pending.sample);
                        if pending.is_primary_active && st.is_routing_version(initial_routing_ver) {
                            let soft_up = pending
                                .up_mbps
                                .filter(|v| pending.up_ok && v.is_finite() && *v > 0.0);
                            if !pending.up_ok
                                || soft_up.is_some_and(|v| {
                                    v < crate::watchdog::WATCHDOG_CHRONIC_L2_SOFT_UP_MBPS
                                })
                            {
                                st.record_active_l2_degradation_hint(
                                    &pending.node_id,
                                    soft_up,
                                    pending.down_mbps,
                                );
                            } else if soft_up.is_some() {
                                st.clear_active_l2_degradation_hint(&pending.node_id);
                            }
                        }
                        probed_summary.push(pending.summary_entry);
                    }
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

    // Evaluate optional slow-active switch if an explicitly active node in a healthy
    // group was double-confirmed severely upload/download-throttled while a Tier-0 clean standby
    // passing all group gates measures >= 10 Mbps (>= 3x). Honors `group.switch_mode`
    // (`close_old_override = None`, so `ForceCloseOld` drains legacy slow streams while
    // `GracefulNewOnly` preserves them) and never checks main-core `/traffic` right
    // after our own probe just pushed 2 MiB through TUN-DIRECT.
    if !yielded_early && !active_group_specs.is_empty() {
        let refreshed_state = st.storage.lock().ok().and_then(|db| {
            let groups_s = db.list_multi_groups().ok()?;
            let nodes_s = db.list_nodes().ok()?;
            let ids: Vec<String> = nodes_s.iter().map(|n| n.id.clone()).collect();
            let default_s = db.get_probe_snapshots_batch(&ids, None).ok()?;
            let custom_s = load_custom_primary_probe_snaps(&db, &ids, &groups_s);
            let subs_s = db.list_subscriptions().ok()?;
            Some((groups_s, nodes_s, default_s, custom_s, subs_s))
        });
        let Some((latest_groups, latest_nodes, latest_snaps, latest_custom_snaps, latest_subs)) =
            refreshed_state
        else {
            tracing::warn!(
                "pool maintenance failed to reload fresh storage state after async L2 probing; skipping automatic switches for this pass"
            );
            return (false, switched_group_ids);
        };
        let latest_node_by_id: HashMap<&str, &ProxyNode> =
            latest_nodes.iter().map(|n| (n.id.as_str(), n)).collect();
        let latest_group_by_id: HashMap<&str, &MultiGroup> =
            latest_groups.iter().map(|g| (g.id.as_str(), g)).collect();
        let latest_pool = st.snapshot_node_health_pool();
        let (_, latest_topology) = st.routing_snapshot();
        let latest_preaccel_cfg = st.snapshot_config();
        let latest_primary_gid = resolve_primary_non_chain_group_id(
            &latest_preaccel_cfg,
            &latest_groups,
            &latest_nodes,
            &latest_topology,
        );
        let latest_preaccel_healthy = is_domestic_preaccel_live_healthy(st, &latest_preaccel_cfg);
        let now_switch_inst = Instant::now();
        let now_switch_utc = Utc::now();
        let blocked_ref = (!blocked_l2_node_ids.is_empty()).then_some(&blocked_l2_node_ids);

        for (initial_group, initial_active_node, _initial_required_services) in &active_group_specs {
            // Re-read the freshest group, routing scope, required services, and active node after
            // async L2 probing so user edits mid-probe (including toggling `independent_routing`,
            // mode, active node, or fallback roles) are immediately honored.
            let Some(&group) = latest_group_by_id.get(initial_group.id.as_str()) else {
                continue;
            };
            let latest_is_primary = latest_primary_gid.as_deref() == Some(group.id.as_str());
            if !should_include_group_in_l2_maintenance(
                group,
                latest_is_primary,
                &latest_nodes,
                Some(&latest_topology),
            ) {
                continue;
            }
            if group.mode == MultiGroupMode::Manual
                || group.state == MultiGroupState::CircuitOpen
            {
                continue;
            }
            let latest_required_services = resolve_pool_group_required_services(
                latest_is_primary,
                group,
                &latest_preaccel_cfg.account_guard.protected_services,
            );
            let required_services = &latest_required_services;
            let Some(active_node) = group
                .active_node_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s == initial_active_node.id.as_str())
                .and_then(|aid| latest_node_by_id.get(aid).copied())
                .filter(|n| n.enabled)
            else {
                continue;
            };
            let group_snaps = snaps_for_group(group, &latest_snaps, &latest_custom_snaps);
            let slow_cool_dur = Duration::from_secs(
                group
                    .cooldown_sec
                    .max(POOL_MAINT_SLOW_SWITCH_COOLDOWN_SECS),
            );
            let preaccel_cool_dur = Duration::from_secs(
                group
                    .cooldown_sec
                    .max(POOL_MAINT_PREACCEL_RETURN_COOLDOWN_SECS),
            );
            let fallback_cool_dur = Duration::from_secs(
                group
                    .cooldown_sec
                    .max(POOL_MAINT_FALLBACK_RETURN_COOLDOWN_SECS),
            );
            let auto_elapsed = st.group_last_auto_switch_elapsed(&group.id);
            let slow_cooldown_blocked = last_slow_switch_by_group
                .get(&group.id)
                .is_some_and(|t| now_switch_inst.saturating_duration_since(*t) < slow_cool_dur)
                || auto_elapsed.is_some_and(|elapsed| elapsed < slow_cool_dur);
            let preaccel_cooldown_blocked = last_preaccel_return_by_group
                .get(&group.id)
                .is_some_and(|t| now_switch_inst.saturating_duration_since(*t) < preaccel_cool_dur)
                || auto_elapsed.is_some_and(|elapsed| elapsed < preaccel_cool_dur);
            let fallback_cooldown_blocked = last_fallback_return_by_group
                .get(&group.id)
                .is_some_and(|t| now_switch_inst.saturating_duration_since(*t) < fallback_cool_dur)
                || auto_elapsed.is_some_and(|elapsed| elapsed < fallback_cool_dur);
            if slow_cooldown_blocked && preaccel_cooldown_blocked && fallback_cooldown_blocked {
                continue;
            }
            let switch_cooldowns =
                st.active_recently_switched_out_for_group(&group.id, now_switch_inst);
            let recent_departures =
                st.active_recent_failover_departures_for_group(&group.id, now_switch_inst);
            let (effective_switch_nodes, exclusion) = commands::effective_nodes_for_group_selection(
                group,
                &latest_nodes,
                &latest_subs,
                &latest_groups,
                now_switch_utc,
            );
            // Enforce the all-excluded fallback gate BEFORE EVERY automatic switch branch (#12):
            // when every member's subscription is exhausted/expired or chain-broken, never use the
            // all-excluded fallback list as evidence to perform automatic switches.
            if exclusion.all_excluded_fallback {
                continue;
            }

            let active_is_auto = st.is_group_active_auto_failover(&group.id, &active_node.id);
            let active_is_fallback = group.is_fallback_member(&active_node.id);
            // Respect user-selected fallback seat across ALL four maintenance branches.
            if is_group_active_manual_fallback(group, &active_node.id, active_is_auto) {
                continue;
            }

            // Branch 0 (highest priority when active sits on an auto-failed-over in-group fallback
            // seat): gracefully migrate new traffic back to a recovered primary seat without
            // severing existing streams (`close_old_override = Some(false)`).
            if !fallback_cooldown_blocked
                && active_is_fallback
                && !latest_topology.chain_only_group_ids.contains(&group.id)
                && !latest_topology
                    .chain_group_dependents
                    .contains_key(&group.id)
                && let Some(fb_dec) = decide_fallback_member_return_smooth_switch_with_subs(
                    group,
                    active_node,
                    &effective_switch_nodes,
                    &latest_nodes,
                    &latest_groups,
                    group_snaps,
                    &fresh_samples,
                    Some(&latest_pool),
                    active_is_auto,
                    required_services,
                    cfg.account_guard.stale_snapshot_min,
                    &switch_cooldowns,
                    &recent_departures,
                    blocked_ref,
                    now_switch_inst,
                    now_switch_utc,
                    Some(&latest_subs),
                )
            {
                if st.shutting_down.load(Ordering::SeqCst)
                    || st.probe_running.load(Ordering::SeqCst)
                    || st.account_guard_running.load(Ordering::SeqCst)
                {
                    break;
                }
                let guard = commands::GroupAutoSwitchGuard {
                    require_non_circuit_open: true,
                    require_active_auto_failover: true,
                    expected_active_is_fallback: Some(true),
                    expected_target_is_fallback: Some(false),
                };
                let switch_res =
                    commands::select_group_node_in_place_checked_with_origin_and_guard_internal(
                        app,
                        st,
                        group.id.clone(),
                        fb_dec.to_node_id.clone(),
                        Some(false),
                        Some(fb_dec.from_node_name.clone()),
                        group.active_node_id.as_deref(),
                        commands::SwitchOriginIntent::AutoReturnManual,
                        guard,
                    )
                    .await;
                match switch_res {
                    Ok(_) => {
                        switched_group_ids.insert(group.id.clone());
                        last_fallback_return_by_group.insert(group.id.clone(), Instant::now());
                        st.record_group_auto_switch(&group.id);
                        let extra_note = if fb_dec.recovered_from_recent_storm {
                            "，已通过新鲜双向满血复核"
                        } else if fb_dec.target_web_captcha_only {
                            "，干净家宽主力仅网页验证码"
                        } else {
                            ""
                        };
                        let msg = format!(
                            "分组「{}」保底回归主力：主力节点「{}」（↑{:.2}M / ↓{:.2}M{extra_note}）已恢复健康，已从组内保底席「{}」温和平滑回切（不断开存量连接）",
                            group.name,
                            fb_dec.to_node_name,
                            fb_dec.to_up_mbps,
                            fb_dec.to_down_mbps,
                            fb_dec.from_node_name,
                        );
                        st.log_app_event("info", "自动切优", &msg);
                        let wd_event = WatchdogDecisionEvent {
                            timestamp: Utc::now().to_rfc3339(),
                            group_id: group.id.clone(),
                            group_name: group.name.clone(),
                            trigger_reason: format!(
                                "主力席已恢复健康，自动离开组内保底席「{}」",
                                fb_dec.from_node_name
                            ),
                            action: "background_fallback_member_return".to_string(),
                            from_node_id: Some(fb_dec.from_node_id.clone()),
                            from_node_name: Some(fb_dec.from_node_name.clone()),
                            to_node_id: Some(fb_dec.to_node_id.clone()),
                            to_node_name: Some(fb_dec.to_node_name.clone()),
                            current_probe_summary: format!(
                                "保底席 -> 主力席（↑{:.2}M / ↓{:.2}M，温和不踢断旧连）",
                                fb_dec.to_up_mbps, fb_dec.to_down_mbps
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
                                "from_node": fb_dec.from_node_name,
                                "to_node": fb_dec.to_node_name,
                                "reason": format!(
                                    "主力节点已恢复（↑{:.1}M / ↓{:.1}M），已温和离开组内保底席（不断开存量连接）",
                                    fb_dec.to_up_mbps, fb_dec.to_down_mbps
                                ),
                            }),
                        );
                    }
                    Err(err)
                        if err.starts_with("ACTIVE_NODE_CHANGED")
                            || err.starts_with("MANUAL_GROUP_NO_AUTO_SWITCH")
                            || err.starts_with("ACTIVE_ORIGIN_CHANGED")
                            || err.starts_with("FALLBACK_ROLE_CHANGED")
                            || err.starts_with("GROUP_CIRCUIT_OPEN") =>
                    {
                        st.log_app_event(
                            "info",
                            "自动切优",
                            &format!("分组「{}」在提交前状态/角色已变更，跳过组内保底席回切主力", group.name),
                        );
                    }
                    Err(err) => {
                        tracing::debug!("pool maintenance fallback-return smooth switch failed: {err}");
                    }
                }
                continue;
            }

            if !slow_cooldown_blocked
                && let Some(decision) =
                    decide_slow_active_smooth_switch_with_subs_and_groups_and_origin(
                        group,
                        active_node,
                        &effective_switch_nodes,
                        group_snaps,
                        &fresh_samples,
                        Some(&latest_pool),
                        required_services,
                        cfg.account_guard.stale_snapshot_min,
                        &switch_cooldowns,
                        now_switch_inst,
                        now_switch_utc,
                        Some(&latest_subs),
                        Some(&latest_nodes),
                        Some(&latest_groups),
                        active_is_auto,
                        blocked_ref,
                    )
            {
                if st.shutting_down.load(Ordering::SeqCst)
                    || st.probe_running.load(Ordering::SeqCst)
                    || st.account_guard_running.load(Ordering::SeqCst)
                {
                    break;
                }

                let target_is_fallback = group.is_fallback_member(&decision.to_node_id);
                // Preserve `AutoFailover` provenance atomically inside `config_transition_lock`
                // if rescuing an auto-failed-over group onto another unaccelerated fallback OR
                // another in-group fallback seat so primary return remains armed.
                let still_unaccel_fallback = active_is_auto
                    && latest_node_by_id
                        .get(decision.to_node_id.as_str())
                        .is_some_and(|to_node| {
                            is_unaccelerated_fallback_active(
                                to_node,
                                &latest_node_by_id,
                                &latest_topology,
                                &latest_groups,
                                latest_preaccel_healthy,
                            )
                        });
                let slow_origin_intent =
                    if active_is_auto && (still_unaccel_fallback || target_is_fallback) {
                        commands::SwitchOriginIntent::AutoFailover
                    } else {
                        commands::SwitchOriginIntent::AutoReturnManual
                    };
                let guard = commands::GroupAutoSwitchGuard {
                    require_non_circuit_open: true,
                    require_active_auto_failover: active_is_fallback,
                    expected_active_is_fallback: Some(active_is_fallback),
                    expected_target_is_fallback: Some(target_is_fallback),
                };
                let close_old_override = if active_is_fallback && !target_is_fallback {
                    // Returning from an in-group fallback seat to a primary seat stays smooth
                    // without tearing down live streams even if the slow-active branch picked it.
                    Some(false)
                } else {
                    None
                };
                let keep_existing = matches!(close_old_override, Some(false))
                    || matches!(group.switch_mode, SwitchMode::GracefulNewOnly);
                let switch_res =
                    commands::select_group_node_in_place_checked_with_origin_and_guard_internal(
                        app,
                        st,
                        group.id.clone(),
                        decision.to_node_id.clone(),
                        close_old_override,
                        Some(decision.from_node_name.clone()),
                        group.active_node_id.as_deref(),
                        slow_origin_intent,
                        guard,
                    )
                    .await;

                match switch_res {
                    Ok(_) => {
                        switched_group_ids.insert(group.id.clone());
                        last_slow_switch_by_group.insert(group.id.clone(), Instant::now());
                        st.record_group_auto_switch(&group.id);
                        st.record_recently_switched_out(
                            &group.id,
                            &decision.from_node_id,
                            slow_cool_dur,
                        );
                        let (dir_label, active_desc, backup_desc, summary_text) =
                            match decision.slow_direction {
                                SlowSwitchDirection::Upload => {
                                    let a = decision
                                        .active_up_mbps
                                        .map(|v| format!("{v:.2} Mbps"))
                                        .unwrap_or_else(|| "连发超时/失速".to_string());
                                    let b = format!("持续上行 {:.2} Mbps", decision.backup_up_mbps);
                                    let s = format!(
                                        "原持续上行 {a} -> 热备 {:.2} Mbps",
                                        decision.backup_up_mbps
                                    );
                                    ("持续上行", a, b, s)
                                }
                                SlowSwitchDirection::Download => {
                                    let a = decision
                                        .active_down_mbps
                                        .map(|v| format!("{v:.2} Mbps"))
                                        .unwrap_or_else(|| "连发超时/失速".to_string());
                                    let b_dl = decision.backup_down_mbps.unwrap_or(0.0);
                                    let b = format!(
                                        "持续下行 {b_dl:.2} Mbps / 上行 {:.2} Mbps",
                                        decision.backup_up_mbps
                                    );
                                    let s = format!("原持续下行 {a} -> 热备 {b_dl:.2} Mbps");
                                    ("持续下行", a, b, s)
                                }
                            };
                        let conn_policy_desc = if keep_existing {
                            "不断开存量连接"
                        } else {
                            "已按组策略清理旧慢节点残留连接"
                        };
                        let msg = format!(
                            "分组「{}」后台{dir_label}体检二次确认现役节点「{}」严重限速（{active_desc}），已切换至已验净高速热备「{}」（{backup_desc}，{conn_policy_desc}）",
                            group.name,
                            decision.from_node_name,
                            decision.to_node_name,
                        );
                        st.log_app_event("warning", "后台体检", &msg);
                        let wd_event = WatchdogDecisionEvent {
                            timestamp: Utc::now().to_rfc3339(),
                            group_id: group.id.clone(),
                            group_name: group.name.clone(),
                            trigger_reason: format!(
                                "后台错峰{dir_label}体检二次确认现役限速（{active_desc}）"
                            ),
                            action: "background_sustained_speed_switch".to_string(),
                            from_node_id: Some(decision.from_node_id.clone()),
                            from_node_name: Some(decision.from_node_name.clone()),
                            to_node_id: Some(decision.to_node_id.clone()),
                            to_node_name: Some(decision.to_node_name.clone()),
                            current_probe_summary: summary_text,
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
                                "reason": format!("后台{dir_label}体检二次确认现役限速（{active_desc}），已切至高速热备（{conn_policy_desc}）"),
                            }),
                        );
                    }
                    Err(err)
                        if err.starts_with("ACTIVE_NODE_CHANGED")
                            || err.starts_with("MANUAL_GROUP_NO_AUTO_SWITCH")
                            || err.starts_with("ACTIVE_ORIGIN_CHANGED")
                            || err.starts_with("FALLBACK_ROLE_CHANGED")
                            || err.starts_with("GROUP_CIRCUIT_OPEN") =>
                    {
                        st.log_app_event(
                            "info",
                            "后台体检",
                            &format!("分组「{}」已手动切线、改角色或切为手动固定模式，跳过后台慢速平滑切优", group.name),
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
            if !slow_cooldown_blocked
                && let Some(cheap_dec) =
                    decide_cheaper_multiplier_smooth_switch_with_subs_and_groups_and_origin(
                        group,
                        active_node,
                        &effective_switch_nodes,
                        group_snaps,
                        &fresh_samples,
                        Some(&latest_pool),
                        required_services,
                        cfg.account_guard.stale_snapshot_min,
                        &switch_cooldowns,
                        now_switch_inst,
                        now_switch_utc,
                        Some(&latest_subs),
                        Some(&latest_nodes),
                        Some(&latest_groups),
                        active_is_auto,
                        blocked_ref,
                    )
            {
                if st.shutting_down.load(Ordering::SeqCst)
                    || st.probe_running.load(Ordering::SeqCst)
                    || st.account_guard_running.load(Ordering::SeqCst)
                {
                    break;
                }

                let target_is_fallback = group.is_fallback_member(&cheap_dec.to_node_id);
                let cheap_origin_intent = if active_is_auto && target_is_fallback {
                    commands::SwitchOriginIntent::AutoFailover
                } else {
                    commands::SwitchOriginIntent::AutoReturnManual
                };
                let guard = commands::GroupAutoSwitchGuard {
                    require_non_circuit_open: true,
                    require_active_auto_failover: active_is_fallback,
                    expected_active_is_fallback: Some(active_is_fallback),
                    expected_target_is_fallback: Some(target_is_fallback),
                };
                let switch_res =
                    commands::select_group_node_in_place_checked_with_origin_and_guard_internal(
                        app,
                        st,
                        group.id.clone(),
                        cheap_dec.to_node_id.clone(),
                        Some(false), // Graceful new-only: never disrupt active streams when returning to cheaper node.
                        Some(cheap_dec.from_node_name.clone()),
                        group.active_node_id.as_deref(),
                        cheap_origin_intent,
                        guard,
                    )
                    .await;

                match switch_res {
                    Ok(_) => {
                        switched_group_ids.insert(group.id.clone());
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
                                cheap_dec.from_multiplier,
                                cheap_dec.to_multiplier,
                                cheap_dec.to_up_mbps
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
                    Err(err)
                        if err.starts_with("ACTIVE_NODE_CHANGED")
                            || err.starts_with("MANUAL_GROUP_NO_AUTO_SWITCH")
                            || err.starts_with("ACTIVE_ORIGIN_CHANGED")
                            || err.starts_with("FALLBACK_ROLE_CHANGED")
                            || err.starts_with("GROUP_CIRCUIT_OPEN") =>
                    {
                        st.log_app_event(
                            "info",
                            "省流切优",
                            &format!("分组「{}」已手动切线、改角色或切为手动固定模式，跳过省流低倍率回切", group.name),
                        );
                    }
                    Err(err) => {
                        tracing::debug!("pool maintenance cheap-return smooth switch failed: {err}");
                    }
                }
                continue;
            }

            // Experience-first groups stuck on an auto-failed-over unaccelerated bare-direct node
            // while domestic pre-acceleration is live & healthy: gracefully migrate new traffic
            // back onto a recovered clean pre-accelerated primary (`close_old_override = Some(false)`).
            if preaccel_cooldown_blocked
                || !latest_preaccel_healthy
                || latest_topology.chain_only_group_ids.contains(&group.id)
                || latest_topology
                    .chain_group_dependents
                    .contains_key(&group.id)
            {
                continue;
            }
            let Some(pre_dec) = decide_preaccel_return_smooth_switch_with_subs_and_blocked(
                group,
                active_node,
                &effective_switch_nodes,
                &latest_nodes,
                &latest_groups,
                group_snaps,
                &fresh_samples,
                Some(&latest_pool),
                &latest_topology,
                latest_preaccel_healthy,
                active_is_auto,
                required_services,
                cfg.account_guard.stale_snapshot_min,
                &switch_cooldowns,
                now_switch_inst,
                now_switch_utc,
                Some(&latest_subs),
                blocked_ref,
            ) else {
                continue;
            };

            if st.shutting_down.load(Ordering::SeqCst)
                || st.probe_running.load(Ordering::SeqCst)
                || st.account_guard_running.load(Ordering::SeqCst)
            {
                break;
            }

            // Live fail-closed controller readback immediately prior to commit: verifies the
            // target node's actual domestic pre-acceleration binding (`GlobalPreAccel` or
            // `AffinityPreAccel`) is NOT currently pointing to `DIRECT`, `REJECT`, or a dead relay.
            let Some(target_pre_node) = latest_node_by_id.get(pre_dec.to_node_id.as_str()).copied()
            else {
                continue;
            };
            if !confirm_live_preaccel_selector_not_direct(
                st,
                &latest_preaccel_cfg,
                target_pre_node,
                &latest_node_by_id,
                &latest_topology,
                &latest_groups,
            )
            .await
            {
                tracing::debug!(
                    "skipping preaccel return for group {}: live preaccel selector for {} is DIRECT/REJECT/unhealthy",
                    group.id,
                    pre_dec.to_node_id
                );
                continue;
            }

            let target_is_fallback = group.is_fallback_member(&pre_dec.to_node_id);
            let pre_origin_intent = if active_is_auto && target_is_fallback {
                commands::SwitchOriginIntent::AutoFailover
            } else {
                commands::SwitchOriginIntent::AutoReturnManual
            };
            let guard = commands::GroupAutoSwitchGuard {
                require_non_circuit_open: true,
                require_active_auto_failover: true,
                expected_active_is_fallback: Some(active_is_fallback),
                expected_target_is_fallback: Some(target_is_fallback),
            };
            let switch_res =
                commands::select_group_node_in_place_checked_with_origin_and_guard_internal(
                    app,
                    st,
                    group.id.clone(),
                    pre_dec.to_node_id.clone(),
                    Some(false), // Graceful new-only: never disrupt active streams when returning to preaccel primary.
                    Some(pre_dec.from_node_name.clone()),
                    group.active_node_id.as_deref(),
                    pre_origin_intent,
                    guard,
                )
                .await;

            match switch_res {
                Ok(_) => {
                    switched_group_ids.insert(group.id.clone());
                    last_preaccel_return_by_group.insert(group.id.clone(), Instant::now());
                    st.record_group_auto_switch(&group.id);
                    let tier_note = if pre_dec.recovered_from_recent_storm {
                        "，已通过新鲜双向满血复核"
                    } else {
                        ""
                    };
                    let msg = format!(
                        "分组「{}」预加速回归：现役自动兜底裸直连「{}」期间，国内预加速高速主力「{}」（↑{:.2}M / ↓{:.2}M{tier_note}）已恢复就绪，已温和回切（不中断存量连接）",
                        group.name,
                        pre_dec.from_node_name,
                        pre_dec.to_node_name,
                        pre_dec.to_up_mbps,
                        pre_dec.to_down_mbps,
                    );
                    st.log_app_event("info", "自动切优", &msg);
                    let wd_event = WatchdogDecisionEvent {
                        timestamp: Utc::now().to_rfc3339(),
                        group_id: group.id.clone(),
                        group_name: group.name.clone(),
                        trigger_reason: format!(
                            "预加速高速主力已恢复，自动离开兜底裸直连「{}」",
                            pre_dec.from_node_name
                        ),
                        action: "background_preaccel_return".to_string(),
                        from_node_id: Some(pre_dec.from_node_id.clone()),
                        from_node_name: Some(pre_dec.from_node_name.clone()),
                        to_node_id: Some(pre_dec.to_node_id.clone()),
                        to_node_name: Some(pre_dec.to_node_name.clone()),
                        current_probe_summary: format!(
                            "裸直连兜底 -> 国内预加速主力（↑{:.2}M / ↓{:.2}M，温和不踢断旧连）",
                            pre_dec.to_up_mbps, pre_dec.to_down_mbps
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
                            "from_node": pre_dec.from_node_name,
                            "to_node": pre_dec.to_node_name,
                            "reason": format!(
                                "国内预加速主力已恢复（↑{:.1}M / ↓{:.1}M），已温和离开裸直连兜底（不断开存量连接）",
                                pre_dec.to_up_mbps, pre_dec.to_down_mbps
                            ),
                        }),
                    );
                }
                Err(err)
                    if err.starts_with("ACTIVE_NODE_CHANGED")
                        || err.starts_with("MANUAL_GROUP_NO_AUTO_SWITCH")
                        || err.starts_with("ACTIVE_ORIGIN_CHANGED")
                        || err.starts_with("FALLBACK_ROLE_CHANGED")
                        || err.starts_with("GROUP_CIRCUIT_OPEN") =>
                {
                    st.log_app_event(
                        "info",
                        "自动切优",
                        &format!("分组「{}」已手动切线、改角色或切为手动固定模式，跳过预加速主力温和回切", group.name),
                    );
                }
                Err(err) => {
                    tracing::debug!("pool maintenance preaccel-return smooth switch failed: {err}");
                }
            }
        }
    }

    if yielded_early {
        return (false, switched_group_ids);
    }

    // Accelerated preaccel-return passes intentionally skip Part 2 full relay benchmarking so they
    // stay ultra-lightweight and preserve the regular 30-minute relay maintenance cadence.
    if fast_preaccel_return_filter.is_some() {
        return (true, switched_group_ids);
    }

    // Re-check mode right before Part 2 in case the user switched to Direct mid-pass.
    let latest_cfg = st.snapshot_config();
    if latest_cfg.proxy_mode == ProxyMode::Direct {
        return (true, switched_group_ids);
    }

    // Part 2: Off-peak domestic pre-acceleration relay end-to-end throughput health check.
    (
        run_background_relay_speed_check(app, st, &latest_cfg, relay_cursor, false, None).await
            != RelaySpeedCheckOutcome::YieldedOrBusy,
        switched_group_ids,
    )
}

async fn run_background_relay_speed_check(
    app: &AppHandle,
    st: &AppState,
    cfg: &catcloud_core::models::AppConfig,
    relay_cursor: &mut usize,
    expedited_recovery: bool,
    expedited_audit_hint: Option<&str>,
) -> RelaySpeedCheckOutcome {
    if !cfg.preaccel.enabled || cfg.proxy_mode == ProxyMode::Direct {
        return RelaySpeedCheckOutcome::Completed;
    }
    #[derive(Clone, Copy, PartialEq, Eq)]
    struct RelayThroughputSignature {
        up_bits: Option<u64>,
        down_bits: Option<u64>,
        legacy_bits: Option<u64>,
        direct_up_bits: Option<u64>,
        direct_down_bits: Option<u64>,
    }
    let throughput_sig_of = |r: &catcloud_core::models::PreAccelRelay| RelayThroughputSignature {
        up_bits: r.last_up_mbps.filter(|v| v.is_finite()).map(f64::to_bits),
        down_bits: r.last_down_mbps.filter(|v| v.is_finite()).map(f64::to_bits),
        legacy_bits: r.last_mbps.filter(|v| v.is_finite()).map(f64::to_bits),
        direct_up_bits: r
            .last_direct_up_mbps
            .filter(|v| v.is_finite())
            .map(f64::to_bits),
        direct_down_bits: r
            .last_direct_down_mbps
            .filter(|v| v.is_finite())
            .map(f64::to_bits),
    };
    let rtt_bits_of = |r: &catcloud_core::models::PreAccelRelay| {
        r.last_probe_ms.filter(|v| v.is_finite()).map(f64::to_bits)
    };
    let fresh_guidance = st
        .chain_runtime
        .live_preaccel_relay_guidance(POOL_MAINT_LIVE_PREACCEL_GUIDANCE_MAX_AGE);
    let debouncing_ids_for_check = st.snapshot_active_low_down_debounce_relay_ids();
    let (
        enabled_relays,
        reference_node,
        reference_node_display,
        pre_probe_up_by_id,
        pre_probe_down_by_id,
        pre_probe_degraded_by_id,
        pre_probe_throughput_sig_by_id,
        pre_probe_rtt_bits_by_id,
        pre_probe_row_ver_by_id,
        pre_probe_streak_entry_by_id,
        pre_probe_soft_hold_version,
    ) = {
        let Ok(db) = st.storage.lock() else {
            return RelaySpeedCheckOutcome::YieldedOrBusy;
        };
        let Ok(mut relays) = db.list_preaccel_relays(true) else {
            return RelaySpeedCheckOutcome::YieldedOrBusy;
        };
        let Ok(subs) = db.list_subscriptions() else {
            return RelaySpeedCheckOutcome::YieldedOrBusy;
        };
        let Ok(groups) = db.list_multi_groups() else {
            return RelaySpeedCheckOutcome::YieldedOrBusy;
        };
        let Ok(mut nodes) = db.list_nodes() else {
            return RelaySpeedCheckOutcome::YieldedOrBusy;
        };
        let unavailable_subs =
            catcloud_core::models::collect_unavailable_subscription_ids(&subs, Utc::now());
        retain_subscription_eligible_nodes(&mut nodes, &unavailable_subs);
        relays.retain(|r| !r.server.trim().is_empty() && r.port > 0);
        relays.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
        let allow_recovery_fallback = expedited_recovery
            || all_reachable_enabled_relays_throughput_degraded_with_debounce(
                &relays,
                fresh_guidance.as_ref(),
                &debouncing_ids_for_check,
            );
        let batch_relays = if expedited_audit_hint.is_some() {
            select_expedited_audit_relay_batch(
                &relays,
                expedited_audit_hint,
                fresh_guidance.as_ref(),
                POOL_MAINT_ACTIVE_AUDIT_MAX_RELAYS,
            )
        } else {
            select_rotating_relay_batch(&relays, relay_cursor, POOL_MAINT_RELAY_MAX_PER_RUN)
        };
        if batch_relays.is_empty() {
            return RelaySpeedCheckOutcome::Completed;
        }
        // Snapshot pre-probe 5-column throughput signatures SEPARATELY from `last_probe_ms` RTT
        // plus current streak tombstone metadata BEFORE any network probing begins:
        // - Concurrent throughput/collapse commits (e.g. watchdog 0.0/0.0 blackhole or manual
        //   benchmark) are never overwritten by this older probe window;
        // - Concurrent RTT-only pings (e.g. `bench.rs` latency refresh) NEVER cause us to discard
        //   the sole valid bidirectional E2E throughput measurement (we simply preserve the newer
        //   RTT column while committing the fresh E2E speeds);
        // - Reference-exempt RTT-only backfills check `pre_probe_rtt_bits_by_id` so they never
        //   overwrite a newer RTT reading.
        let ups: HashMap<String, Option<f64>> = batch_relays
            .iter()
            .map(|r| (r.id.clone(), r.last_up_mbps.filter(|v| v.is_finite() && *v >= 0.0)))
            .collect();
        let downs: HashMap<String, Option<f64>> = batch_relays
            .iter()
            .map(|r| (r.id.clone(), r.last_down_mbps.filter(|v| v.is_finite() && *v >= 0.0)))
            .collect();
        let degs: HashMap<String, bool> = batch_relays
            .iter()
            .map(|r| (r.id.clone(), is_relay_throughput_degraded(r)))
            .collect();
        let sigs: HashMap<String, RelayThroughputSignature> = batch_relays
            .iter()
            .map(|r| (r.id.clone(), throughput_sig_of(r)))
            .collect();
        let rtts: HashMap<String, Option<u64>> = batch_relays
            .iter()
            .map(|r| (r.id.clone(), rtt_bits_of(r)))
            .collect();
        let row_vers: HashMap<String, (u64, u64)> = batch_relays
            .iter()
            .map(|r| (r.id.clone(), st.snapshot_relay_health_row_version(&r.id)))
            .collect();
        let streaks: HashMap<String, Option<commands::RelayModerateDipStreakEntry>> = batch_relays
            .iter()
            .map(|r| (r.id.clone(), st.peek_relay_low_down_streak_raw(&r.id)))
            .collect();
        let pre_soft_hold_ver = st.relay_batch_soft_hold_version();
        let relays_support_ipv6 = batch_relays.iter().all(|r| r.supports_ipv6);
        let node_ids: Vec<String> = nodes.iter().map(|n| n.id.clone()).collect();
        let snaps = db
            .get_probe_snapshots_batch(&node_ids, None)
            .unwrap_or_default();
        let ref_node = select_healthy_relay_reference_node_with_recovery_mode(
            &groups,
            &nodes,
            &snaps,
            cfg.route_mode,
            cfg.active_single_node_id.as_deref(),
            cfg.active_group_id.as_deref(),
            relays_support_ipv6,
            allow_recovery_fallback,
        );
        let ref_node_display = ref_node
            .as_ref()
            .map(|r| format_disambiguated_node_name_for_log(&r.id, &nodes, &subs, None));
        (
            batch_relays,
            ref_node,
            ref_node_display,
            ups,
            downs,
            degs,
            sigs,
            rtts,
            row_vers,
            streaks,
            pre_soft_hold_ver,
        )
    };

    let Some(ref_node) = reference_node else {
        st.log_app_event(
            "warning",
            "后台体检",
            "跳过本轮国内提速中转错峰上下行体检：暂无近期双向健康的海外参考节点，避免用低速节点误判健康中转",
        );
        return RelaySpeedCheckOutcome::SkippedNoReference;
    };
    let ref_node_display = reference_node_display.unwrap_or_else(|| ref_node.name.clone());
    let ref_lease = RelayReferenceLease::from_node(&ref_node, ref_node_display.clone());

    let extra_candidates = st.extra_binary_candidates();
    let Ok(resolution) = resolve_mihomo_binary(cfg, &st.paths, &extra_candidates, false) else {
        return RelaySpeedCheckOutcome::YieldedOrBusy;
    };
    let Some(mihomo_bin) = resolution.path else {
        return RelaySpeedCheckOutcome::YieldedOrBusy;
    };
    let temp_root = st.paths.runtime_dir.join("probe_sandbox");
    if std::fs::create_dir_all(&temp_root).is_err() {
        return RelaySpeedCheckOutcome::YieldedOrBusy;
    }

    let Ok(_iso_guard) = st.isolated_probe_lock.try_lock() else {
        return RelaySpeedCheckOutcome::YieldedOrBusy;
    };
    let (cancel_tx, mut cancel_rx) = tokio::sync::watch::channel(false);
    let watcher = spawn_yield_watcher(app, cancel_tx.clone());
    if let Ok(mut slot) = st.pool_maintenance_cancel_tx.lock() {
        *slot = Some(cancel_tx);
    }
    let _cancel_slot_guard = PoolMaintCancelSlotGuard { st };

    if should_yield_background_maintenance(st, &cancel_rx) {
        watcher.abort();
        return RelaySpeedCheckOutcome::YieldedOrBusy;
    }

    let (probe_core, dual_ports) = match tokio::select! {
        biased;
        _ = cancel_rx.wait_for(|&c| c) => {
            watcher.abort();
            return RelaySpeedCheckOutcome::YieldedOrBusy;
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
            return RelaySpeedCheckOutcome::YieldedOrBusy;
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
                chain_http_status_error: false,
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
        let chain_http_status_error = (!up_rec.ok
            && is_likely_upstream_http_status_error(up_rec.detail.as_deref()))
            || dl_rec.as_ref().is_some_and(|d| {
                !d.ok && is_likely_upstream_http_status_error(d.detail.as_deref())
            });

        observations.push(RelayMaintObservation {
            relay_id: relay.id.clone(),
            relay_name: relay.name.clone(),
            direct_rtt_ms: recorded_direct_ms,
            chain_ok,
            chain_up_mbps: up_mbps,
            chain_down_mbps: down_mbps,
            chain_http_status_error,
        });
    }

    let _ = probe_core.shutdown().await;
    watcher.abort();
    drop(_cancel_slot_guard);
    drop(_iso_guard);

    if yielded_early || observations.is_empty() {
        return if yielded_early {
            RelaySpeedCheckOutcome::YieldedOrBusy
        } else {
            RelaySpeedCheckOutcome::Completed
        };
    }

    let mut actions = classify_background_relay_batch(&observations);
    let reference_lease_valid = st
        .storage
        .lock()
        .ok()
        .is_none_or(|db| verify_relay_reference_lease_in_db(&db, &ref_lease, Utc::now()));
    if !reference_lease_valid {
        actions = downgrade_relay_actions_for_invalidated_reference(&observations, actions);
        st.log_app_event(
            "info",
            "后台体检",
            &format!(
                "本轮中转错峰体检期间参考节点「{}」已变更、停用或所属订阅不可用，已降级仅保留独立直连延迟，避免误伤健康国内中转",
                ref_lease.display_name
            ),
        );
    }
    let mut any_updated = false;
    let mut any_substantive_health_change = false;
    let mut any_degradation_change_or_degraded = false;
    let mut summary_parts: Vec<String> = Vec::with_capacity(observations.len());
    let mut debounce_observe_logs: Vec<String> = Vec::new();

    enum ResolvedRelayPersistOp<'a> {
        UpdateE2e {
            relay_id: &'a str,
            relay_name: &'a str,
            direct_rtt_ms: Option<f64>,
            up_mbps: Option<f64>,
            down_mbps: Option<f64>,
            is_debounce_hold: bool,
            debounce_direction: Option<RelayModerateDipDirection>,
            observed_up_mbps: Option<f64>,
            observed_down_mbps: Option<f64>,
            confirmed_after_debounce: bool,
            expected_prev_streak: u32,
            expected_prev_fp: String,
            expected_prev_batch_seq: u64,
            expected_prev_gen: u64,
            expected_prev_dir: commands::RelayModerateDipStreakDirection,
            commit_next_streak: u32,
            commit_next_dir: commands::RelayModerateDipStreakDirection,
        },
        MarkFailed {
            relay_id: &'a str,
            relay_name: &'a str,
            failed_probe_ms: Option<f64>,
            expected_prev_streak: u32,
            expected_prev_fp: String,
            expected_prev_batch_seq: u64,
            expected_prev_gen: u64,
            expected_prev_dir: commands::RelayModerateDipStreakDirection,
        },
        UpdateDirectRttOnly {
            relay_id: &'a str,
            relay_name: &'a str,
            direct_rtt_ms: f64,
        },
    }

    // Shared timestamp across direction-aware debounce planning AND transactional CAS commits so
    // TTL expiry boundaries (`<= 20m` vs `> 20m`) stay mathematically identical between planning
    // and commit.
    let batch_commit_now = Instant::now();
    let mut persist_ops: Vec<ResolvedRelayPersistOp<'_>> = Vec::with_capacity(observations.len());
    let mut debounced_this_batch_ids: HashSet<String> = HashSet::new();

    for (obs, action) in observations.iter().zip(actions.iter()) {
        match action {
            RelayMaintAction::UpdateE2eMetrics {
                relay_id,
                direct_rtt_ms,
                up_mbps,
                down_mbps,
            } => {
                let prev_up = pre_probe_up_by_id.get(relay_id.as_str()).copied().flatten();
                let prev_down = pre_probe_down_by_id
                    .get(relay_id.as_str())
                    .copied()
                    .flatten();
                let prev_degraded = pre_probe_degraded_by_id
                    .get(relay_id.as_str())
                    .copied()
                    .unwrap_or(false);
                // Evaluate pre-probe raw streak metadata at the shared `batch_commit_now` without
                // mutating shared state; commit atomically inside `st.storage.lock()` with the
                // same direction, generation, and `batch_commit_now`.
                let pre_probe_raw = pre_probe_streak_entry_by_id
                    .get(relay_id.as_str())
                    .and_then(|opt| opt.as_ref());
                let planned = plan_relay_moderate_dip_transition_at(
                    *up_mbps,
                    *down_mbps,
                    prev_up,
                    prev_down,
                    prev_degraded,
                    pre_probe_raw,
                    batch_commit_now,
                );
                match planned.outcome {
                    RelayModerateDipDebounceOutcome::HoldBaselineForDebounce {
                        direction,
                        effective_up_mbps,
                        effective_down_mbps,
                        observed_up_mbps,
                        observed_down_mbps,
                    } => {
                        debounced_this_batch_ids.insert(relay_id.clone());
                        persist_ops.push(ResolvedRelayPersistOp::UpdateE2e {
                            relay_id: relay_id.as_str(),
                            relay_name: obs.relay_name.as_str(),
                            direct_rtt_ms: *direct_rtt_ms,
                            up_mbps: effective_up_mbps,
                            down_mbps: effective_down_mbps,
                            is_debounce_hold: true,
                            debounce_direction: Some(direction),
                            observed_up_mbps: Some(observed_up_mbps),
                            observed_down_mbps: Some(observed_down_mbps),
                            confirmed_after_debounce: false,
                            expected_prev_streak: planned.expected_prev_streak,
                            expected_prev_fp: planned.expected_prev_fp,
                            expected_prev_batch_seq: planned.expected_prev_batch_seq,
                            expected_prev_gen: planned.expected_prev_gen,
                            expected_prev_dir: planned.expected_prev_dir,
                            commit_next_streak: planned.commit_next_streak,
                            commit_next_dir: planned.commit_next_dir,
                        });
                    }
                    RelayModerateDipDebounceOutcome::Persist {
                        effective_up_mbps,
                        effective_down_mbps,
                        confirmed_after_debounce,
                        confirmed_direction,
                        reset_streak: _,
                    } => {
                        persist_ops.push(ResolvedRelayPersistOp::UpdateE2e {
                            relay_id: relay_id.as_str(),
                            relay_name: obs.relay_name.as_str(),
                            direct_rtt_ms: *direct_rtt_ms,
                            up_mbps: effective_up_mbps,
                            down_mbps: effective_down_mbps,
                            is_debounce_hold: false,
                            debounce_direction: confirmed_direction,
                            observed_up_mbps: *up_mbps,
                            observed_down_mbps: *down_mbps,
                            confirmed_after_debounce,
                            expected_prev_streak: planned.expected_prev_streak,
                            expected_prev_fp: planned.expected_prev_fp,
                            expected_prev_batch_seq: planned.expected_prev_batch_seq,
                            expected_prev_gen: planned.expected_prev_gen,
                            expected_prev_dir: planned.expected_prev_dir,
                            commit_next_streak: planned.commit_next_streak,
                            commit_next_dir: planned.commit_next_dir,
                        });
                    }
                }
            }
            RelayMaintAction::MarkFailed {
                relay_id,
                failed_probe_ms,
            } => {
                let pre_probe_raw = pre_probe_streak_entry_by_id
                    .get(relay_id.as_str())
                    .and_then(|opt| opt.as_ref());
                let (
                    expected_prev_streak,
                    expected_prev_fp,
                    expected_prev_batch_seq,
                    expected_prev_gen,
                    expected_prev_dir,
                    _,
                ) = commands::AppState::effective_relay_low_down_streak_from_raw(
                    pre_probe_raw,
                    batch_commit_now,
                );
                persist_ops.push(ResolvedRelayPersistOp::MarkFailed {
                    relay_id: relay_id.as_str(),
                    relay_name: obs.relay_name.as_str(),
                    failed_probe_ms: *failed_probe_ms,
                    expected_prev_streak,
                    expected_prev_fp,
                    expected_prev_batch_seq,
                    expected_prev_gen,
                    expected_prev_dir,
                });
            }
            RelayMaintAction::UpdateDirectRttOnly {
                relay_id,
                direct_rtt_ms,
            } => {
                // Do NOT reset `relay_low_down_streak` during a reference-node exemption pass
                // (no valid throughput verdict was produced this round).
                persist_ops.push(ResolvedRelayPersistOp::UpdateDirectRttOnly {
                    relay_id: relay_id.as_str(),
                    relay_name: obs.relay_name.as_str(),
                    direct_rtt_ms: *direct_rtt_ms,
                });
            }
            RelayMaintAction::NoOp => {}
        }
    }

    let mut batch_ctx = build_relay_batch_failover_context(&observations);
    batch_ctx.debounced_this_batch_relay_ids = debounced_this_batch_ids;
    batch_ctx.enforce_committed_e2e_set = true;
    let identity_by_id: HashMap<&str, catcloud_core::storage::PreAccelRelayDialIdentity> =
        enabled_relays
            .iter()
            .map(|r| {
                (
                    r.id.as_str(),
                    catcloud_core::storage::PreAccelRelayDialIdentity::from_relay(r),
                )
            })
            .collect();
    let fp_by_id: HashMap<&str, String> = identity_by_id
        .iter()
        .map(|(&id, ident)| (id, ident.fingerprint()))
        .collect();
    let has_substantive_persist_ops = persist_ops
        .iter()
        .any(|op| !matches!(op, ResolvedRelayPersistOp::UpdateDirectRttOnly { .. }));
    // Pre-verify at least 2 comparable relays (and >= 1 moderate non-collapsed relay) still match
    // their sampled dial identities, then atomically swap (snapshot + pre-publish with fingerprints)
    // under a single lock so rollback NEVER clobbers concurrent writes or revives evicted members.
    let mut prev_soft_hold: Option<commands::RelayBatchSoftHoldState> = None;
    let mut published_provisional_soft_hold = false;
    // Anchor soft-hold CAS ownership to the pre-probe version token so a stale batch can NEVER
    // transiently revive a soft-hold cleared or evicted while network probing was in flight!
    let mut soft_hold_token: u64 = pre_probe_soft_hold_version;
    if has_substantive_persist_ops
        && batch_ctx.batch_no_fresh_bidirectional_healthy
        && !batch_ctx.moderate_non_collapsed_relay_ids.is_empty()
    {
        let (matching_comparable_count, matching_moderate_map): (usize, HashMap<String, String>) =
            if let Ok(db) = st.storage.lock() {
                let comparable_matches = observations
                    .iter()
                    .filter(|o| {
                        o.chain_ok
                            && fp_by_id.get(o.relay_id.as_str()).is_some_and(|exp| {
                                matches!(db.get_preaccel_relay(&o.relay_id), Ok(Some(live)) if live.enabled && crate::commands::preaccel_relay_endpoint_fingerprint(&live) == *exp)
                            })
                    })
                    .count();
                let moderate_matches: HashMap<String, String> = batch_ctx
                    .moderate_non_collapsed_relay_ids
                    .iter()
                    .filter_map(|rid| {
                        let exp = fp_by_id.get(rid.as_str())?;
                        matches!(db.get_preaccel_relay(rid), Ok(Some(live)) if live.enabled && crate::commands::preaccel_relay_endpoint_fingerprint(&live) == *exp)
                            .then(|| (rid.clone(), exp.clone()))
                    })
                    .collect();
                (comparable_matches, moderate_matches)
            } else {
                (0, HashMap::new())
            };
        if matching_comparable_count >= 2 && !matching_moderate_map.is_empty() {
            if let Some((prev, ver)) = st.swap_provisional_relay_batch_soft_hold_if_version(
                pre_probe_soft_hold_version,
                matching_moderate_map,
            ) {
                prev_soft_hold = prev;
                soft_hold_token = ver;
                published_provisional_soft_hold = true;
            }
        }
    }

    let fmt_up = |val: Option<f64>, confirmed: bool| {
        val.map(|v| {
            if v <= RELAY_FAILED_SPEED_SENTINEL_MBPS {
                "↑失速0M".to_string()
            } else if confirmed {
                format!("↑{v:.1}M(连续2轮确认)")
            } else {
                format!("↑{v:.1}M")
            }
        })
        .unwrap_or_else(|| "↑--".to_string())
    };
    let fmt_down = |val: Option<f64>, confirmed: bool| {
        val.map(|v| {
            if v <= RELAY_FAILED_SPEED_SENTINEL_MBPS {
                "↓失速0M".to_string()
            } else if confirmed {
                format!("↓{v:.1}M(连续2轮确认)")
            } else {
                format!("↓{v:.1}M")
            }
        })
        .unwrap_or_else(|| "↓--".to_string())
    };

    let batch_seq = st.next_preaccel_maint_batch_seq();
    let mut committed_collapsed_ids: Vec<&str> = Vec::new();
    let mut committed_e2e_ids: HashSet<String> = HashSet::new();
    let mut committed_relay_dial_fps: HashMap<String, String> = HashMap::new();
    let mut committed_full_blood_healthy_ids: Vec<&str> = Vec::new();
    let mut committed_not_full_blood_ids: Vec<&str> = Vec::new();
    let mut committed_ref_fault_skip_ids: Vec<&str> = Vec::new();
    let mut rejected_stale_endpoint_ids: Vec<String> = Vec::new();
    let mut sql_error_ids: Vec<String> = Vec::new();
    let mut health_conflict_skipped_ids: Vec<String> = Vec::new();
    let had_persist_ops = !persist_ops.is_empty();
    {
        let Ok(db) = st.storage.lock() else {
            // No shared streak was mutated before acquiring the DB lock; only version-checked rollback.
            if published_provisional_soft_hold {
                let _ = st.restore_relay_batch_soft_hold_state_if_version(
                    soft_hold_token,
                    prev_soft_hold,
                    commands::RELAY_BATCH_SOFT_HOLD_TTL,
                );
            }
            return RelaySpeedCheckOutcome::YieldedOrBusy;
        };
        for op in persist_ops {
            let op_relay_id = match &op {
                ResolvedRelayPersistOp::UpdateE2e { relay_id, .. }
                | ResolvedRelayPersistOp::MarkFailed { relay_id, .. }
                | ResolvedRelayPersistOp::UpdateDirectRttOnly { relay_id, .. } => *relay_id,
            };
            let Some(exp_identity) = identity_by_id.get(op_relay_id) else {
                rejected_stale_endpoint_ids.push(op_relay_id.to_string());
                continue;
            };
            let fp = fp_by_id.get(op_relay_id).map(String::as_str).unwrap_or("");

            // Atomic single-SQL dial-identity-conditioned updates close concurrent endpoint,
            // credential, TLS SNI, and IPv6 edit TOCTOU across desktop and CLI processes.
            match op {
                ResolvedRelayPersistOp::UpdateE2e {
                    relay_id,
                    relay_name,
                    direct_rtt_ms,
                    up_mbps,
                    down_mbps,
                    is_debounce_hold,
                    debounce_direction,
                    observed_up_mbps,
                    observed_down_mbps,
                    confirmed_after_debounce,
                    expected_prev_streak,
                    expected_prev_fp,
                    expected_prev_batch_seq,
                    expected_prev_gen,
                    expected_prev_dir,
                    commit_next_streak,
                    commit_next_dir,
                } => {
                    // Under `st.storage.lock()`, verify the 5 throughput columns separately from
                    // `last_probe_ms`:
                    // - Concurrent throughput/collapse commits reject this older batch cleanly;
                    // - Concurrent RTT-only pings preserve the newer `last_probe_ms` (`None`)
                    //   instead of throwing away the sole valid bidirectional E2E measurement;
                    // - Streak tombstone CAS is checked BEFORE writing SQLite inside
                    //   `try_commit_relay_streak_transaction` so a lightweight save / reset during
                    //   probing NEVER allows stale 2-strike promotion to write SQLite!
                    let effective_write_rtt = match db.get_preaccel_relay(relay_id) {
                        Ok(Some(cur_row)) => {
                            if !cur_row.enabled
                                || catcloud_core::storage::PreAccelRelayDialIdentity::from_relay(
                                    &cur_row,
                                ) != *exp_identity
                            {
                                rejected_stale_endpoint_ids.push(relay_id.to_string());
                                continue;
                            }
                            let expected_sig =
                                pre_probe_throughput_sig_by_id.get(relay_id).copied();
                            let cur_sig = throughput_sig_of(&cur_row);
                            let expected_row_ver =
                                pre_probe_row_ver_by_id.get(relay_id).copied().unwrap_or((0, 0));
                            let cur_row_ver = st.snapshot_relay_health_row_version(relay_id);
                            if expected_sig != Some(cur_sig) || cur_row_ver.0 != expected_row_ver.0 {
                                health_conflict_skipped_ids.push(relay_id.to_string());
                                continue;
                            }
                            let expected_rtt = pre_probe_rtt_bits_by_id.get(relay_id).copied();
                            if expected_rtt == Some(rtt_bits_of(&cur_row))
                                && cur_row_ver.1 == expected_row_ver.1
                            {
                                direct_rtt_ms
                            } else {
                                // A newer RTT-only observation (even same-value ABA) landed while
                                // we probed: preserve that fresher RTT while committing valid E2E.
                                None
                            }
                        }
                        Ok(None) => {
                            rejected_stale_endpoint_ids.push(relay_id.to_string());
                            continue;
                        }
                        Err(_) => {
                            sql_error_ids.push(relay_id.to_string());
                            continue;
                        }
                    };
                    match commit_planned_relay_e2e_update_at(
                        st,
                        &db,
                        relay_id,
                        exp_identity,
                        effective_write_rtt,
                        up_mbps,
                        down_mbps,
                        ref_node_display.as_str(),
                        expected_prev_streak,
                        &expected_prev_fp,
                        expected_prev_batch_seq,
                        expected_prev_gen,
                        expected_prev_dir,
                        commit_next_streak,
                        commit_next_dir,
                        fp,
                        batch_seq,
                        batch_commit_now,
                    ) {
                        Ok(commands::RelayStreakTxOutcome::Committed) => {
                            st.bump_relay_health_row_version(
                                relay_id,
                                true,
                                effective_write_rtt.is_some(),
                            );
                            any_updated = true;
                            any_substantive_health_change = true;
                            committed_e2e_ids.insert(relay_id.to_string());
                            if !fp.is_empty() {
                                committed_relay_dial_fps.insert(relay_id.to_string(), fp.to_string());
                            }
                            if is_debounce_hold {
                                let obs_u = observed_up_mbps.unwrap_or(0.0);
                                let obs_d = observed_down_mbps.unwrap_or(0.0);
                                match debounce_direction {
                                    Some(RelayModerateDipDirection::DownOnly) => {
                                        let u = fmt_up(observed_up_mbps, false);
                                        debounce_observe_logs.push(format!(
                                            "中转「{relay_name}」首轮纯下行偏低 ({obs_d:.1}M，上行 {obs_u:.1}M 正常)，防抖观察暂保留原下行基线，待下轮二次确认"
                                        ));
                                        summary_parts.push(format!(
                                            "{relay_name}({u}/↓{obs_d:.1}M防抖观察)"
                                        ));
                                    }
                                    Some(RelayModerateDipDirection::UpOnly) => {
                                        let d = fmt_down(observed_down_mbps, false);
                                        debounce_observe_logs.push(format!(
                                            "中转「{relay_name}」首轮纯上行偏低 ({obs_u:.1}M，下行 {obs_d:.1}M 正常)，防抖观察暂保留原上行基线，待下轮二次确认"
                                        ));
                                        summary_parts.push(format!(
                                            "{relay_name}(↑{obs_u:.1}M防抖观察/{d})"
                                        ));
                                    }
                                    None => {
                                        let u = fmt_up(up_mbps, false);
                                        let d = fmt_down(down_mbps, false);
                                        summary_parts.push(format!("{relay_name}({u}/{d})"));
                                    }
                                }
                            } else {
                                let u = fmt_up(
                                    up_mbps,
                                    confirmed_after_debounce
                                        && debounce_direction
                                            == Some(RelayModerateDipDirection::UpOnly),
                                );
                                let d = fmt_down(
                                    down_mbps,
                                    confirmed_after_debounce
                                        && debounce_direction
                                            == Some(RelayModerateDipDirection::DownOnly),
                                );
                                summary_parts.push(format!("{relay_name}({u}/{d})"));
                            }
                            let full_blood_healthy = !is_debounce_hold
                                && up_mbps.is_some_and(|v| {
                                    v.is_finite()
                                        && v >= commands::PREACCEL_SMOOTH_RETURN_FULL_BLOOD_MIN_MBPS
                                })
                                && down_mbps.is_some_and(|v| {
                                    v.is_finite()
                                        && v >= commands::PREACCEL_SMOOTH_RETURN_FULL_BLOOD_MIN_MBPS
                                });
                            if full_blood_healthy {
                                committed_full_blood_healthy_ids.push(relay_id);
                            } else {
                                committed_not_full_blood_ids.push(relay_id);
                            }
                            let collapsed = up_mbps.is_some_and(|v| {
                                !v.is_finite() || v < RELAY_DOWN_COLLAPSE_IMMEDIATE_MBPS
                            }) || down_mbps.is_some_and(|v| {
                                !v.is_finite() || v < RELAY_DOWN_COLLAPSE_IMMEDIATE_MBPS
                            });
                            if collapsed {
                                committed_collapsed_ids.push(relay_id);
                            }
                            let new_degraded = up_mbps.is_some_and(|v| {
                                !v.is_finite() || v < RELAY_DEGRADED_SPEED_THRESHOLD_MBPS
                            }) || down_mbps.is_some_and(|v| {
                                !v.is_finite() || v < RELAY_DEGRADED_SPEED_THRESHOLD_MBPS
                            });
                            let prev_degraded = pre_probe_degraded_by_id
                                .get(relay_id)
                                .copied()
                                .unwrap_or(false);
                            if new_degraded || new_degraded != prev_degraded {
                                any_degradation_change_or_degraded = true;
                            }
                        }
                        Ok(commands::RelayStreakTxOutcome::StreakConflict) => {
                            health_conflict_skipped_ids.push(relay_id.to_string());
                        }
                        Ok(commands::RelayStreakTxOutcome::EndpointRejected) => {
                            rejected_stale_endpoint_ids.push(relay_id.to_string());
                        }
                        Err(_) => {
                            sql_error_ids.push(relay_id.to_string());
                        }
                    }
                }
                ResolvedRelayPersistOp::MarkFailed {
                    relay_id,
                    relay_name,
                    failed_probe_ms,
                    expected_prev_streak,
                    expected_prev_fp,
                    expected_prev_batch_seq,
                    expected_prev_gen,
                    expected_prev_dir,
                } => {
                    let effective_failed_rtt = match db.get_preaccel_relay(relay_id) {
                        Ok(Some(cur_row)) => {
                            if !cur_row.enabled
                                || catcloud_core::storage::PreAccelRelayDialIdentity::from_relay(
                                    &cur_row,
                                ) != *exp_identity
                            {
                                rejected_stale_endpoint_ids.push(relay_id.to_string());
                                continue;
                            }
                            let expected_sig =
                                pre_probe_throughput_sig_by_id.get(relay_id).copied();
                            let cur_sig = throughput_sig_of(&cur_row);
                            let expected_row_ver =
                                pre_probe_row_ver_by_id.get(relay_id).copied().unwrap_or((0, 0));
                            let cur_row_ver = st.snapshot_relay_health_row_version(relay_id);
                            if expected_sig != Some(cur_sig) || cur_row_ver.0 != expected_row_ver.0 {
                                health_conflict_skipped_ids.push(relay_id.to_string());
                                continue;
                            }
                            let expected_rtt = pre_probe_rtt_bits_by_id.get(relay_id).copied();
                            if expected_rtt == Some(rtt_bits_of(&cur_row))
                                && cur_row_ver.1 == expected_row_ver.1
                            {
                                failed_probe_ms
                            } else {
                                cur_row.last_probe_ms
                            }
                        }
                        Ok(None) => {
                            rejected_stale_endpoint_ids.push(relay_id.to_string());
                            continue;
                        }
                        Err(_) => {
                            sql_error_ids.push(relay_id.to_string());
                            continue;
                        }
                    };
                    match st.try_commit_relay_streak_transaction_with_dir(
                        relay_id,
                        expected_prev_streak,
                        &expected_prev_fp,
                        expected_prev_batch_seq,
                        expected_prev_gen,
                        expected_prev_dir,
                        0,
                        fp,
                        batch_seq,
                        commands::RelayModerateDipStreakDirection::Any,
                        batch_commit_now,
                        || {
                            db.mark_preaccel_relay_probe_failed_if_endpoint_matches(
                                relay_id,
                                exp_identity,
                                effective_failed_rtt,
                            )
                        },
                    ) {
                        Ok(commands::RelayStreakTxOutcome::Committed) => {
                            // `mark_preaccel_relay_probe_failed_if_endpoint_matches` ALWAYS writes
                            // `last_probe_ms` (either `Some(ms)` or `NULL`), so advance BOTH axes.
                            st.bump_relay_health_row_version(relay_id, true, true);
                            any_updated = true;
                            any_substantive_health_change = true;
                            any_degradation_change_or_degraded = true;
                            if !fp.is_empty() {
                                committed_relay_dial_fps.insert(relay_id.to_string(), fp.to_string());
                            }
                            committed_collapsed_ids.push(relay_id);
                            committed_not_full_blood_ids.push(relay_id);
                            summary_parts.push(format!("{relay_name}(端到端失速/失败)"));
                        }
                        Ok(commands::RelayStreakTxOutcome::StreakConflict) => {
                            health_conflict_skipped_ids.push(relay_id.to_string());
                        }
                        Ok(commands::RelayStreakTxOutcome::EndpointRejected) => {
                            rejected_stale_endpoint_ids.push(relay_id.to_string());
                        }
                        Err(_) => {
                            sql_error_ids.push(relay_id.to_string());
                        }
                    }
                }
                ResolvedRelayPersistOp::UpdateDirectRttOnly {
                    relay_id,
                    relay_name,
                    direct_rtt_ms,
                } => {
                    // Strictly update RTT ONLY when BOTH dial identity AND pre-probe `last_probe_ms`
                    // still match (never overwriting a fresher RTT written during probing) and
                    // without clearing prior 0.0 Mbps failed sentinels.
                    match db.get_preaccel_relay(relay_id) {
                        Ok(Some(cur_row)) => {
                            if !cur_row.enabled
                                || catcloud_core::storage::PreAccelRelayDialIdentity::from_relay(
                                    &cur_row,
                                ) != *exp_identity
                            {
                                rejected_stale_endpoint_ids.push(relay_id.to_string());
                                continue;
                            }
                            let expected_rtt = pre_probe_rtt_bits_by_id.get(relay_id).copied();
                            let expected_row_ver =
                                pre_probe_row_ver_by_id.get(relay_id).copied().unwrap_or((0, 0));
                            let cur_row_ver = st.snapshot_relay_health_row_version(relay_id);
                            if expected_rtt != Some(rtt_bits_of(&cur_row))
                                || cur_row_ver.1 != expected_row_ver.1
                            {
                                health_conflict_skipped_ids.push(relay_id.to_string());
                                continue;
                            }
                        }
                        Ok(None) => {
                            rejected_stale_endpoint_ids.push(relay_id.to_string());
                            continue;
                        }
                        Err(_) => {
                            sql_error_ids.push(relay_id.to_string());
                            continue;
                        }
                    }
                    match db.update_preaccel_probe_rtt_only_if_endpoint_matches(
                        relay_id,
                        exp_identity,
                        direct_rtt_ms,
                    ) {
                        Ok(true) => {
                            st.bump_relay_health_row_version(relay_id, false, true);
                            any_updated = true;
                            committed_ref_fault_skip_ids.push(relay_id);
                            summary_parts.push(format!(
                                "{relay_name}(仅更新RTT={direct_rtt_ms:.1}ms，参考节点异常免责)"
                            ));
                        }
                        Ok(false) => {
                            rejected_stale_endpoint_ids.push(relay_id.to_string());
                        }
                        Err(_) => {
                            sql_error_ids.push(relay_id.to_string());
                        }
                    }
                }
            }
        }
    }
    let prev_soft_hold_filtered = prev_soft_hold.and_then(|mut hold| {
        for stale_id in &rejected_stale_endpoint_ids {
            hold.moderate_non_collapsed_relays.remove(stale_id);
        }
        for collapsed_id in &committed_collapsed_ids {
            hold.moderate_non_collapsed_relays.remove(*collapsed_id);
        }
        for conflicted_id in &health_conflict_skipped_ids {
            hold.moderate_non_collapsed_relays.remove(conflicted_id);
        }
        (!hold.moderate_non_collapsed_relays.is_empty()).then_some(hold)
    });
    if had_persist_ops && !any_updated && !sql_error_ids.is_empty() {
        if published_provisional_soft_hold {
            let _ = st.restore_relay_batch_soft_hold_state_if_version(
                soft_hold_token,
                prev_soft_hold_filtered,
                commands::RELAY_BATCH_SOFT_HOLD_TTL,
            );
        }
        for stale_id in &rejected_stale_endpoint_ids {
            let old_fp = fp_by_id.get(stale_id.as_str()).map(String::as_str).unwrap_or("");
            st.reset_relay_low_down_streak_if_endpoint_matches(stale_id, old_fp);
            st.reset_preaccel_high_priority_healthy_streak_if_endpoint_matches(stale_id, old_fp);
            st.remove_relay_from_batch_soft_hold_if_endpoint_matches(stale_id, old_fp);
        }
        return RelaySpeedCheckOutcome::YieldedOrBusy;
    }
    for stale_id in &rejected_stale_endpoint_ids {
        batch_ctx.fresh_healthy_relay_ids.remove(stale_id);
        batch_ctx.fresh_e2e_speeds.remove(stale_id);
        batch_ctx.fresh_direct_rtt_ms.remove(stale_id);
        batch_ctx.moderate_non_collapsed_relay_ids.remove(stale_id);
        batch_ctx.debounced_this_batch_relay_ids.remove(stale_id);
        let old_fp = fp_by_id.get(stale_id.as_str()).map(String::as_str).unwrap_or("");
        st.reset_relay_low_down_streak_if_endpoint_matches(stale_id, old_fp);
        st.reset_preaccel_high_priority_healthy_streak_if_endpoint_matches(stale_id, old_fp);
    }
    for skipped_id in sql_error_ids.iter().chain(health_conflict_skipped_ids.iter()) {
        batch_ctx.fresh_healthy_relay_ids.remove(skipped_id);
        batch_ctx.fresh_e2e_speeds.remove(skipped_id);
        batch_ctx.fresh_direct_rtt_ms.remove(skipped_id);
        batch_ctx.moderate_non_collapsed_relay_ids.remove(skipped_id);
        batch_ctx.debounced_this_batch_relay_ids.remove(skipped_id);
    }
    if !rejected_stale_endpoint_ids.is_empty()
        || !sql_error_ids.is_empty()
        || !health_conflict_skipped_ids.is_empty()
    {
        // Recompute `batch_no_fresh_bidirectional_healthy` strictly over the remaining
        // committed comparable observations so stale/deleted/errored/conflicted rows never skew verdict.
        let excluded_set: HashSet<&str> = rejected_stale_endpoint_ids
            .iter()
            .chain(sql_error_ids.iter())
            .chain(health_conflict_skipped_ids.iter())
            .map(String::as_str)
            .collect();
        let remaining_obs: Vec<_> = observations
            .iter()
            .filter(|o| !excluded_set.contains(o.relay_id.as_str()))
            .cloned()
            .collect();
        let recomputed = build_relay_batch_failover_context(&remaining_obs);
        batch_ctx.batch_no_fresh_bidirectional_healthy =
            recomputed.batch_no_fresh_bidirectional_healthy;
    }
    batch_ctx.committed_e2e_relay_ids = committed_e2e_ids;
    batch_ctx.committed_relay_dial_fps = committed_relay_dial_fps;
    batch_ctx.committed_full_blood_relay_ids = committed_full_blood_healthy_ids
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    for relay_id in committed_full_blood_healthy_ids {
        let fp = fp_by_id.get(relay_id).map(String::as_str).unwrap_or("");
        st.record_preaccel_high_priority_healthy_pass(relay_id, fp, batch_seq, batch_commit_now);
    }
    for relay_id in committed_not_full_blood_ids {
        let fp = fp_by_id.get(relay_id).map(String::as_str).unwrap_or("");
        st.reset_preaccel_high_priority_healthy_streak_if_endpoint_matches(relay_id, fp);
    }
    for relay_id in committed_ref_fault_skip_ids {
        let fp = fp_by_id.get(relay_id).map(String::as_str).unwrap_or("");
        st.record_preaccel_high_priority_ref_fault_skip(relay_id, fp, batch_commit_now);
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
                ref_node_display,
                summary_parts.join("、")
            ),
        );
    }
    // Settle version-CAS soft-hold publication/clear/rollback FIRST (never mutating our own
    // `soft_hold_token` ahead of CAS!), then apply fingerprint-scoped post-settlement evictions so
    // any concurrently updated hold is also stripped of stale/collapsed endpoints.
    let mut soft_hold_cas_published = true;
    if any_substantive_health_change {
        if batch_ctx.batch_no_fresh_bidirectional_healthy
            && !batch_ctx.moderate_non_collapsed_relay_ids.is_empty()
        {
            let final_soft_hold_map: HashMap<String, String> = batch_ctx
                .moderate_non_collapsed_relay_ids
                .iter()
                .map(|id| {
                    let fp = fp_by_id
                        .get(id.as_str())
                        .cloned()
                        .unwrap_or_default();
                    (id.clone(), fp)
                })
                .collect();
            soft_hold_cas_published =
                st.commit_relay_batch_soft_hold_if_version(soft_hold_token, final_soft_hold_map);
        } else if !batch_ctx.fresh_healthy_relay_ids.is_empty()
            || batch_ctx.batch_no_fresh_bidirectional_healthy
        {
            soft_hold_cas_published = st.clear_relay_batch_soft_hold_if_version(soft_hold_token);
        } else if published_provisional_soft_hold {
            let _ = st.restore_relay_batch_soft_hold_state_if_version(
                soft_hold_token,
                prev_soft_hold_filtered,
                commands::RELAY_BATCH_SOFT_HOLD_TTL,
            );
        }
    } else if published_provisional_soft_hold {
        // Every conditional DB write in this batch was rejected/conflicted; version-checked rollback
        // restores prior soft-hold (stripped of mutated/collapsed/conflicted relays) without clobbering newer holds.
        let _ = st.restore_relay_batch_soft_hold_state_if_version(
            soft_hold_token,
            prev_soft_hold_filtered,
            commands::RELAY_BATCH_SOFT_HOLD_TTL,
        );
    }
    for stale_id in &rejected_stale_endpoint_ids {
        let old_fp = fp_by_id.get(stale_id.as_str()).map(String::as_str).unwrap_or("");
        st.remove_relay_from_batch_soft_hold_if_endpoint_matches(stale_id, old_fp);
    }
    for relay_id in &committed_collapsed_ids {
        let fp = fp_by_id.get(*relay_id).map(String::as_str).unwrap_or("");
        st.remove_relay_from_batch_soft_hold_if_endpoint_matches(relay_id, fp);
    }

    if any_substantive_health_change {
        // If our batch's soft-hold CAS was superseded by a newer concurrent writer, do NOT feed
        // this superseded local `batch_ctx` as authoritative soft-hold facts into `ctrl.rs` — pass
        // `None` so `ctrl.rs` reads the latest fingerprint-authenticated shared soft-hold instead!
        let failover_batch_ctx = if !soft_hold_cas_published {
            None
        } else if batch_ctx.batch_no_fresh_bidirectional_healthy
            || !batch_ctx.fresh_healthy_relay_ids.is_empty()
        {
            Some(&batch_ctx)
        } else {
            None
        };
        if let Some(failover) = commands::maybe_auto_failover_degraded_preaccel_relay_with_batch(
            app,
            st,
            "后台错峰中转体检",
            failover_batch_ctx,
        )
        .await
        {
            if let Some(ref dep_id) = failover.departed_relay_id {
                st.reset_relay_low_down_streak(dep_id);
            }
        } else {
            let smooth_returned = soft_hold_cas_published
                && !batch_ctx.batch_no_fresh_bidirectional_healthy
                && !batch_ctx.fresh_e2e_speeds.is_empty()
                && commands::maybe_smooth_return_to_higher_priority_preaccel_relay(
                    app,
                    st,
                    "后台错峰中转体检",
                    &batch_ctx,
                )
                .await
                .is_some();
            if !smooth_returned && cfg.preaccel.auto_failover && any_degradation_change_or_degraded {
                // Wake `preaccel_guard` immediately unless this batch was specifically soft-held due
                // to all-sub-3M non-collapsed readings (still wake if the entire reachable pool now
                // has zero clean backups so `should_signal_fast_relay_recovery_edge` fires promptly).
                let debouncing_after = st.snapshot_active_low_down_debounce_relay_ids();
                let all_unclean_now = st
                    .storage
                    .lock()
                    .ok()
                    .and_then(|db| db.list_preaccel_relays(true).ok())
                    .is_some_and(|relays| {
                        all_reachable_enabled_relays_throughput_degraded_with_debounce(
                            &relays,
                            fresh_guidance.as_ref(),
                            &debouncing_after,
                        )
                    });
                if !batch_ctx.batch_no_fresh_bidirectional_healthy || all_unclean_now {
                    st.request_preaccel_health_recheck();
                }
            }
        }
    }

    if !sql_error_ids.is_empty() || !health_conflict_skipped_ids.is_empty() {
        // Preserve retry / fast-recovery eligibility whenever any row failed with a SQL error OR
        // was skipped due to a concurrent health/streak conflict in this batch.
        return RelaySpeedCheckOutcome::YieldedOrBusy;
    }

    RelaySpeedCheckOutcome::Completed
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
            snap.down_mbps = Some(25.0);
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
                confirmed_slow_down: false,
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
                confirmed_slow_down: false,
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
                confirmed_slow_down: false,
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
            chain_http_status_error: false,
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
                chain_http_status_error: false,
            },
            RelayMaintObservation {
                relay_id: "r2".into(),
                relay_name: "SH".into(),
                direct_rtt_ms: Some(24.0),
                chain_ok: false,
                chain_up_mbps: None,
                chain_down_mbps: None,
                chain_http_status_error: false,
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
                chain_http_status_error: false,
            },
            RelayMaintObservation {
                relay_id: "r-sh".into(),
                relay_name: "SH".into(),
                direct_rtt_ms: Some(19.1),
                chain_ok: true,
                chain_up_mbps: Some(0.52),
                chain_down_mbps: None,
                chain_http_status_error: false,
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
                chain_http_status_error: false,
            },
            RelayMaintObservation {
                relay_id: "r-sh".into(),
                relay_name: "SH".into(),
                direct_rtt_ms: Some(19.1),
                chain_ok: true,
                chain_up_mbps: Some(0.52),
                chain_down_mbps: None,
                chain_http_status_error: false,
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
                chain_http_status_error: false,
            },
            RelayMaintObservation {
                relay_id: "r-sh".into(),
                relay_name: "SH".into(),
                direct_rtt_ms: Some(19.1),
                chain_ok: true,
                chain_up_mbps: Some(20.0),
                chain_down_mbps: Some(1.8),
                chain_http_status_error: false,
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

        // Unmeasured download baseline (`prev_down == None`) MUST persist the measured dip
        // directly rather than writing NULL and masquerading as healthy in SQLite.
        let dip_no_baseline = apply_relay_low_down_debounce(Some(15.0), Some(2.4), None, || {
            streak += 1;
            streak
        });
        assert_eq!(
            dip_no_baseline,
            RelayLowDownDebounceOutcome::Persist {
                effective_down_mbps: Some(2.4),
                confirmed_after_debounce: false,
                reset_streak: true,
            }
        );
        assert_eq!(streak, 0);

        // Mid-window recovery (>= 3.0M) resets streak so a later dip with a healthy baseline starts fresh at round 1.
        let dip_again = apply_relay_low_down_debounce(Some(15.0), Some(2.4), Some(14.0), || {
            streak += 1;
            streak
        });
        assert_eq!(
            dip_again,
            RelayLowDownDebounceOutcome::HoldBaselineForDebounce {
                preserved_down_mbps: Some(14.0),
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
    fn relay_moderate_upload_dip_debounces_first_round_confirms_second_blocks_oscillation_and_whitewash() {
        let mut streak = 0u32;

        // 1. Exact 11:37:08 replay: Ali-SH single-round moderate upload dip (2.35M up / 17.5M down)
        //    on healthy prior baseline (26.0M up / 14.0M down) -> hold prior upload baseline.
        let r1 = apply_relay_moderate_dip_debounce(
            Some(2.35),
            Some(17.5),
            Some(26.0),
            Some(14.0),
            false,
            || {
                streak += 1;
                streak
            },
        );
        assert_eq!(
            r1,
            RelayModerateDipDebounceOutcome::HoldBaselineForDebounce {
                direction: RelayModerateDipDirection::UpOnly,
                effective_up_mbps: Some(26.0),
                effective_down_mbps: Some(17.5),
                observed_up_mbps: 2.35,
                observed_down_mbps: 17.5,
            }
        );
        assert_eq!(streak, 1);

        // 2. Exact 11:38:54 recovery (26.9M up / 14.1M down) -> persists immediately and resets streak.
        let rec = apply_relay_moderate_dip_debounce(
            Some(26.9),
            Some(14.1),
            Some(26.0),
            Some(17.5),
            false,
            || {
                streak += 1;
                streak
            },
        );
        assert_eq!(
            rec,
            RelayModerateDipDebounceOutcome::Persist {
                effective_up_mbps: Some(26.9),
                effective_down_mbps: Some(14.1),
                confirmed_after_debounce: false,
                confirmed_direction: None,
                reset_streak: true,
            }
        );
        streak = 0;

        // 3. Two consecutive moderate upload dips -> 2nd round confirms and persists 2.2M.
        let u1 = apply_relay_moderate_dip_debounce(
            Some(2.35),
            Some(17.5),
            Some(26.9),
            Some(14.1),
            false,
            || {
                streak += 1;
                streak
            },
        );
        assert!(matches!(
            u1,
            RelayModerateDipDebounceOutcome::HoldBaselineForDebounce {
                direction: RelayModerateDipDirection::UpOnly,
                ..
            }
        ));
        let u2 = apply_relay_moderate_dip_debounce(
            Some(2.2),
            Some(16.0),
            Some(26.9),
            Some(17.5),
            false,
            || {
                streak += 1;
                streak
            },
        );
        assert_eq!(
            u2,
            RelayModerateDipDebounceOutcome::Persist {
                effective_up_mbps: Some(2.2),
                effective_down_mbps: Some(16.0),
                confirmed_after_debounce: true,
                confirmed_direction: Some(RelayModerateDipDirection::UpOnly),
                reset_streak: true,
            }
        );
        streak = 0;

        // 4. Cross-direction oscillation (Round 1 up-only dip -> Round 2 down-only dip) MUST NOT
        //    stay debounced indefinitely: Round 2 hits streak == 2 and confirms immediately.
        let osc1 = apply_relay_moderate_dip_debounce(
            Some(2.4),
            Some(17.0),
            Some(20.0),
            Some(15.0),
            false,
            || {
                streak += 1;
                streak
            },
        );
        assert!(matches!(
            osc1,
            RelayModerateDipDebounceOutcome::HoldBaselineForDebounce {
                direction: RelayModerateDipDirection::UpOnly,
                ..
            }
        ));
        let osc2 = apply_relay_moderate_dip_debounce(
            Some(18.0),
            Some(2.4),
            Some(20.0),
            Some(17.0),
            false,
            || {
                streak += 1;
                streak
            },
        );
        assert_eq!(
            osc2,
            RelayModerateDipDebounceOutcome::Persist {
                effective_up_mbps: Some(18.0),
                effective_down_mbps: Some(2.4),
                confirmed_after_debounce: true,
                confirmed_direction: Some(RelayModerateDipDirection::DownOnly),
                reset_streak: true,
            }
        );
        streak = 0;

        // 5. Severe upload collapse (< 1.0 Mbps) and bidirectional < 3.0 Mbps MUST persist on Round 1.
        let col = apply_relay_moderate_dip_debounce(
            Some(0.7),
            Some(17.5),
            Some(20.0),
            Some(15.0),
            false,
            || {
                streak += 1;
                streak
            },
        );
        assert_eq!(
            col,
            RelayModerateDipDebounceOutcome::Persist {
                effective_up_mbps: Some(0.7),
                effective_down_mbps: Some(17.5),
                confirmed_after_debounce: false,
                confirmed_direction: None,
                reset_streak: true,
            }
        );
        assert_eq!(streak, 0);

        let both_low = apply_relay_moderate_dip_debounce(
            Some(2.4),
            Some(2.4),
            Some(20.0),
            Some(15.0),
            false,
            || {
                streak += 1;
                streak
            },
        );
        assert_eq!(
            both_low,
            RelayModerateDipDebounceOutcome::Persist {
                effective_up_mbps: Some(2.4),
                effective_down_mbps: Some(2.4),
                confirmed_after_debounce: false,
                confirmed_direction: None,
                reset_streak: true,
            }
        );
        assert_eq!(streak, 0);

        // 6. Anti-whitewash: a relay already degraded in DB on upload (1.8M) that measures
        //    (20.0M up, 2.4M down) MUST NOT debounce down and accidentally write (20.0M, 15.0M).
        let no_whitewash_down = apply_relay_moderate_dip_debounce(
            Some(20.0),
            Some(2.4),
            Some(1.8),
            Some(15.0),
            true,
            || {
                streak += 1;
                streak
            },
        );
        assert_eq!(
            no_whitewash_down,
            RelayModerateDipDebounceOutcome::Persist {
                effective_up_mbps: Some(20.0),
                effective_down_mbps: Some(2.4),
                confirmed_after_debounce: false,
                confirmed_direction: None,
                reset_streak: true,
            }
        );
        assert_eq!(streak, 0);

        // Symmetric anti-whitewash: degraded in DB on download (1.8M) measuring (2.4M up, 20.0M down).
        let no_whitewash_up = apply_relay_moderate_dip_debounce(
            Some(2.4),
            Some(20.0),
            Some(15.0),
            Some(1.8),
            true,
            || {
                streak += 1;
                streak
            },
        );
        assert_eq!(
            no_whitewash_up,
            RelayModerateDipDebounceOutcome::Persist {
                effective_up_mbps: Some(2.4),
                effective_down_mbps: Some(20.0),
                confirmed_after_debounce: false,
                confirmed_direction: None,
                reset_streak: true,
            }
        );
        assert_eq!(streak, 0);

        // 7. SQLite round-trip: unmeasured relay (`prev_up=None`) on first upload dip MUST NOT
        //    fabricate fake upload via legacy `last_mbps`, and a direct-only degraded relay MUST
        //    NOT be whitewashed by a first-round one-way dip.
        let storage = catcloud_core::storage::Storage::open_in_memory().expect("mem storage");
        let mut r_new = catcloud_core::models::PreAccelRelay {
            id: "r-new".into(),
            name: "New-Relay".into(),
            protocol: "anytls".into(),
            server: "203.0.113.50".into(),
            port: 443,
            password: "pw".into(),
            enabled: true,
            priority: 10,
            last_probe_ms: Some(20.0),
            ..Default::default()
        };
        storage.upsert_preaccel_relay(&r_new).unwrap();
        let ident_new = catcloud_core::storage::PreAccelRelayDialIdentity::from_relay(&r_new);
        let first_unmeasured_up = apply_relay_moderate_dip_debounce(
            Some(2.35),
            Some(17.5),
            r_new.last_up_mbps,
            r_new.last_down_mbps,
            is_relay_throughput_degraded(&r_new),
            || {
                streak += 1;
                streak
            },
        );
        assert_eq!(
            first_unmeasured_up,
            RelayModerateDipDebounceOutcome::Persist {
                effective_up_mbps: Some(2.35),
                effective_down_mbps: Some(17.5),
                confirmed_after_debounce: false,
                confirmed_direction: None,
                reset_streak: true,
            }
        );
        assert_eq!(streak, 0);
        storage
            .replace_preaccel_e2e_speed_metrics_if_endpoint_matches(
                &r_new.id,
                &ident_new,
                Some(20.0),
                Some(2.35),
                Some(17.5),
                Some(Some("TW-05")),
            )
            .unwrap();
        let reloaded_new = storage.get_preaccel_relay(&r_new.id).unwrap().unwrap();
        assert_eq!(reloaded_new.last_up_mbps, Some(2.35));
        assert!(is_relay_throughput_degraded(&reloaded_new));

        // Direct-only degraded relay (`last_direct_down_mbps=1.2`, E2E fields None) -> MUST persist
        // low E2E instead of whitewashing direct degradation.
        r_new.id = "r-direct-deg".into();
        r_new.last_direct_up_mbps = Some(15.0);
        r_new.last_direct_down_mbps = Some(1.2);
        storage.upsert_preaccel_relay(&r_new).unwrap();
        let ident_dir = catcloud_core::storage::PreAccelRelayDialIdentity::from_relay(&r_new);
        assert!(is_relay_throughput_degraded(&r_new));
        let dir_deb = apply_relay_moderate_dip_debounce(
            Some(17.5),
            Some(2.35),
            r_new.last_up_mbps,
            r_new.last_down_mbps,
            is_relay_throughput_degraded(&r_new),
            || {
                streak += 1;
                streak
            },
        );
        assert_eq!(
            dir_deb,
            RelayModerateDipDebounceOutcome::Persist {
                effective_up_mbps: Some(17.5),
                effective_down_mbps: Some(2.35),
                confirmed_after_debounce: false,
                confirmed_direction: None,
                reset_streak: true,
            }
        );
        storage
            .replace_preaccel_e2e_speed_metrics_if_endpoint_matches(
                &r_new.id,
                &ident_dir,
                Some(20.0),
                Some(17.5),
                Some(2.35),
                Some(Some("TW-05")),
            )
            .unwrap();
        let reloaded_dir = storage.get_preaccel_relay(&r_new.id).unwrap().unwrap();
        assert!(is_relay_throughput_degraded(&reloaded_dir));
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
                confirmed_slow_down: false,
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
                confirmed_slow_down: false,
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

        let now_inst = Instant::now() + Duration::from_secs(3600);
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
                    confirmed_slow_down: false,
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

    #[test]
    fn experience_group_auto_failover_bare_direct_smoothly_returns_to_preaccel_primary_with_strict_guards()
    {
        use catcloud_core::core_adapter::config_compiler::CompiledDialerBinding;
        use catcloud_core::models::DynamicFilterSpec;

        let now_inst = Instant::now();
        let now_utc = Utc::now();

        let make_node = |id: &str, name: &str, proto: &str, region: &str, entry_dir: bool| ProxyNode {
            id: id.into(),
            sub_id: "sub-1".into(),
            name: name.into(),
            protocol: proto.into(),
            server: "203.0.113.10".into(),
            port: 22509,
            raw_config: serde_json::json!({}),
            region_code: region.into(),
            multiplier: 2.0,
            is_443_native: false,
            preaccel_eligible: !entry_dir,
            preaccel_override: None,
            entry_direct_verified: entry_dir,
            tags: Vec::new(),
            enabled: true,
            chain_dialer: None,
            ..ProxyNode::default()
        };

        let bare_active = make_node("tw-03-a", "台湾 03 [A]", "anytls", "TW", true);
        let pre_tw07 = make_node("tw-07-2x", "台湾 07 | 2x", "trojan", "TW", false);
        let pre_tw06 = make_node("tw-06-2x", "台湾 06 | 2x", "trojan", "TW", false);
        let pre_tw_cool = make_node("tw-cool", "台湾 Cooling", "trojan", "TW", false);
        let pre_tw_dirty = make_node("tw-dirty", "台湾 Dirty", "trojan", "TW", false);
        let pre_tw_lowdl = make_node("tw-lowdl", "台湾 LowDL", "trojan", "TW", false);
        let pre_jp = make_node("jp-pre", "日本 Pre", "trojan", "JP", false);
        let other_bare = make_node("tw-02-a", "台湾 02 [A]", "anytls", "TW", true);
        let nodes = vec![
            bare_active.clone(),
            pre_tw07.clone(),
            pre_tw06.clone(),
            pre_tw_cool.clone(),
            pre_tw_dirty.clone(),
            pre_tw_lowdl.clone(),
            pre_jp.clone(),
            other_bare.clone(),
        ];

        let mut topo = CompiledRoutingTopology::default();
        topo.bindings.insert("tw-03-a".into(), CompiledDialerBinding::Direct);
        topo.bindings.insert("tw-02-a".into(), CompiledDialerBinding::Direct);
        topo.bindings.insert("tw-07-2x".into(), CompiledDialerBinding::GlobalPreAccel);
        topo.bindings.insert("tw-06-2x".into(), CompiledDialerBinding::AffinityPreAccel("aff".into()));
        topo.bindings.insert("tw-cool".into(), CompiledDialerBinding::GlobalPreAccel);
        topo.bindings.insert("tw-dirty".into(), CompiledDialerBinding::GlobalPreAccel);
        topo.bindings.insert("tw-lowdl".into(), CompiledDialerBinding::GlobalPreAccel);
        topo.bindings.insert("jp-pre".into(), CompiledDialerBinding::GlobalPreAccel);

        let make_snap = |id: &str, up: f64, down: f64, lat: f64, clean: bool| {
            let mut s = mk_clean_fresh_snap(id, now_utc, Some(2));
            s.latency_ms = Some(lat);
            s.up_mbps = Some(up);
            s.down_mbps = Some(down);
            s.google_clean = Some(clean);
            s
        };
        let mut snaps = HashMap::new();
        snaps.insert("tw-03-a".into(), make_snap("tw-03-a", 3.5, 4.5, 165.0, true));
        snaps.insert("tw-07-2x".into(), make_snap("tw-07-2x", 22.0, 48.0, 80.0, true));
        snaps.insert("tw-06-2x".into(), make_snap("tw-06-2x", 14.0, 30.0, 95.0, true));
        snaps.insert("tw-cool".into(), make_snap("tw-cool", 50.0, 90.0, 50.0, true));
        snaps.insert("tw-dirty".into(), make_snap("tw-dirty", 60.0, 90.0, 50.0, false));
        snaps.insert("tw-lowdl".into(), make_snap("tw-lowdl", 30.0, 2.5, 60.0, true));
        snaps.insert("jp-pre".into(), make_snap("jp-pre", 80.0, 95.0, 45.0, true));
        snaps.insert("tw-02-a".into(), make_snap("tw-02-a", 40.0, 70.0, 70.0, true));

        let mut pool = NodeHealthPool::new();
        pool.record_session_storm_failure("tw-cool", now_inst);

        let req = vec![AccountGuardService::GoogleClean];
        let mut group = MultiGroup {
            id: "grp-tw".into(),
            name: "台湾多选组".into(),
            mode: MultiGroupMode::StickyBest,
            dynamic_filter: Some(DynamicFilterSpec {
                region_codes: vec!["TW".into()],
                ..DynamicFilterSpec::default()
            }),
            member_node_ids: Vec::new(),
            active_node_id: Some("tw-03-a".into()),
            formula_expr: catcloud_core::models::DEFAULT_MAX_PERF_FORMULA.into(),
            ..MultiGroup::default()
        };
        let all_groups = vec![group.clone()];

        // 1. Auto-failed-over bare-direct active with live healthy preaccel -> picks top-scoring
        //    clean pre-accelerated `tw-07-2x`, skipping cooling, dirty, low-dl, bare-direct & JP.
        let dec = decide_preaccel_return_smooth_switch(
            &group,
            &bare_active,
            &nodes,
            &nodes,
            &all_groups,
            &snaps,
            &HashMap::new(),
            Some(&pool),
            &topo,
            true,
            true,
            &req,
            30,
            &HashSet::new(),
            now_inst,
            now_utc,
        )
        .expect("auto-failover bare-direct must smoothly return to healthy preaccel primary");
        assert_eq!(dec.to_node_id, "tw-07-2x");
        assert!(!dec.recovered_from_recent_storm);

        // 2. Manual selection (`active_is_auto_failover == false`) MUST NEVER be overridden!
        assert!(
            decide_preaccel_return_smooth_switch(
                &group,
                &bare_active,
                &nodes,
                &nodes,
                &all_groups,
                &snaps,
                &HashMap::new(),
                Some(&pool),
                &topo,
                true,
                false,
                &req,
                30,
                &HashSet::new(),
                now_inst,
                now_utc,
            )
            .is_none()
        );

        // 3. Degraded/disabled domestic preaccel (`preaccel_live_healthy == false`) MUST block.
        assert!(
            decide_preaccel_return_smooth_switch(
                &group,
                &bare_active,
                &nodes,
                &nodes,
                &all_groups,
                &snaps,
                &HashMap::new(),
                Some(&pool),
                &topo,
                false,
                true,
                &req,
                30,
                &HashSet::new(),
                now_inst,
                now_utc,
            )
            .is_none()
        );

        // 4. Explicit user opt-out `preaccel_override = Some(false)` on active node MUST block.
        let mut opt_out_active = bare_active.clone();
        opt_out_active.preaccel_override = Some(false);
        let mut nodes_opt_out = nodes.clone();
        nodes_opt_out[0] = opt_out_active.clone();
        assert!(
            decide_preaccel_return_smooth_switch(
                &group,
                &opt_out_active,
                &nodes_opt_out,
                &nodes_opt_out,
                &all_groups,
                &snaps,
                &HashMap::new(),
                Some(&pool),
                &topo,
                true,
                true,
                &req,
                30,
                &HashSet::new(),
                now_inst,
                now_utc,
            )
            .is_none()
        );

        // 5. Cheap-first data-saver groups MUST NOT trigger preaccel return (managed by cheap return).
        let mut cheap_group = group.clone();
        cheap_group.formula_expr = catcloud_core::models::DEFAULT_CHEAP_FIRST_FORMULA.into();
        assert!(
            decide_preaccel_return_smooth_switch(
                &cheap_group,
                &bare_active,
                &nodes,
                &nodes,
                &all_groups,
                &snaps,
                &HashMap::new(),
                Some(&pool),
                &topo,
                true,
                true,
                &req,
                30,
                &HashSet::new(),
                now_inst,
                now_utc,
            )
            .is_none()
        );

        // 6. Fresh sample with low download (`1.5 < 4.0`) MUST block even when DB has 48M!
        let mut fresh_bad = HashMap::new();
        fresh_bad.insert(
            "tw-07-2x".into(),
            SustainedUploadSample {
                ok: true,
                up_mbps: Some(20.0),
                down_ok: true,
                down_mbps: Some(1.5),
                latency_ms: Some(80.0),
                confirmed_slow: false,
                confirmed_slow_down: false,
            },
        );
        let dec_after_bad = decide_preaccel_return_smooth_switch(
            &group,
            &bare_active,
            &nodes,
            &nodes,
            &all_groups,
            &snaps,
            &fresh_bad,
            Some(&pool),
            &topo,
            true,
            true,
            &req,
            30,
            &HashSet::new(),
            now_inst,
            now_utc,
        )
        .expect("should skip fresh-low-dl tw-07-2x and fall back to healthy tw-06-2x");
        assert_eq!(dec_after_bad.to_node_id, "tw-06-2x");

        // 7. Already-accelerated active node MUST NEVER bounce to another preaccel node here.
        group.active_node_id = Some("tw-06-2x".into());
        assert!(
            decide_preaccel_return_smooth_switch(
                &group,
                &pre_tw06,
                &nodes,
                &nodes,
                &all_groups,
                &snaps,
                &HashMap::new(),
                Some(&pool),
                &topo,
                true,
                true,
                &req,
                30,
                &HashSet::new(),
                now_inst,
                now_utc,
            )
            .is_none()
        );
    }

    #[test]
    fn preaccel_return_tier1_recent_storm_requires_fresh_fast_probe_and_selector_forces_reprobe() {
        use catcloud_core::core_adapter::config_compiler::CompiledDialerBinding;

        let now_inst = Instant::now() + Duration::from_secs(3600);
        let now_utc = Utc::now();
        let bare_active = ProxyNode {
            id: "tw-bare".into(),
            name: "台湾 03 [A]".into(),
            protocol: "anytls".into(),
            entry_direct_verified: true,
            enabled: true,
            ..ProxyNode::default()
        };
        let tier1_pre = ProxyNode {
            id: "tw-05-2x".into(),
            name: "台湾 05 | 2x".into(),
            protocol: "trojan".into(),
            preaccel_eligible: true,
            enabled: true,
            ..ProxyNode::default()
        };
        let nodes = vec![bare_active.clone(), tier1_pre.clone()];
        let group = MultiGroup {
            id: "grp-tw".into(),
            name: "台湾多选组".into(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec!["tw-bare".into(), "tw-05-2x".into()],
            active_node_id: Some("tw-bare".into()),
            ..MultiGroup::default()
        };
        let all_groups = vec![group.clone()];
        let mut topo = CompiledRoutingTopology::default();
        topo.bindings.insert("tw-bare".into(), CompiledDialerBinding::Direct);
        topo.bindings.insert("tw-05-2x".into(), CompiledDialerBinding::GlobalPreAccel);

        // Simulate a storm 25 minutes ago: 15m hard cooldown expired & L0 reset cleared recovery
        // attention, yet 2h `runtime_instability_tier == 1` remains active.
        let mut pool = NodeHealthPool::new();
        let t_storm = now_inst - Duration::from_secs(25 * 60);
        pool.record_session_storm_failure("tw-05-2x", t_storm);
        pool.reset_node_at("tw-05-2x", now_inst - Duration::from_secs(60));
        assert!(!pool.is_in_cooldown("tw-05-2x", now_inst));
        assert_eq!(pool.runtime_instability_tier("tw-05-2x", now_inst), 1);

        let mut snaps = HashMap::new();
        // Both nodes have 8-minute-old DB records (normally < 30m stale threshold!).
        let mut s_bare = mk_clean_fresh_snap("tw-bare", now_utc, Some(8));
        s_bare.up_mbps = Some(4.0);
        s_bare.down_mbps = Some(4.0);
        snaps.insert("tw-bare".into(), s_bare);
        let mut s_pre = mk_clean_fresh_snap("tw-05-2x", now_utc, Some(8));
        s_pre.up_mbps = Some(25.0);
        s_pre.down_mbps = Some(45.0);
        snaps.insert("tw-05-2x".into(), s_pre);

        let req = vec![AccountGuardService::GoogleClean];
        // 1. Without a fresh L2 probe in this round, Tier-1 node MUST NOT be trusted on stale DB alone.
        assert!(
            decide_preaccel_return_smooth_switch(
                &group,
                &bare_active,
                &nodes,
                &nodes,
                &all_groups,
                &snaps,
                &HashMap::new(),
                Some(&pool),
                &topo,
                true,
                true,
                &req,
                30,
                &HashSet::new(),
                now_inst,
                now_utc,
            )
            .is_none()
        );

        // 2. `select_l2_maintenance_candidates_with_preaccel_priority` MUST force-select both the
        //    8m-old active bare-direct node (>5m recheck floor) AND the 8m-old Tier-1 preaccel
        //    candidate so stale DB never deadlocks recovery!
        let pre_gids: HashSet<String> = ["grp-tw".to_string()].into_iter().collect();
        let picked = select_l2_maintenance_candidates_with_preaccel_priority(
            &[(&group, &bare_active, req.clone())],
            &nodes,
            &nodes,
            &all_groups,
            &snaps,
            None,
            Some(&pool),
            Some(&topo),
            &pre_gids,
            &HashMap::new(),
            30,
            now_inst,
            now_utc,
            POOL_MAINT_STALE_SPEED_SECS,
            4,
        );
        let picked_ids: Vec<&str> = picked.iter().map(|n| n.id.as_str()).collect();
        assert_eq!(picked_ids, vec!["tw-bare", "tw-05-2x"]);

        // 3. Once fresh L2 verifies `>= 8/8 Mbps`, Tier-1 node is allowed to rescue from bare direct.
        let mut fresh_ok = HashMap::new();
        fresh_ok.insert(
            "tw-05-2x".into(),
            SustainedUploadSample {
                ok: true,
                up_mbps: Some(12.5),
                down_ok: true,
                down_mbps: Some(26.0),
                latency_ms: Some(82.0),
                confirmed_slow: false,
                confirmed_slow_down: false,
            },
        );
        let dec = decide_preaccel_return_smooth_switch(
            &group,
            &bare_active,
            &nodes,
            &nodes,
            &all_groups,
            &snaps,
            &fresh_ok,
            Some(&pool),
            &topo,
            true,
            true,
            &req,
            30,
            &HashSet::new(),
            now_inst,
            now_utc,
        )
        .expect("fresh >= 8/8 Mbps probe must allow Tier-1 preaccel recovery");
        assert_eq!(dec.to_node_id, "tw-05-2x");
        assert!(dec.recovered_from_recent_storm);
    }

    #[test]
    fn slow_active_smooth_switch_rescues_confirmed_download_collapse_with_companion_upload_guard() {
        let now_utc = Utc::now();
        let now_inst = Instant::now();
        let active = mk_node("tw-03-a", "台湾 03 [A]");
        let cripple_up = mk_node("tw-cripple-up", "TW LowUp");
        let fast_clean = mk_node("tw-07-2x", "台湾 07 | 2x");
        let nodes = vec![active.clone(), cripple_up.clone(), fast_clean.clone()];
        let group = MultiGroup {
            id: "grp-tw".into(),
            name: "台湾多选组".into(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec!["tw-03-a".into(), "tw-cripple-up".into(), "tw-07-2x".into()],
            active_node_id: Some("tw-03-a".into()),
            ..MultiGroup::default()
        };
        let req = vec![AccountGuardService::GoogleClean];
        let mut snaps = HashMap::new();
        snaps.insert("tw-03-a".into(), mk_clean_fresh_snap("tw-03-a", now_utc, Some(2)));
        let mut s_crip = mk_clean_fresh_snap("tw-cripple-up", now_utc, Some(2));
        s_crip.up_mbps = Some(1.5);
        s_crip.down_mbps = Some(60.0);
        snaps.insert("tw-cripple-up".into(), s_crip);
        let mut s_fast = mk_clean_fresh_snap("tw-07-2x", now_utc, Some(2));
        s_fast.up_mbps = Some(11.5);
        s_fast.down_mbps = Some(22.6);
        snaps.insert("tw-07-2x".into(), s_fast);

        let mut samples = HashMap::new();
        // Active has okay upload (5.5M) but collapsed download (0.5M = ~64 KB/s): unconfirmed first.
        samples.insert(
            "tw-03-a".into(),
            SustainedUploadSample {
                ok: true,
                up_mbps: Some(5.5),
                down_ok: true,
                down_mbps: Some(0.5),
                latency_ms: Some(165.0),
                confirmed_slow: false,
                confirmed_slow_down: false,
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
                now_utc,
            )
            .is_none(),
            "unconfirmed single download dip must not switch"
        );

        // Once double-confirmed slow download -> skips upload-crippled 60M-down node and picks tw-07-2x!
        samples.get_mut("tw-03-a").unwrap().confirmed_slow_down = true;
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
            now_utc,
        )
        .expect("confirmed download collapse must trigger Download slow switch");
        assert_eq!(dec.slow_direction, SlowSwitchDirection::Download);
        assert_eq!(dec.to_node_id, "tw-07-2x");
        assert_eq!(dec.backup_down_mbps, Some(22.6));
    }

    #[test]
    fn group_selection_origin_distinguishes_auto_failover_manual_and_persisted_shell_swap() {
        use catcloud_core::models::AppConfig;
        use catcloud_core::process_guard::JobGuard;
        use catcloud_core::storage::Storage;
        use catcloud_core::strategy::health_pool::read_watchdog_state_snapshot;
        use catcloud_core::AppPaths;
        use std::sync::Arc;

        let tmp = std::env::temp_dir().join(format!(
            "catcloud_sel_origin_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let paths = AppPaths::from_data_dir(tmp.clone(), true).expect("create temp AppPaths");
        let storage = Storage::open(&paths.db_path).expect("open temp sqlite storage");
        let job_guard = Arc::new(JobGuard::new().expect("create JobGuard"));
        let state = AppState::new(paths.clone(), AppConfig::default(), storage, job_guard.clone());
        let now_utc = Utc::now();

        // 1. Fresh state -> not auto failover & O(1) fast-path false.
        assert!(!state.has_any_auto_failover_group());
        assert!(!state.is_group_active_auto_failover("grp-tw", "tw-03-a"));

        // 2. Auto failover + auto switch-into recorded and persisted.
        let ev = WatchdogDecisionEvent {
            timestamp: now_utc.to_rfc3339(),
            group_id: "grp-tw".into(),
            group_name: "台湾多选组".into(),
            trigger_reason: "session storm".into(),
            action: "switch_node".into(),
            from_node_id: Some("tw-05-2x".into()),
            from_node_name: Some("台湾 05 | 2x".into()),
            to_node_id: Some("tw-03-a".into()),
            to_node_name: Some("台湾 03 [A]".into()),
            current_probe_summary: "ok".into(),
            candidates: Vec::new(),
            next_recheck_at: None,
            keep_existing_connections: false,
        };
        state
            .record_watchdog_decision_event(ev, None, None)
            .expect("persist watchdog decision event");
        let ts_before_origin = read_watchdog_state_snapshot(&paths.root_data_dir)
            .expect("snapshot exists")
            .updated_at;

        state.record_group_auto_failover_node("grp-tw", "tw-03-a");
        state.record_group_auto_switch_into("grp-tw", "tw-03-a");
        assert!(state.has_any_auto_failover_group());
        assert!(state.is_group_active_auto_failover("grp-tw", "tw-03-a"));
        assert!(!state.is_group_active_auto_failover("grp-tw", "tw-07-2x"));
        assert!(
            state
                .group_last_auto_switch_into_elapsed("grp-tw", "tw-03-a", Instant::now())
                .is_some()
        );
        assert!(
            state
                .group_last_auto_switch_into_elapsed("grp-tw", "tw-07-2x", Instant::now())
                .is_none()
        );

        // Persisting origin updates MUST NOT touch `updated_at` (never revives expired cooldowns!).
        let ts_after_origin = read_watchdog_state_snapshot(&paths.root_data_dir)
            .expect("snapshot exists")
            .updated_at;
        assert_eq!(ts_before_origin, ts_after_origin);

        drop(state);

        // 3. New AppState simulating zero-downtime shell swap inherits persisted `AutoFailover`.
        let storage_swap = Storage::open(&paths.db_path).expect("reopen sqlite");
        let state_swap = AppState::new(
            paths.clone(),
            AppConfig::default(),
            storage_swap,
            job_guard.clone(),
        );
        assert!(state_swap.has_any_auto_failover_group());
        assert!(state_swap.is_group_active_auto_failover("grp-tw", "tw-03-a"));

        // 4. Manual selection persists `Manual("tw-03-a")` and MUST survive restart/shell swap
        //    even though `watchdog-state.json` still holds the old `switch_node` history event!
        state_swap.record_group_manual_selection("grp-tw", "tw-03-a");
        assert!(!state_swap.has_any_auto_failover_group());
        assert!(!state_swap.is_group_active_auto_failover("grp-tw", "tw-03-a"));
        drop(state_swap);

        let storage_after_manual = Storage::open(&paths.db_path).expect("reopen sqlite");
        let state_after_manual = AppState::new(
            paths.clone(),
            AppConfig::default(),
            storage_after_manual,
            job_guard.clone(),
        );
        assert!(
            !state_after_manual.is_group_active_auto_failover("grp-tw", "tw-03-a"),
            "persisted Manual selection MUST NOT resurrect into AutoFailover after restart"
        );

        // 5. Clearing origin fails closed (`false`) and never falls back to 12h decision history.
        state_after_manual.record_group_auto_failover_node("grp-tw", "tw-03-a");
        state_after_manual.clear_group_selection_origin("grp-tw");
        assert!(!state_after_manual.is_group_active_auto_failover("grp-tw", "tw-03-a"));

        // 6. External CLI hot reload selecting a previously auto-failed-over node (`tw-03-a`)
        //    marks it `Manual` and persists so CLI overrides are never reverted.
        let reloaded_group = MultiGroup {
            id: "grp-tw".into(),
            name: "台湾多选组".into(),
            active_node_id: Some("tw-03-a".into()),
            ..MultiGroup::default()
        };
        state_after_manual.reconcile_group_selection_origins_after_external_reload(&[reloaded_group]);
        assert!(!state_after_manual.is_group_active_auto_failover("grp-tw", "tw-03-a"));

        // 7. Exponential backoff schedule bounds check.
        assert_eq!(
            compute_fast_preaccel_return_interval_secs(0),
            POOL_MAINT_PREACCEL_RETURN_INTERVAL_SECS
        );
        assert_eq!(compute_fast_preaccel_return_interval_secs(1), 360);
        assert_eq!(compute_fast_preaccel_return_interval_secs(2), 720);
        assert_eq!(compute_fast_preaccel_return_interval_secs(3), 1440);
        assert_eq!(
            compute_fast_preaccel_return_interval_secs(4),
            POOL_MAINT_INTERVAL_SECS
        );

        drop(state_after_manual);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn evaluate_domestic_preaccel_live_healthy_fails_closed_on_degraded_direct_all_hard_unhealthy_and_db_throttled()
    {
        let mut cfg = AppConfig::default();
        cfg.preaccel.enabled = true;
        cfg.proxy_mode = ProxyMode::Rule;

        let mk_relay = |id: &str, name: &str, ms: Option<f64>, up: Option<f64>, down: Option<f64>| {
            PreAccelRelay {
                id: id.into(),
                name: name.into(),
                server: "203.0.113.1".into(),
                port: 443,
                enabled: true,
                last_probe_ms: ms,
                last_up_mbps: up,
                last_down_mbps: down,
                ..PreAccelRelay::default()
            }
        };

        let healthy = mk_relay("r1", "Ali-HZ", Some(32.0), Some(20.0), Some(25.0));
        let backup = mk_relay("r2", "Ali-SH", Some(35.0), Some(18.0), Some(22.0));
        let stalled_db = mk_relay("r3", "Dead-Relay", Some(32.0), Some(0.0), Some(0.0));
        let failed_db = mk_relay("r4", "Fail-Relay", Some(0.0), Some(20.0), Some(20.0));

        // 1. Healthy baseline passes.
        assert!(evaluate_domestic_preaccel_live_healthy(
            &cfg,
            &[healthy.clone(), backup.clone()],
            false,
            None
        ));

        // 2. Stale (>180s) `last_known_degraded_direct == true` with `fresh_guidance == None` MUST fail closed.
        assert!(!evaluate_domestic_preaccel_live_healthy(
            &cfg,
            &[healthy.clone()],
            true,
            None
        ));

        // 3. All relays hard-unhealthy in fresh guidance MUST fail closed (unlike probe plan fallback!).
        let all_hard_bad = LivePreAccelRelayGuidance {
            degraded_direct: false,
            pinned_single_relay: false,
            active_relay_name: None,
            hard_unhealthy_relay_names: ["Ali-HZ".to_string(), "Ali-SH".to_string()]
                .into_iter()
                .collect(),
            ..Default::default()
        };
        assert!(!evaluate_domestic_preaccel_live_healthy(
            &cfg,
            &[healthy.clone(), backup.clone()],
            false,
            Some(&all_hard_bad)
        ));

        // 4. All relays DB-failed or 0.0 Mbps throughput-degraded with `fresh_guidance == None` MUST fail closed.
        assert!(!evaluate_domestic_preaccel_live_healthy(
            &cfg,
            &[stalled_db.clone(), failed_db.clone()],
            false,
            None
        ));

        // 5. Pinned single relay marked hard-unhealthy MUST fail closed even if another relay exists.
        let pinned_bad = LivePreAccelRelayGuidance {
            degraded_direct: false,
            pinned_single_relay: true,
            active_relay_name: Some("Ali-HZ".to_string()),
            hard_unhealthy_relay_names: ["Ali-HZ".to_string()].into_iter().collect(),
            ..Default::default()
        };
        assert!(!evaluate_domestic_preaccel_live_healthy(
            &cfg,
            &[healthy.clone(), backup.clone()],
            false,
            Some(&pinned_bad)
        ));

        // 6. One hard-unhealthy + one healthy (non-pinned) remains usable.
        let partial_bad = LivePreAccelRelayGuidance {
            degraded_direct: false,
            pinned_single_relay: false,
            active_relay_name: Some("Ali-SH".to_string()),
            hard_unhealthy_relay_names: ["Ali-HZ".to_string()].into_iter().collect(),
            ..Default::default()
        };
        assert!(evaluate_domestic_preaccel_live_healthy(
            &cfg,
            &[healthy.clone(), backup.clone()],
            false,
            Some(&partial_bad)
        ));

        // 7. Pinned single relay MISSING from `valid_relays` (disabled/deleted) or `"REJECT"` MUST fail closed!
        for missing_name in ["Deleted-Relay", "REJECT"] {
            let pinned_missing = LivePreAccelRelayGuidance {
                degraded_direct: false,
                pinned_single_relay: true,
                active_relay_name: Some(missing_name.to_string()),
                ..Default::default()
            };
            assert!(
                !evaluate_domestic_preaccel_live_healthy(
                    &cfg,
                    &[healthy.clone(), backup.clone()],
                    false,
                    Some(&pinned_missing)
                ),
                "pinned missing/REJECT relay `{missing_name}` must fail closed"
            );
        }

        // 8. Static fixed single-relay (`auto_failover == false`, `active_relay_id == Some("r3")`)
        //    pointing to a stalled 0.0M relay MUST fail closed even when another relay `r1` is healthy!
        let mut fixed_cfg = cfg.clone();
        fixed_cfg.preaccel.auto_failover = false;
        fixed_cfg.preaccel.active_relay_id = Some("r3".to_string());
        assert!(!evaluate_domestic_preaccel_live_healthy(
            &fixed_cfg,
            &[healthy.clone(), stalled_db],
            false,
            None
        ));
        fixed_cfg.preaccel.active_relay_id = Some("r1".to_string());
        assert!(evaluate_domestic_preaccel_live_healthy(
            &fixed_cfg,
            &[healthy, backup],
            false,
            None
        ));

        // 9. Per-binding live controller readback validation (`GlobalPreAccel` vs `AffinityPreAccel`).
        let usable: HashSet<String> = ["Ali-SH".to_string()].into_iter().collect();
        let global_b = CompiledDialerBinding::GlobalPreAccel;
        let aff_b = CompiledDialerBinding::AffinityPreAccel("🎯 预加速亲和 · TW".to_string());
        assert!(!is_live_preaccel_selection_usable(
            &global_b,
            Some("DIRECT"),
            None,
            &usable
        ));
        assert!(!is_live_preaccel_selection_usable(
            &global_b,
            Some("REJECT"),
            None,
            &usable
        ));
        assert!(!is_live_preaccel_selection_usable(
            &global_b,
            Some("Ali-HZ"), // dead single relay not in usable
            None,
            &usable
        ));
        assert!(is_live_preaccel_selection_usable(
            &global_b,
            Some(PREACCEL_LB_GROUP),
            None,
            &usable
        ));
        assert!(is_live_preaccel_selection_usable(
            &global_b,
            Some(PREACCEL_FALLBACK_GROUP),
            Some("Ali-SH"),
            &usable
        ));
        assert!(is_live_preaccel_selection_usable(
            &global_b,
            Some(PREACCEL_FALLBACK_GROUP),
            Some(PREACCEL_LB_GROUP),
            &usable
        ));
        assert!(!is_live_preaccel_selection_usable(
            &global_b,
            Some(PREACCEL_FALLBACK_GROUP),
            Some(PREACCEL_LB_GROUP),
            &HashSet::new()
        ));
        assert!(!is_live_preaccel_selection_usable(
            &global_b,
            Some(PREACCEL_FALLBACK_GROUP),
            Some("Ali-HZ"),
            &usable
        ));
        assert!(!is_live_preaccel_selection_usable(
            &global_b,
            Some(PREACCEL_FALLBACK_GROUP),
            Some("Ali-SH"),
            &HashSet::new()
        ));
        assert!(!is_live_preaccel_selection_usable(
            &global_b,
            Some(PREACCEL_FALLBACK_GROUP),
            Some("DIRECT"),
            &usable
        ));
        assert!(!is_live_preaccel_selection_usable(
            &aff_b,
            Some("DIRECT"),
            None,
            &usable
        ));
        assert!(!is_live_preaccel_selection_usable(
            &aff_b,
            Some("Ali-HZ"),
            None,
            &usable
        ));
        assert!(is_live_preaccel_selection_usable(
            &aff_b,
            Some("Ali-SH"),
            None,
            &usable
        ));
        assert!(!is_live_preaccel_selection_usable(
            &CompiledDialerBinding::Direct,
            Some("Ali-SH"),
            None,
            &usable
        ));
    }

    #[test]
    fn preaccel_return_blocks_stale_db_whitewash_unprobed_starvation_tier1_180s_deadlock_and_nan_tiebreaker()
    {
        use catcloud_core::core_adapter::config_compiler::CompiledDialerBinding;

        let now_inst = Instant::now() + Duration::from_secs(3600);
        let now_utc = Utc::now();
        let req = vec![AccountGuardService::GoogleClean];

        let bare_active = ProxyNode {
            id: "tw-bare".into(),
            name: "台湾 03 [A]".into(),
            protocol: "anytls".into(),
            entry_direct_verified: true,
            enabled: true,
            ..ProxyNode::default()
        };
        let mk_pre = |id: &str, name: &str| ProxyNode {
            id: id.into(),
            name: name.into(),
            protocol: "trojan".into(),
            preaccel_eligible: true,
            enabled: true,
            ..ProxyNode::default()
        };
        let stale_25m = mk_pre("tw-stale-25m", "TW 07 Stale25m");
        let tier1_recent_db = mk_pre("tw-tier1", "TW 05 Tier1");
        let dead_lat = mk_pre("tw-dead-lat", "TW DeadLat");
        let sw_cool = mk_pre("tw-sw-cool", "TW SwitchCool");
        let mut nodes = vec![
            bare_active.clone(),
            stale_25m.clone(),
            tier1_recent_db.clone(),
            dead_lat.clone(),
            sw_cool.clone(),
        ];
        // Add 6 unprobed (no snapshot) preaccel nodes that previously filled the 6-slot cap.
        for i in 0..6 {
            nodes.push(mk_pre(&format!("a-unprobed-{i}"), &format!("Unprobed-{i}")));
        }

        let mut topo = CompiledRoutingTopology::default();
        topo.bindings
            .insert("tw-bare".into(), CompiledDialerBinding::Direct);
        for n in &nodes {
            if n.id != "tw-bare" {
                topo.bindings
                    .insert(n.id.clone(), CompiledDialerBinding::GlobalPreAccel);
            }
        }

        let group = MultiGroup {
            id: "grp-tw".into(),
            name: "台湾多选组".into(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: nodes.iter().map(|n| n.id.clone()).collect(),
            active_node_id: Some("tw-bare".into()),
            ..MultiGroup::default()
        };
        let all_groups = vec![group.clone()];

        let mut snaps = HashMap::new();
        snaps.insert(
            "tw-bare".into(),
            mk_clean_fresh_snap("tw-bare", now_utc, Some(1)),
        );
        // 25-minute-old pre-outage DB snapshot with 50/90 Mbps MUST NOT whitewash Tier-0 return!
        let mut s_stale = mk_clean_fresh_snap("tw-stale-25m", now_utc, Some(25));
        s_stale.up_mbps = Some(50.0);
        s_stale.down_mbps = Some(90.0);
        snaps.insert("tw-stale-25m".into(), s_stale);

        // Tier-1 node has a 60s-old (< 180s!) DB L2 snapshot AND 2h storm history (cooldown cleared).
        let mut s_t1 = mk_clean_fresh_snap("tw-tier1", now_utc, Some(1));
        s_t1.up_mbps = Some(25.0);
        s_t1.down_mbps = Some(40.0);
        snaps.insert("tw-tier1".into(), s_t1);

        let mut s_dead = mk_clean_fresh_snap("tw-dead-lat", now_utc, Some(60));
        s_dead.per_probe_ok.insert("builtin_latency".into(), false);
        snaps.insert("tw-dead-lat".into(), s_dead);

        let mut s_cool = mk_clean_fresh_snap("tw-sw-cool", now_utc, Some(60));
        s_cool.up_mbps = Some(30.0);
        s_cool.down_mbps = Some(50.0);
        snaps.insert("tw-sw-cool".into(), s_cool);

        // Give all 6 cold standbys fresh L1-Clean snapshots (NO L2 upload/download) to mirror
        // real production pools and verify they NEVER starve proven/Tier-1 primaries out of slots!
        for i in 0..6 {
            let cid = format!("a-unprobed-{i}");
            snaps.insert(cid.clone(), mk_clean_fresh_snap(&cid, now_utc, None));
        }

        let mut pool = NodeHealthPool::new();
        pool.record_session_storm_failure("tw-tier1", now_inst - Duration::from_secs(25 * 60));
        pool.reset_node_at("tw-tier1", now_inst - Duration::from_secs(60));
        assert_eq!(pool.runtime_instability_tier("tw-tier1", now_inst), 1);

        // 1. 25m-old DB snapshot MUST NOT pass Tier-0 fallback in `decide_preaccel_return_smooth_switch`!
        assert!(
            decide_preaccel_return_smooth_switch(
                &group,
                &bare_active,
                &nodes,
                &nodes,
                &all_groups,
                &snaps,
                &HashMap::new(),
                Some(&pool),
                &topo,
                true,
                true,
                &req,
                30,
                &HashSet::new(),
                now_inst,
                now_utc,
            )
            .is_none(),
            "25m stale DB snapshot must NOT bypass 3m freshness gate"
        );

        // 2. `select_l2` MUST unconditionally schedule `tw-tier1` (breaking <180s deadlock) AND
        //    `tw-stale-25m` ahead of 6 unprobed/dead/switch-cooldown nodes within cap=6!
        let pre_gids: HashSet<String> = ["grp-tw".to_string()].into_iter().collect();
        let mut sw_cool_map: HashMap<String, HashSet<String>> = HashMap::new();
        sw_cool_map.insert(
            "grp-tw".into(),
            ["tw-sw-cool".to_string()].into_iter().collect(),
        );
        let picked = select_l2_maintenance_candidates_with_preaccel_priority(
            &[(&group, &bare_active, req.clone())],
            &nodes,
            &nodes,
            &all_groups,
            &snaps,
            None,
            Some(&pool),
            Some(&topo),
            &pre_gids,
            &sw_cool_map,
            30,
            now_inst,
            now_utc,
            POOL_MAINT_STALE_SPEED_SECS,
            3,
        );
        let picked_ids: Vec<&str> = picked.iter().map(|n| n.id.as_str()).collect();
        assert!(
            picked_ids.contains(&"tw-tier1"),
            "eligible Tier-1 node with <180s DB record must be unconditionally scheduled, got {picked_ids:?}"
        );
        assert!(
            picked_ids.contains(&"tw-stale-25m"),
            "eligible L1-Clean primary must not be starved by unprobed/dead nodes, got {picked_ids:?}"
        );
        assert!(
            !picked_ids.contains(&"tw-sw-cool"),
            "switch-cooldown node must not steal probe slots, got {picked_ids:?}"
        );

        // 3. Tier-1 boundary enforcement: 7.9/20M and 20/7.9M reject; 8.0/8.0M passes.
        for (up, down, expect_ok) in [(7.9, 20.0, false), (20.0, 7.9, false), (8.0, 8.0, true)] {
            let mut fresh = HashMap::new();
            fresh.insert(
                "tw-tier1".into(),
                SustainedUploadSample {
                    ok: true,
                    up_mbps: Some(up),
                    down_ok: true,
                    down_mbps: Some(down),
                    latency_ms: Some(80.0),
                    confirmed_slow: false,
                    confirmed_slow_down: false,
                },
            );
            let res = decide_preaccel_return_smooth_switch(
                &group,
                &bare_active,
                &nodes,
                &nodes,
                &all_groups,
                &snaps,
                &fresh,
                Some(&pool),
                &topo,
                true,
                true,
                &req,
                30,
                &HashSet::new(),
                now_inst,
                now_utc,
            );
            assert_eq!(res.is_some(), expect_ok, "Tier-1 ({up}/{down}) mismatch");
        }

        // 4. `NEG_INFINITY` score tie-breaker (invalid formula without hard_gates): MUST compare
        //    throughput instead of blindly sticking to the first node due to `(-inf)-(-inf) == NaN`.
        let mut invalid_formula_group = group.clone();
        invalid_formula_group.formula_expr = "???invalid_formula???".into();
        let a_slow = mk_pre("a-first", "SlowFirst");
        let z_fast = mk_pre("z-second", "FastSecond");
        let tie_nodes = vec![bare_active.clone(), a_slow.clone(), z_fast.clone()];
        invalid_formula_group.member_node_ids = tie_nodes.iter().map(|n| n.id.clone()).collect();
        let mut tie_topo = CompiledRoutingTopology::default();
        tie_topo
            .bindings
            .insert("tw-bare".into(), CompiledDialerBinding::Direct);
        tie_topo
            .bindings
            .insert("a-first".into(), CompiledDialerBinding::GlobalPreAccel);
        tie_topo
            .bindings
            .insert("z-second".into(), CompiledDialerBinding::GlobalPreAccel);
        let mut tie_snaps = HashMap::new();
        tie_snaps.insert(
            "tw-bare".into(),
            mk_clean_fresh_snap("tw-bare", now_utc, Some(1)),
        );
        tie_snaps.insert(
            "a-first".into(),
            mk_clean_fresh_snap("a-first", now_utc, Some(1)),
        );
        tie_snaps.insert(
            "z-second".into(),
            mk_clean_fresh_snap("z-second", now_utc, Some(1)),
        );
        let mut tie_fresh = HashMap::new();
        tie_fresh.insert(
            "a-first".into(),
            SustainedUploadSample {
                ok: true,
                up_mbps: Some(8.0),
                down_ok: true,
                down_mbps: Some(10.0),
                latency_ms: Some(90.0),
                confirmed_slow: false,
                confirmed_slow_down: false,
            },
        );
        tie_fresh.insert(
            "z-second".into(),
            SustainedUploadSample {
                ok: true,
                up_mbps: Some(32.0),
                down_ok: true,
                down_mbps: Some(55.0),
                latency_ms: Some(70.0),
                confirmed_slow: false,
                confirmed_slow_down: false,
            },
        );
        let tie_dec = decide_preaccel_return_smooth_switch(
            &invalid_formula_group,
            &bare_active,
            &tie_nodes,
            &tie_nodes,
            &[invalid_formula_group.clone()],
            &tie_snaps,
            &tie_fresh,
            None,
            &tie_topo,
            true,
            true,
            &req,
            30,
            &HashSet::new(),
            now_inst,
            now_utc,
        )
        .expect("NEG_INFINITY tie-breaker must select faster candidate");
        assert_eq!(tie_dec.to_node_id, "z-second");
    }

    #[test]
    fn unaccelerated_fallback_protects_native_cn_443_iepl_chain_opt_out_and_missing_topology() {
        use catcloud_core::core_adapter::config_compiler::CompiledDialerBinding;

        let cn_iepl_443 = ProxyNode {
            id: "cn-iepl".into(),
            name: "IEPL-443".into(),
            protocol: "trojan".into(),
            port: 443,
            is_443_native: true,
            entry_is_cn: Some(true),
            entry_direct_verified: false,
            enabled: true,
            ..ProxyNode::default()
        };
        let overseas_bare = ProxyNode {
            id: "os-bare".into(),
            name: "TW-Bare".into(),
            protocol: "anytls".into(),
            entry_direct_verified: true,
            enabled: true,
            ..ProxyNode::default()
        };
        let missing_binding_node = ProxyNode {
            id: "unmapped".into(),
            name: "NewNode".into(),
            protocol: "trojan".into(),
            enabled: true,
            ..ProxyNode::default()
        };
        let hk_front_pre = ProxyNode {
            id: "hk-front".into(),
            name: "HK-Front".into(),
            protocol: "trojan".into(),
            enabled: true,
            ..ProxyNode::default()
        };
        let hk_front_bare = ProxyNode {
            id: "hk-bare".into(),
            name: "HK-Bare".into(),
            protocol: "anytls".into(),
            entry_direct_verified: true,
            enabled: true,
            ..ProxyNode::default()
        };
        let landing_via_node = ProxyNode {
            id: "tw-land-node".into(),
            name: "TW-Land-Node".into(),
            protocol: "socks5".into(),
            enabled: true,
            ..ProxyNode::default()
        };
        let landing_opt_out = ProxyNode {
            id: "tw-land-optout".into(),
            name: "TW-Land-OptOut".into(),
            protocol: "socks5".into(),
            preaccel_override: Some(false),
            enabled: true,
            ..ProxyNode::default()
        };
        let landing_via_select_grp = ProxyNode {
            id: "tw-land-sel".into(),
            name: "TW-Land-Sel".into(),
            protocol: "socks5".into(),
            enabled: true,
            ..ProxyNode::default()
        };
        let landing_via_non_select_grp = ProxyNode {
            id: "tw-land-lb".into(),
            name: "TW-Land-LB".into(),
            protocol: "socks5".into(),
            enabled: true,
            ..ProxyNode::default()
        };

        let all_nodes = vec![
            cn_iepl_443.clone(),
            overseas_bare.clone(),
            missing_binding_node.clone(),
            hk_front_pre.clone(),
            hk_front_bare.clone(),
            landing_via_node.clone(),
            landing_opt_out.clone(),
            landing_via_select_grp.clone(),
            landing_via_non_select_grp.clone(),
        ];
        let node_map: HashMap<&str, &ProxyNode> =
            all_nodes.iter().map(|n| (n.id.as_str(), n)).collect();

        let front_group = MultiGroup {
            id: "grp-front".into(),
            name: "HK Front Pool".into(),
            member_node_ids: vec!["hk-front".into()],
            active_node_id: Some("hk-front".into()),
            ..MultiGroup::default()
        };
        let groups = vec![front_group];

        let mut topo = CompiledRoutingTopology::default();
        topo.bindings
            .insert("cn-iepl".into(), CompiledDialerBinding::Direct);
        topo.bindings
            .insert("os-bare".into(), CompiledDialerBinding::Direct);
        topo.bindings
            .insert("hk-front".into(), CompiledDialerBinding::GlobalPreAccel);
        topo.bindings
            .insert("hk-bare".into(), CompiledDialerBinding::Direct);
        topo.bindings.insert(
            "tw-land-node".into(),
            CompiledDialerBinding::ChainNode {
                node_id: "hk-front".into(),
                proxy_name: "HK-Front".into(),
            },
        );
        topo.bindings.insert(
            "tw-land-optout".into(),
            CompiledDialerBinding::ChainNode {
                node_id: "hk-bare".into(),
                proxy_name: "HK-Bare".into(),
            },
        );
        topo.bindings.insert(
            "tw-land-sel".into(),
            CompiledDialerBinding::ChainGroup {
                group_id: "grp-front".into(),
                group_name: "HK Front Pool".into(),
                is_select_group: true,
            },
        );
        topo.bindings.insert(
            "tw-land-lb".into(),
            CompiledDialerBinding::ChainGroup {
                group_id: "grp-front".into(),
                group_name: "HK Front Pool".into(),
                is_select_group: false,
            },
        );
        topo.group_members
            .insert("grp-front".into(), vec!["hk-front".into()]);

        // 1. Native CN :443 IEPL MUST NOT be treated as an unaccelerated fallback!
        assert!(!is_unaccelerated_fallback_active(
            &cn_iepl_443,
            &node_map,
            &topo,
            &groups,
            true
        ));
        // 2. Overseas bare-direct IS an unaccelerated fallback.
        assert!(is_unaccelerated_fallback_active(
            &overseas_bare,
            &node_map,
            &topo,
            &groups,
            true
        ));
        // 3. Missing topology binding & empty topology MUST fail closed (`false`).
        assert!(!is_unaccelerated_fallback_active(
            &missing_binding_node,
            &node_map,
            &topo,
            &groups,
            true
        ));
        assert!(!is_unaccelerated_fallback_active(
            &overseas_bare,
            &node_map,
            &CompiledRoutingTopology::default(),
            &groups,
            true
        ));
        // 4. Chain landing node with own `preaccel_override == Some(false)` MUST be respected.
        assert!(!is_unaccelerated_fallback_active(
            &landing_opt_out,
            &node_map,
            &topo,
            &groups,
            true
        ));
        // 5. ChainNode and select ChainGroup through preaccel front count as domestic preaccel;
        //    non-select ChainGroup fails closed.
        assert!(node_uses_domestic_preaccel(
            &landing_via_node,
            &node_map,
            &topo,
            &groups
        ));
        assert!(node_uses_domestic_preaccel(
            &landing_via_select_grp,
            &node_map,
            &topo,
            &groups
        ));
        assert!(!node_uses_domestic_preaccel(
            &landing_via_non_select_grp,
            &node_map,
            &topo,
            &groups
        ));
    }

    #[test]
    fn slow_active_smooth_switch_guards_upload_companion_down_dual_slow_fallback_and_download_timeout()
    {
        let now_utc = Utc::now();
        let now_inst = Instant::now();
        let req = vec![AccountGuardService::GoogleClean];

        let active = mk_node("n-active", "Active");
        let cripple_down = mk_node("n-cripple-dl", "HighUpLowDown");
        let backfilled_bad_dl = mk_node("n-backfill-dl", "BackfilledBadDl");
        let mid_up_fast_down = mk_node("n-midup-fastdl", "MidUpFastDown");
        let nodes = vec![
            active.clone(),
            cripple_down.clone(),
            backfilled_bad_dl.clone(),
            mid_up_fast_down.clone(),
        ];
        let mut group = MultiGroup {
            id: "grp-tw".into(),
            name: "台湾多选组".into(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: nodes.iter().map(|n| n.id.clone()).collect(),
            active_node_id: Some("n-active".into()),
            ..MultiGroup::default()
        };

        let mut snaps = HashMap::new();
        snaps.insert(
            "n-active".into(),
            mk_clean_fresh_snap("n-active", now_utc, Some(1)),
        );
        let mut s_crip_dl = mk_clean_fresh_snap("n-cripple-dl", now_utc, Some(1));
        s_crip_dl.up_mbps = Some(35.0);
        s_crip_dl.down_mbps = Some(0.5);
        snaps.insert("n-cripple-dl".into(), s_crip_dl);

        // Historical download rate backfilled (60M), but latest `builtin_download` explicitly failed!
        let mut s_bf = mk_clean_fresh_snap("n-backfill-dl", now_utc, Some(1));
        s_bf.up_mbps = Some(20.0);
        s_bf.down_mbps = Some(60.0);
        s_bf.per_probe_ok.insert("builtin_download".into(), false);
        snaps.insert("n-backfill-dl".into(), s_bf);

        let mut s_mid = mk_clean_fresh_snap("n-midup-fastdl", now_utc, Some(1));
        s_mid.up_mbps = Some(7.0); // < 10M Upload floor, >= 5M Download companion upload floor!
        s_mid.down_mbps = Some(40.0);
        snaps.insert("n-midup-fastdl".into(), s_mid);

        // 1. Upload-only slow active MUST reject `n-cripple-dl` (0.5M down) & `n-backfill-dl` (failed dl).
        let mut samples = HashMap::new();
        samples.insert(
            "n-active".into(),
            SustainedUploadSample {
                ok: true,
                up_mbps: Some(0.8),
                down_ok: true,
                down_mbps: Some(20.0),
                latency_ms: Some(120.0),
                confirmed_slow: true,
                confirmed_slow_down: false,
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
                now_utc,
            )
            .is_none(),
            "Upload slow switch must reject download-crippled (<4M) and download-failed backups"
        );

        // 1b. Upload DB branch with `builtin_download == true` yet `down_mbps == None` MUST ALSO be rejected!
        let mut s_none_dl = mk_clean_fresh_snap("n-cripple-dl", now_utc, Some(1));
        s_none_dl.up_mbps = Some(40.0);
        s_none_dl.down_mbps = None;
        let mut snaps_none_dl = snaps.clone();
        snaps_none_dl.insert("n-cripple-dl".into(), s_none_dl);
        assert!(
            decide_slow_active_smooth_switch(
                &group,
                &active,
                &nodes,
                &snaps_none_dl,
                &samples,
                None,
                &req,
                30,
                &HashSet::new(),
                now_inst,
                now_utc,
            )
            .is_none(),
            "Upload DB branch must reject backup whose down_mbps is None"
        );

        // 2. Dual-slow active (upload 0.8M AND download timed out `down_ok=false, down_mbps=None`)
        //    MUST NOT short-circuit when Upload finds no >=10M candidate: falls back to Download
        //    and rescues onto `n-midup-fastdl` (7M up / 40M down), while skipping `n-backfill-dl`!
        samples.insert(
            "n-active".into(),
            SustainedUploadSample {
                ok: true,
                up_mbps: Some(0.8),
                down_ok: false,
                down_mbps: None,
                latency_ms: Some(120.0),
                confirmed_slow: true,
                confirmed_slow_down: true,
            },
        );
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
            now_utc,
        )
        .expect("dual-slow active must fall back to Download rescue when Upload has no >=10M backup");
        assert_eq!(dec.slow_direction, SlowSwitchDirection::Download);
        assert_eq!(dec.to_node_id, "n-midup-fastdl");

        // 3. Mismatched `group.active_node_id` MUST return None.
        group.active_node_id = Some("other-node".into());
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
                now_utc,
            )
            .is_none()
        );
    }

    #[test]
    fn collect_pending_preaccel_return_group_ids_real_state_wiring_filters_and_short_circuits() {
        use catcloud_core::core_adapter::config_compiler::CompiledDialerBinding;
        use catcloud_core::models::AppConfig;
        use catcloud_core::process_guard::JobGuard;
        use catcloud_core::storage::Storage;
        use catcloud_core::AppPaths;
        use std::sync::Arc;

        let tmp = std::env::temp_dir().join(format!(
            "catcloud_pending_preaccel_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let paths = AppPaths::from_data_dir(tmp.clone(), true).expect("create temp AppPaths");
        let storage = Storage::open(&paths.db_path).expect("open temp sqlite storage");
        let job_guard = Arc::new(JobGuard::new().expect("create JobGuard"));

        let mut cfg = AppConfig::default();
        cfg.route_mode = RouteTargetMode::Group;
        cfg.proxy_mode = ProxyMode::Rule;
        cfg.preaccel.enabled = true;
        cfg.active_group_id = Some("grp-tw".into());
        cfg.account_guard.protected_services = vec!["google_clean".into()];

        let bare = ProxyNode {
            id: "tw-bare".into(),
            sub_id: "sub-1".into(),
            name: "台湾 03 [A]".into(),
            protocol: "anytls".into(),
            server: "198.51.100.3".into(),
            port: 443,
            entry_direct_verified: true,
            enabled: true,
            ..ProxyNode::default()
        };
        let primary = ProxyNode {
            id: "tw-07".into(),
            sub_id: "sub-1".into(),
            name: "台湾 07 | 2x".into(),
            protocol: "trojan".into(),
            server: "203.0.113.7".into(),
            port: 22509,
            preaccel_eligible: true,
            enabled: true,
            ..ProxyNode::default()
        };
        let group = MultiGroup {
            id: "grp-tw".into(),
            name: "台湾多选组".into(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec!["tw-bare".into(), "tw-07".into()],
            active_node_id: Some("tw-bare".into()),
            hard_gates: vec!["up_mbps >= 5".into(), "google_clean == 1".into()],
            ..MultiGroup::default()
        };
        let relay = PreAccelRelay {
            id: "relay-hz".into(),
            name: "Ali-HZ".into(),
            server: "203.0.113.88".into(),
            port: 443,
            enabled: true,
            last_probe_ms: Some(32.0),
            last_up_mbps: Some(25.0),
            last_down_mbps: Some(25.0),
            ..PreAccelRelay::default()
        };

        let sub = catcloud_core::models::SubscriptionRecord {
            id: "sub-1".into(),
            name: "Test Sub".into(),
            kind: catcloud_core::models::SubscriptionKind::Url,
            url_or_cmd: "https://example.invalid/sub.yaml".into(),
            enabled: true,
            ..Default::default()
        };
        let now_utc = Utc::now();
        let now_inst = Instant::now();
        let fresh_ts = (now_utc - chrono::Duration::minutes(2)).to_rfc3339();
        {
            let mut db = storage;
            db.seed_builtin_probes().unwrap();
            db.upsert_subscription(&sub).unwrap();
            db.upsert_node(&bare).unwrap();
            db.upsert_node(&primary).unwrap();
            db.upsert_multi_group(&group).unwrap();
            db.upsert_preaccel_relay(&relay).unwrap();
            // Seed L1 Clean + stale failed L2 upload on `tw-07` (`up_mbps = 0.5`, `ok = false`)
            // while runtime health pool is `Healthy` -> MUST still wake for fresh L2 re-probe!
            db.insert_probe_results_batch(&[
                ProbeResultRecord {
                    node_id: "tw-07".into(),
                    probe_id: "builtin_latency".into(),
                    tested_at: fresh_ts.clone(),
                    ok: true,
                    latency_ms: Some(80.0),
                    ..Default::default()
                },
                ProbeResultRecord {
                    node_id: "tw-07".into(),
                    probe_id: "builtin_google_cn".into(),
                    tested_at: fresh_ts.clone(),
                    ok: true,
                    google_clean: Some(true),
                    ..Default::default()
                },
                ProbeResultRecord {
                    node_id: "tw-07".into(),
                    probe_id: "builtin_upload".into(),
                    tested_at: fresh_ts,
                    ok: false,
                    up_mbps: Some(0.5),
                    ..Default::default()
                },
            ])
            .unwrap();
            let state = AppState::new(paths.clone(), cfg.clone(), db, job_guard);

            let mut topo = CompiledRoutingTopology::default();
            topo.bindings
                .insert("tw-bare".into(), CompiledDialerBinding::Direct);
            topo.bindings
                .insert("tw-07".into(), CompiledDialerBinding::GlobalPreAccel);
            state.publish_test_topology(topo.clone());
            {
                let mut pool = state.node_health_pool.write().unwrap();
                pool.record_probe_result(
                    "tw-07",
                    RuntimeDualHealth::FullHealthy,
                    Some(80.0),
                    now_inst,
                );
            }

            // 1. Zero AutoFailover groups -> O(1) short-circuit returns empty.
            assert!(
                collect_pending_preaccel_return_group_ids(
                    &state,
                    &cfg,
                    &HashMap::new(),
                    now_inst,
                    now_utc
                )
                .is_empty()
            );

            // 2. AutoFailover recorded -> wakes `grp-tw` even with stale failed DB L2 & `up_mbps >= 5` gate!
            state.record_group_auto_failover_node("grp-tw", "tw-bare");
            let pending = collect_pending_preaccel_return_group_ids(
                &state,
                &cfg,
                &HashMap::new(),
                now_inst,
                now_utc,
            );
            assert!(pending.contains("grp-tw"));

            // 3. Chain-only or dependent front group MUST be excluded.
            let mut chain_topo = topo.clone();
            chain_topo
                .chain_group_dependents
                .insert("grp-tw".into(), vec!["landing-1".into()]);
            state.publish_test_topology(chain_topo);
            assert!(
                collect_pending_preaccel_return_group_ids(
                    &state,
                    &cfg,
                    &HashMap::new(),
                    now_inst,
                    now_utc
                )
                .is_empty()
            );
            state.publish_test_topology(topo);

            // 4. Stalled DB relay (0.0 Mbps) MUST fail closed and suppress wake.
            {
                let db = state.storage.lock().unwrap();
                let mut dead_relay = relay.clone();
                dead_relay.last_up_mbps = Some(0.0);
                dead_relay.last_down_mbps = Some(0.0);
                db.upsert_preaccel_relay(&dead_relay).unwrap();
            }
            assert!(
                collect_pending_preaccel_return_group_ids(
                    &state,
                    &cfg,
                    &HashMap::new(),
                    now_inst,
                    now_utc
                )
                .is_empty()
            );

            // Restore relay; verify `CircuitOpen` group is excluded.
            {
                let db = state.storage.lock().unwrap();
                db.upsert_preaccel_relay(&relay).unwrap();
                let mut open_g = group.clone();
                open_g.state = MultiGroupState::CircuitOpen;
                db.upsert_multi_group(&open_g).unwrap();
            }
            assert!(
                collect_pending_preaccel_return_group_ids(
                    &state,
                    &cfg,
                    &HashMap::new(),
                    now_inst,
                    now_utc
                )
                .is_empty()
            );
        }

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn preaccel_return_compound_gates_speed_dynamic_filter_true_ok_false_lift_and_recent_l2_alignment()
    {
        use catcloud_core::models::{AppConfig, DynamicFilterSpec};
        use catcloud_core::process_guard::JobGuard;
        use catcloud_core::storage::Storage;
        use catcloud_core::AppPaths;
        use std::sync::Arc;

        let now_inst = Instant::now() + Duration::from_secs(3600);
        let now_utc = Utc::now();
        let req = vec![AccountGuardService::GoogleClean];

        let bare = ProxyNode {
            id: "tw-bare".into(),
            sub_id: "sub-1".into(),
            name: "台湾 03 [A]".into(),
            protocol: "anytls".into(),
            server: "198.51.100.3".into(),
            port: 443,
            region_code: "TW".into(),
            entry_direct_verified: true,
            enabled: true,
            ..ProxyNode::default()
        };
        let high_lat_pre = ProxyNode {
            id: "tw-highlat".into(),
            sub_id: "sub-1".into(),
            name: "台湾 HighLat".into(),
            protocol: "trojan".into(),
            server: "203.0.113.10".into(),
            port: 22509,
            region_code: "TW".into(),
            preaccel_eligible: true,
            enabled: true,
            ..ProxyNode::default()
        };
        let recovered_ok_false_pre = ProxyNode {
            id: "tw-recovered".into(),
            sub_id: "sub-1".into(),
            name: "台湾 07 | 2x".into(),
            protocol: "trojan".into(),
            server: "203.0.113.7".into(),
            port: 22509,
            region_code: "TW".into(),
            preaccel_eligible: true,
            enabled: true,
            ..ProxyNode::default()
        };
        let nodes = vec![
            bare.clone(),
            high_lat_pre.clone(),
            recovered_ok_false_pre.clone(),
        ];

        // Group combines BOTH a compound hard_gate (`ping_ms <= 120 && up_mbps >= 5`) AND a
        // speed-aware dynamic_filter (`up_mbps >= 5`).
        let group = MultiGroup {
            id: "grp-tw".into(),
            name: "台湾多选组".into(),
            mode: MultiGroupMode::ConditionalPool,
            dynamic_filter: Some(DynamicFilterSpec {
                region_codes: vec!["TW".into()],
                expr: Some("up_mbps >= 5".into()),
                ..DynamicFilterSpec::default()
            }),
            hard_gates: vec!["ping_ms <= 120 && up_mbps >= 5".into()],
            active_node_id: Some("tw-bare".into()),
            ..MultiGroup::default()
        };
        let all_groups = vec![group.clone()];
        let mut topo = CompiledRoutingTopology::default();
        topo.bindings
            .insert("tw-bare".into(), CompiledDialerBinding::Direct);
        topo.bindings
            .insert("tw-highlat".into(), CompiledDialerBinding::GlobalPreAccel);
        topo.bindings
            .insert("tw-recovered".into(), CompiledDialerBinding::GlobalPreAccel);

        let mut snaps = HashMap::new();
        snaps.insert(
            "tw-bare".into(),
            mk_clean_fresh_snap("tw-bare", now_utc, Some(1)),
        );
        // `tw-highlat` has 250ms latency -> MUST be rejected by compound gate `ping_ms <= 120`!
        let mut s_hl = mk_clean_fresh_snap("tw-highlat", now_utc, Some(10));
        s_hl.latency_ms = Some(250.0);
        s_hl.up_mbps = Some(30.0);
        snaps.insert("tw-highlat".into(), s_hl);

        // `tw-recovered` has REAL `snap.ok == false` + `<180s` failed `builtin_upload=false`,
        // latency 80ms, and runtime `FullHealthy` -> MUST pass compound gate & dynamic_filter AND
        // be unconditionally scheduled by `select_l2` despite <180s L2 timestamp!
        let mut s_rec = mk_clean_fresh_snap("tw-recovered", now_utc, Some(1));
        s_rec.ok = false;
        s_rec.latency_ms = Some(80.0);
        s_rec.up_mbps = Some(0.5);
        s_rec.per_probe_ok.insert("builtin_upload".into(), false);
        snaps.insert("tw-recovered".into(), s_rec);

        let mut pool = NodeHealthPool::new();
        pool.record_probe_result(
            "tw-highlat",
            RuntimeDualHealth::FullHealthy,
            Some(250.0),
            now_inst,
        );
        pool.record_probe_result(
            "tw-recovered",
            RuntimeDualHealth::FullHealthy,
            Some(80.0),
            now_inst,
        );

        let pre_gids: HashSet<String> = ["grp-tw".to_string()].into_iter().collect();
        let picked = select_l2_maintenance_candidates_with_preaccel_priority(
            &[(&group, &bare, req)],
            &nodes,
            &nodes,
            &all_groups,
            &snaps,
            None,
            Some(&pool),
            Some(&topo),
            &pre_gids,
            &HashMap::new(),
            30,
            now_inst,
            now_utc,
            POOL_MAINT_STALE_SPEED_SECS,
            4,
        );
        let picked_ids: Vec<&str> = picked.iter().map(|n| n.id.as_str()).collect();
        assert!(
            picked_ids.contains(&"tw-recovered"),
            "runtime-recovered `ok=false` primary with <180s failed upload & speed dynamic_filter must be scheduled, got {picked_ids:?}"
        );
        assert!(
            !picked_ids.contains(&"tw-highlat"),
            "high-latency node violating compound gate `ping_ms <= 120 && up_mbps >= 5` must NOT be prioritized/admitted as preaccel return, got {picked_ids:?}"
        );

        // Verify `collect_pending_preaccel_return_group_ids` does NOT wake when the only Tier-0
        // candidate ALREADY completed both L2 probes <180s ago with `ok=true` yet slow (`2.0M < 5.0M`).
        let tmp = std::env::temp_dir().join(format!(
            "catcloud_pending_slow_180s_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let paths = AppPaths::from_data_dir(tmp.clone(), true).expect("create temp AppPaths");
        let mut db = Storage::open(&paths.db_path).expect("open sqlite");
        db.seed_builtin_probes().unwrap();
        db.upsert_subscription(&catcloud_core::models::SubscriptionRecord {
            id: "sub-1".into(),
            name: "Sub".into(),
            kind: catcloud_core::models::SubscriptionKind::Url,
            url_or_cmd: "https://example.invalid/sub.yaml".into(),
            enabled: true,
            ..Default::default()
        })
        .unwrap();
        db.upsert_node(&bare).unwrap();
        db.upsert_node(&recovered_ok_false_pre).unwrap();
        let simple_group = MultiGroup {
            id: "grp-tw".into(),
            name: "台湾多选组".into(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec!["tw-bare".into(), "tw-recovered".into()],
            active_node_id: Some("tw-bare".into()),
            ..MultiGroup::default()
        };
        db.upsert_multi_group(&simple_group).unwrap();
        db.upsert_preaccel_relay(&PreAccelRelay {
            id: "r1".into(),
            name: "Ali-HZ".into(),
            server: "203.0.113.88".into(),
            port: 443,
            enabled: true,
            last_probe_ms: Some(30.0),
            last_up_mbps: Some(25.0),
            last_down_mbps: Some(25.0),
            ..PreAccelRelay::default()
        })
        .unwrap();
        let recent_60s = (now_utc - chrono::Duration::seconds(60)).to_rfc3339();
        db.insert_probe_results_batch(&[
            ProbeResultRecord {
                node_id: "tw-recovered".into(),
                probe_id: "builtin_latency".into(),
                tested_at: recent_60s.clone(),
                ok: true,
                latency_ms: Some(80.0),
                ..Default::default()
            },
            ProbeResultRecord {
                node_id: "tw-recovered".into(),
                probe_id: "builtin_google_cn".into(),
                tested_at: recent_60s.clone(),
                ok: true,
                google_clean: Some(true),
                ..Default::default()
            },
            ProbeResultRecord {
                node_id: "tw-recovered".into(),
                probe_id: "builtin_upload".into(),
                tested_at: recent_60s.clone(),
                ok: true,
                up_mbps: Some(2.0), // ok=true but below 5.0M floor!
                ..Default::default()
            },
            ProbeResultRecord {
                node_id: "tw-recovered".into(),
                probe_id: "builtin_download".into(),
                tested_at: recent_60s,
                ok: true,
                down_mbps: Some(2.0),
                ..Default::default()
            },
        ])
        .unwrap();
        let mut cfg = AppConfig::default();
        cfg.route_mode = RouteTargetMode::Group;
        cfg.proxy_mode = ProxyMode::Rule;
        cfg.preaccel.enabled = true;
        cfg.active_group_id = Some("grp-tw".into());
        cfg.account_guard.protected_services = vec!["google_clean".into()];
        let job_guard = Arc::new(JobGuard::new().expect("JobGuard"));
        let state = AppState::new(paths, cfg.clone(), db, job_guard);
        state.publish_test_topology(topo);
        state.record_group_auto_failover_node("grp-tw", "tw-bare");
        assert!(
            collect_pending_preaccel_return_group_ids(
                &state,
                &cfg,
                &HashMap::new(),
                now_inst,
                now_utc
            )
            .is_empty(),
            "Tier-0 candidate with fresh <180s ok=true slow speed (2M/2M) must NOT wake empty pass"
        );
        drop(state);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn fast_relay_recovery_breaks_all_degraded_deadlock_and_ref_selector_rejects_slow_nodes() {
        let now = Instant::now();
        let mut cfg = AppConfig::default();
        cfg.preaccel.enabled = true;
        cfg.proxy_mode = ProxyMode::Rule;

        let mk_relay = |id: &str, up: Option<f64>, down: Option<f64>| PreAccelRelay {
            id: id.into(),
            name: id.into(),
            server: "198.51.100.10".into(),
            port: 443,
            protocol: "anytls".into(),
            enabled: true,
            last_up_mbps: up,
            last_down_mbps: down,
            ..Default::default()
        };

        // 1. All 4 enabled relays marked 0.0/0.0 -> expedited recovery triggers on first check
        //    and follows 180s -> 360s -> 720s -> 1800s backoff; explicit request triggers at 60s.
        let all_zero = vec![
            mk_relay("r1", Some(0.0), Some(0.0)),
            mk_relay("r2", Some(0.0), Some(0.0)),
            mk_relay("r3", Some(0.0), Some(0.0)),
            mk_relay("r4", Some(0.0), Some(0.0)),
        ];
        assert!(all_enabled_relays_throughput_degraded(&all_zero));
        assert_eq!(compute_fast_relay_recovery_interval_secs(0), 180);
        assert_eq!(compute_fast_relay_recovery_interval_secs(1), 360);
        assert_eq!(compute_fast_relay_recovery_interval_secs(2), 720);
        assert_eq!(compute_fast_relay_recovery_interval_secs(3), 1440);
        assert_eq!(compute_fast_relay_recovery_interval_secs(4), 1800);

        assert!(should_trigger_fast_relay_recovery(
            &cfg, &all_zero, false, None, false, None, 0, now
        ));
        assert!(!should_trigger_fast_relay_recovery(
            &cfg,
            &all_zero,
            false,
            None,
            false,
            Some(now),
            0,
            now + Duration::from_secs(179)
        ));
        assert!(should_trigger_fast_relay_recovery(
            &cfg,
            &all_zero,
            false,
            None,
            false,
            Some(now),
            0,
            now + Duration::from_secs(180)
        ));
        // Explicit wake from preaccel_guard accelerates ONLY the first attempt (`streak == 0`) to
        // 60s; once recovery failed (`streak >= 1`), exponential backoff strictly governs so
        // repeated ticks can NEVER devolve into a 60s probe loop!
        assert!(!should_trigger_fast_relay_recovery(
            &cfg,
            &all_zero,
            false,
            None,
            true,
            Some(now),
            0,
            now + Duration::from_secs(59)
        ));
        assert!(should_trigger_fast_relay_recovery(
            &cfg,
            &all_zero,
            false,
            None,
            true,
            Some(now),
            0,
            now + Duration::from_secs(60)
        ));
        assert!(
            !should_trigger_fast_relay_recovery(
                &cfg,
                &all_zero,
                false,
                None,
                true,
                Some(now),
                2,
                now + Duration::from_secs(719)
            ),
            "streak=2 must enforce 720s exponential backoff even when explicit_requested is true"
        );
        assert!(should_trigger_fast_relay_recovery(
            &cfg,
            &all_zero,
            false,
            None,
            true,
            Some(now),
            2,
            now + Duration::from_secs(720)
        ));

        // 1b. Alignment with preaccel_guard: 1 dead relay with stale healthy DB speed + 1 live
        //     reachable relay at 0.0/0.0 MUST trigger recovery when fresh_guidance marks dead relay
        //     hard_unhealthy!
        let mut mixed_one_dead = vec![
            mk_relay("r1", Some(0.0), Some(0.0)),
            mk_relay("r2", Some(30.0), Some(30.0)),
        ];
        mixed_one_dead[0].name = "Ali-SH".into();
        mixed_one_dead[1].name = "Ali-HZ".into();
        let name_map = build_compiled_relay_id_to_proxy_name(&mixed_one_dead);
        let dead_guidance = LivePreAccelRelayGuidance {
            degraded_direct: false,
            pinned_single_relay: false,
            active_relay_name: Some(name_map["r1"].clone()),
            hard_unhealthy_relay_names: HashSet::from([name_map["r2"].clone()]),
            soft_degraded_relay_names: HashSet::from([name_map["r1"].clone()]),
            ..Default::default()
        };
        assert!(all_reachable_enabled_relays_throughput_degraded(
            &mixed_one_dead,
            Some(&dead_guidance)
        ));
        assert!(should_trigger_fast_relay_recovery(
            &cfg,
            &mixed_one_dead,
            false,
            Some(&dead_guidance),
            true,
            None,
            0,
            now
        ));

        // Must NEVER fire while degraded to DIRECT or when at least 1 reachable relay is healthy!
        assert!(!should_trigger_fast_relay_recovery(
            &cfg, &all_zero, true, None, true, None, 0, now
        ));
        let mut one_recovered = all_zero.clone();
        one_recovered[0].last_up_mbps = Some(21.6);
        one_recovered[0].last_down_mbps = Some(9.69);
        assert!(!all_enabled_relays_throughput_degraded(&one_recovered));
        assert!(!should_trigger_fast_relay_recovery(
            &cfg,
            &one_recovered,
            false,
            None,
            true,
            None,
            0,
            now
        ));

        // 2. Reference node selector:
        //    - Routine mode rejects recently (<= 6h) collapsed (<4M) nodes so they never condemn
        //      healthy domestic relays;
        //    - Recovery mode (`allow_degraded_fallback_for_recovery = true`) breaks Single-mode
        //      deadlock when all relays are already 0.0/0.0;
        //    - Bad snapshots older than 6h expire cleanly;
        //    - 6M/4M non-AnyTLS NEVER outranks 100M/100M AnyTLS.
        let now_utc = Utc::now();
        let slow_tw = mk_node("tw-06", "TW-06");
        let mut slow_snap = mk_clean_fresh_snap("tw-06", now_utc, Some(5));
        slow_snap.up_mbps = Some(1.2);
        slow_snap.down_mbps = Some(0.82);
        let mut snaps = HashMap::new();
        snaps.insert("tw-06".to_string(), slow_snap);
        let picked = select_healthy_relay_reference_node(
            &[],
            &[slow_tw.clone()],
            &snaps,
            RouteTargetMode::Single,
            Some("tw-06"),
            None,
            false,
        );
        assert!(
            picked.is_none(),
            "routine mode must NOT select a recently collapsed (<4M) node as relay judge"
        );
        let picked_recovery = select_healthy_relay_reference_node_with_recovery_mode(
            &[],
            &[slow_tw.clone()],
            &snaps,
            RouteTargetMode::Single,
            Some("tw-06"),
            None,
            false,
            true,
        );
        assert_eq!(
            picked_recovery.as_ref().map(|n| n.id.as_str()),
            Some("tw-06"),
            "all-degraded recovery mode must break Single-mode deadlock"
        );
        let mut expired_bad_snaps = HashMap::new();
        let mut old_bad = mk_clean_fresh_snap("tw-06", now_utc, Some(8 * 60));
        old_bad.up_mbps = Some(1.2);
        old_bad.down_mbps = Some(0.82);
        expired_bad_snaps.insert("tw-06".to_string(), old_bad);
        assert_eq!(
            select_healthy_relay_reference_node(
                &[],
                &[slow_tw],
                &expired_bad_snaps,
                RouteTargetMode::Single,
                Some("tw-06"),
                None,
                false,
            )
            .as_ref()
            .map(|n| n.id.as_str()),
            Some("tw-06"),
            "bad snapshot older than 6h must expire so fallback can recover"
        );

        let mut fast_anytls = mk_node("sg-anytls", "SG AnyTLS");
        fast_anytls.protocol = "anytls".into();
        let mut slow_trojan = mk_node("hk-trojan", "HK Trojan");
        slow_trojan.protocol = "trojan".into();
        let g = MultiGroup {
            id: "g-rank".into(),
            name: "Rank".into(),
            member_node_ids: vec!["sg-anytls".into(), "hk-trojan".into()],
            active_node_id: Some("sg-anytls".into()),
            ..Default::default()
        };
        let mut rank_snaps = HashMap::new();
        let mut s_anytls = mk_clean_fresh_snap("sg-anytls", now_utc, Some(10));
        s_anytls.up_mbps = Some(100.0);
        s_anytls.down_mbps = Some(100.0);
        let mut s_trojan = mk_clean_fresh_snap("hk-trojan", now_utc, Some(10));
        s_trojan.up_mbps = Some(6.0);
        s_trojan.down_mbps = Some(4.0);
        rank_snaps.insert("sg-anytls".into(), s_anytls);
        rank_snaps.insert("hk-trojan".into(), s_trojan);
        assert_eq!(
            select_healthy_relay_reference_node(
                &[g],
                &[fast_anytls, slow_trojan],
                &rank_snaps,
                RouteTargetMode::Group,
                None,
                Some("g-rank"),
                false,
            )
            .as_ref()
            .map(|n| n.id.as_str()),
            Some("sg-anytls"),
            "6M/4M non-AnyTLS must NOT outrank 100M/100M AnyTLS"
        );

        // 3. Classify batch low-speed ceiling, upstream HTTP 502 exemption, and NO whitewashing of
        //    an individually unreachable dead relay inside a reference-suspect batch!
        let ceiling_obs = vec![
            RelayMaintObservation {
                relay_id: "r1".into(),
                relay_name: "Ali-SH".into(),
                direct_rtt_ms: Some(18.0),
                chain_ok: true,
                chain_up_mbps: Some(1.5),
                chain_down_mbps: Some(1.8),
                chain_http_status_error: false,
            },
            RelayMaintObservation {
                relay_id: "r2".into(),
                relay_name: "Ali-HZ".into(),
                direct_rtt_ms: Some(20.0),
                chain_ok: true,
                chain_up_mbps: Some(2.1),
                chain_down_mbps: Some(1.9),
                chain_http_status_error: false,
            },
        ];
        let actions = classify_background_relay_batch(&ceiling_obs);
        assert!(
            actions
                .iter()
                .all(|a| matches!(a, RelayMaintAction::UpdateDirectRttOnly { .. })),
            "shared low-speed ceiling across all relays must preserve existing DB baselines"
        );

        let mixed_dead_and_ref_fail = vec![
            RelayMaintObservation {
                relay_id: "r-dead".into(),
                relay_name: "Dead-Relay".into(),
                direct_rtt_ms: None,
                chain_ok: false,
                chain_up_mbps: None,
                chain_down_mbps: None,
                chain_http_status_error: false,
            },
            RelayMaintObservation {
                relay_id: "r-alive".into(),
                relay_name: "Alive-Relay".into(),
                direct_rtt_ms: Some(19.0),
                chain_ok: false,
                chain_up_mbps: None,
                chain_down_mbps: None,
                chain_http_status_error: true,
            },
        ];
        let mixed_act = classify_background_relay_batch(&mixed_dead_and_ref_fail);
        assert!(
            matches!(mixed_act[0], RelayMaintAction::MarkFailed { ref relay_id, .. } if relay_id == "r-dead"),
            "individually dead relay (direct_rtt=None, no HTTP err) must STILL be marked failed"
        );
        assert!(matches!(
            mixed_act[1],
            RelayMaintAction::UpdateDirectRttOnly { ref relay_id, .. } if relay_id == "r-alive"
        ));
    }

    #[test]
    fn expedited_active_relay_audit_gate_backoff_and_focused_batch_selection() {
        let mut cfg = AppConfig::default();
        cfg.proxy_mode = ProxyMode::Rule;
        cfg.preaccel.enabled = true;
        cfg.preaccel.auto_failover = true;

        let mk_relay = |id: &str, name: &str, priority: i32| PreAccelRelay {
            id: id.into(),
            name: name.into(),
            server: format!("{id}.example.invalid"),
            port: 443,
            priority,
            enabled: true,
            ..Default::default()
        };
        let relays = vec![
            mk_relay("r1", "Ali-SH-Self", 1),
            mk_relay("r2", "Ali-HZ-Self", 2),
            mk_relay("r3", "Ali-HZ-Main", 3),
            mk_relay("r4", "Tx-SH-Backup", 4),
        ];

        assert_eq!(compute_active_relay_audit_backoff_secs(0), 180);
        assert_eq!(compute_active_relay_audit_backoff_secs(1), 360);
        assert_eq!(compute_active_relay_audit_backoff_secs(2), 720);
        assert_eq!(compute_active_relay_audit_backoff_secs(3), 1440);
        assert_eq!(compute_active_relay_audit_backoff_secs(4), 1800);

        let t0 = Instant::now();
        let pin_req = commands::ActiveRelayAuditRequest {
            seq: 1,
            relay_hint: Some("Tx-SH-Backup".into()),
            requested_at: t0,
            from_backup_pin: true,
        };
        // Backup-pin audit waits the 90s post-switch stabilization delay before firing.
        assert!(!should_trigger_active_relay_audit(
            &cfg,
            &relays,
            false,
            None,
            Some(&pin_req),
            None,
            None,
            t0 + Duration::from_secs(60),
        ));
        assert!(should_trigger_active_relay_audit(
            &cfg,
            &relays,
            false,
            None,
            Some(&pin_req),
            None,
            None,
            t0 + Duration::from_secs(90),
        ));
        // Respects 60s minimum spacing after any prior relay check.
        assert!(!should_trigger_active_relay_audit(
            &cfg,
            &relays,
            false,
            None,
            Some(&pin_req),
            Some(t0 + Duration::from_secs(60)),
            None,
            t0 + Duration::from_secs(100),
        ));
        // Single-relay pool MUST NOT trigger expedited audit.
        assert!(!should_trigger_active_relay_audit(
            &cfg,
            &relays[..1],
            false,
            None,
            Some(&pin_req),
            None,
            None,
            t0 + Duration::from_secs(120),
        ));

        // Urgent suspect-relay audit from `account_guard` fires without the 90s backup-pin delay,
        // then strictly follows 180s -> 360s exponential backoff on repeated unchanged runs.
        let suspect_req = commands::ActiveRelayAuditRequest {
            seq: 2,
            relay_hint: Some("Tx-SH-Backup".into()),
            requested_at: t0,
            from_backup_pin: false,
        };
        assert!(should_trigger_active_relay_audit(
            &cfg,
            &relays,
            false,
            None,
            Some(&suspect_req),
            None,
            None,
            t0 + Duration::from_secs(5),
        ));
        assert!(!should_trigger_active_relay_audit(
            &cfg,
            &relays,
            false,
            None,
            Some(&suspect_req),
            Some(t0 + Duration::from_secs(5)),
            Some((t0 + Duration::from_secs(5), 1)),
            t0 + Duration::from_secs(300),
        ));
        assert!(should_trigger_active_relay_audit(
            &cfg,
            &relays,
            false,
            None,
            Some(&suspect_req),
            Some(t0 + Duration::from_secs(5)),
            Some((t0 + Duration::from_secs(5), 1)),
            t0 + Duration::from_secs(370),
        ));

        // Focused batch places P4 active backup FIRST and includes 2 highest-priority healthy
        // control relays (skipping hard-unhealthy P1 when healthy P2/P3 exist) so reference-node
        // exemption always has multi-relay contrast.
        let mut guidance = LivePreAccelRelayGuidance {
            active_relay_name: Some("Tx-SH-Backup".into()),
            degraded_direct: false,
            pinned_single_relay: true,
            hard_unhealthy_relay_names: HashSet::from(["Ali-SH-Self".to_string()]),
            ..Default::default()
        };
        let batch = select_expedited_audit_relay_batch(
            &relays,
            Some("Tx-SH-Backup"),
            Some(&guidance),
            POOL_MAINT_ACTIVE_AUDIT_MAX_RELAYS,
        );
        let ids: Vec<&str> = batch.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["r4", "r2", "r3"],
            "active P4 must come first, followed by highest-priority healthy controls P2 and P3"
        );
        // When all other relays are hard-unhealthy, still fill up to cap from remaining relays so
        // batch size stays >= 2 for reference-outage contrast.
        guidance.hard_unhealthy_relay_names.insert("Ali-HZ-Self".into());
        guidance.hard_unhealthy_relay_names.insert("Ali-HZ-Main".into());
        let fallback_batch = select_expedited_audit_relay_batch(
            &relays,
            Some("Tx-SH-Backup"),
            Some(&guidance),
            POOL_MAINT_ACTIVE_AUDIT_MAX_RELAYS,
        );
        let fallback_ids: Vec<&str> = fallback_batch.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(fallback_ids, vec!["r4", "r1", "r2"]);

        // Canonical ID resolution maps proxy name, raw name, and relay ID to the SAME canonical
        // `PreAccelRelay.id` and returns `None` (never falling back to `relays[0]`) when guidance
        // expires or hints are absent, keeping per-relay exponential backoff intact.
        assert_eq!(
            resolve_canonical_relay_id(&relays, Some(&guidance), None).as_deref(),
            Some("r4")
        );
        assert_eq!(
            resolve_canonical_relay_id(&relays, None, Some("r4")).as_deref(),
            Some("r4")
        );
        assert_eq!(
            resolve_canonical_relay_id(&relays, None, Some("Tx-SH-Backup")).as_deref(),
            Some("r4")
        );
        assert_eq!(resolve_canonical_relay_id(&relays, None, None), None);
    }

    #[test]
    fn build_relay_batch_failover_context_detects_shared_and_cross_sub_3m_without_tripping_single_or_dead_peer()
    {
        let obs = |id: &str, rtt: Option<f64>, ok: bool, up: Option<f64>, down: Option<f64>| {
            RelayMaintObservation {
                relay_id: id.to_string(),
                relay_name: id.to_string(),
                direct_rtt_ms: rtt,
                chain_ok: ok,
                chain_up_mbps: up,
                chain_down_mbps: down,
                chain_http_status_error: false,
            }
        };

        // 1. Exact 22:01:47 shared low-down batch: all 3 chain_ok, none >= 3.0M both ways.
        let shared_low = build_relay_batch_failover_context(&[
            obs("r1", Some(18.0), true, Some(23.0), Some(2.3)),
            obs("r2", Some(19.0), true, Some(8.9), Some(2.2)),
            obs("r4", Some(15.0), true, Some(22.8), Some(2.2)),
        ]);
        assert!(shared_low.batch_no_fresh_bidirectional_healthy);
        assert!(shared_low.fresh_healthy_relay_ids.is_empty());
        assert_eq!(shared_low.moderate_non_collapsed_relay_ids.len(), 3);

        // 2. Cross-directional low batch (P1 23/2.3, P2 2.2/8.0, P4 20/2.2): still no fresh healthy.
        let cross_low = build_relay_batch_failover_context(&[
            obs("r1", Some(18.0), true, Some(23.0), Some(2.3)),
            obs("r2", Some(19.0), true, Some(2.2), Some(8.0)),
            obs("r4", Some(15.0), true, Some(20.0), Some(2.2)),
        ]);
        assert!(cross_low.batch_no_fresh_bidirectional_healthy);
        assert!(cross_low.fresh_healthy_relay_ids.is_empty());

        // 3. One slow + one dead (chain_ok=false) MUST NOT trip batch_no_fresh_bidirectional_healthy.
        let one_slow_one_dead = build_relay_batch_failover_context(&[
            obs("r1", Some(18.0), true, Some(1.5), Some(1.5)),
            obs("r2", Some(19.0), false, None, None),
        ]);
        assert!(!one_slow_one_dead.batch_no_fresh_bidirectional_healthy);

        // 4. Single-relay batch MUST NOT trip batch_no_fresh_bidirectional_healthy.
        let single_low = build_relay_batch_failover_context(&[obs(
            "r1",
            Some(18.0),
            true,
            Some(20.0),
            Some(2.1),
        )]);
        assert!(!single_low.batch_no_fresh_bidirectional_healthy);

        // 5. At least one relay bidirectionally >= 3.0M clears the guard and marks it fresh healthy.
        let has_healthy = build_relay_batch_failover_context(&[
            obs("r4", Some(15.0), true, Some(1.06), Some(1.46)),
            obs("r1", Some(19.3), true, Some(4.52), Some(5.71)),
            obs("r2", Some(19.0), true, Some(10.4), Some(2.2)),
        ]);
        assert!(!has_healthy.batch_no_fresh_bidirectional_healthy);
        assert!(has_healthy.fresh_healthy_relay_ids.contains("r1"));
        assert!(!has_healthy.fresh_healthy_relay_ids.contains("r4"));

        // 6. Exact float & special-value boundary checks (0.99 / 1.0 / 2.99 / 3.0 / NaN / Inf / None).
        let boundary = build_relay_batch_failover_context(&[
            obs("b-1", Some(15.0), true, Some(1.0), Some(1.0)),
            obs("b-2", Some(15.0), true, Some(0.99), Some(2.99)),
            obs("b-3", Some(15.0), true, Some(f64::NAN), Some(f64::INFINITY)),
            obs("b-4", Some(15.0), true, Some(3.0), None),
        ]);
        assert!(boundary.batch_no_fresh_bidirectional_healthy);
        assert!(boundary.fresh_healthy_relay_ids.is_empty());
        assert!(boundary.moderate_non_collapsed_relay_ids.contains("b-1"));
        assert!(!boundary.moderate_non_collapsed_relay_ids.contains("b-2"));
        assert!(!boundary.moderate_non_collapsed_relay_ids.contains("b-3"));
        assert!(!boundary.moderate_non_collapsed_relay_ids.contains("b-4"));

        let exact_three = build_relay_batch_failover_context(&[
            obs("b-ok", Some(15.0), true, Some(3.0), Some(3.0)),
            obs("b-low", Some(15.0), true, Some(2.99), Some(2.99)),
        ]);
        assert!(!exact_three.batch_no_fresh_bidirectional_healthy);
        assert!(exact_three.fresh_healthy_relay_ids.contains("b-ok"));

        // 7. All-degraded + 1 debouncing (exact 22:01:47 deadlock replay) MUST unlock fast recovery,
        //    whereas a pool with ONLY a debouncing relay and zero confirmed degraded relays MUST NOT.
        let mk_r = |id: &str, prio: i32, up: f64, down: f64| PreAccelRelay {
            id: id.to_string(),
            name: id.to_string(),
            protocol: "anytls".to_string(),
            server: format!("198.51.100.{prio}"),
            port: 443,
            enabled: true,
            priority: prio,
            last_probe_ms: Some(18.0),
            last_up_mbps: Some(up),
            last_down_mbps: Some(down),
            ..Default::default()
        };
        let relays_2201 = vec![
            mk_r("r1", 1, 23.0, 2.3),
            mk_r("r2", 2, 8.9, 2.2),
            mk_r("r3", 3, 0.0, 0.0),
            mk_r("r4", 4, 22.8, 5.8), // debouncing with stale 5.8M baseline
        ];
        let deb_r4: HashSet<String> = ["r4".to_string()].into_iter().collect();
        assert!(
            all_reachable_enabled_relays_throughput_degraded_with_debounce(
                &relays_2201,
                None,
                &deb_r4
            ),
            "all confirmed degraded + 1 debouncing backup must trigger fast relay recovery"
        );
        let only_debouncing = vec![mk_r("r4", 1, 22.8, 5.8)];
        assert!(
            !all_reachable_enabled_relays_throughput_degraded_with_debounce(
                &only_debouncing,
                None,
                &deb_r4
            ),
            "single debouncing relay with zero confirmed degraded relays must not break debounce window"
        );
    }

    #[test]
    fn preaccel_upload_stall_review_excludes_auxiliary_independent_groups() {
        // Primary routing group's active node failing upload over global preaccel MUST trigger review.
        assert!(should_trigger_preaccel_upload_stall_review(
            true, false, true, true, true, false, true, false, false, true,
        ));
        // Auxiliary independent-routing group (e.g. dedicated Bolivia browser group) MUST NOT
        // trigger whole-host domestic relay E2E / full relay speed checks when its niche node fails.
        assert!(!should_trigger_preaccel_upload_stall_review(
            false, false, true, true, true, false, true, false, false, true,
        ));
        // Healthy upload, Direct mode, or local DIRECT outage must also suppress review.
        assert!(!should_trigger_preaccel_upload_stall_review(
            true, true, true, true, true, false, true, false, false, true,
        ));
        assert!(!should_trigger_preaccel_upload_stall_review(
            true, false, true, true, true, true, true, false, false, true,
        ));
        assert!(!should_trigger_preaccel_upload_stall_review(
            true, false, true, true, true, false, true, false, true, true,
        ));
    }

    #[test]
    fn preaccel_return_refuses_chronically_high_ewma_g_node() {
        let now_inst = Instant::now();
        let now_utc = Utc::now();
        let active_bare = ProxyNode {
            id: "node-a".to_string(),
            sub_id: "sub-1".to_string(),
            name: "Node-A [A]".to_string(),
            protocol: "anytls".to_string(),
            server: "198.51.100.10".to_string(),
            port: 443,
            enabled: true,
            multiplier: 1.0,
            preaccel_eligible: false,
            ..Default::default()
        };
        let slow_g = ProxyNode {
            id: "node-g".to_string(),
            sub_id: "sub-1".to_string(),
            name: "Node-G".to_string(),
            protocol: "trojan".to_string(),
            server: "198.51.100.20".to_string(),
            port: 443,
            enabled: true,
            multiplier: 1.0,
            preaccel_eligible: true,
            ..Default::default()
        };
        let all_nodes = vec![active_bare.clone(), slow_g.clone()];
        let group = MultiGroup {
            id: "grp-1".to_string(),
            name: "Main".to_string(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec!["node-a".to_string(), "node-g".to_string()],
            active_node_id: Some("node-a".to_string()),
            hysteresis_pct: 20.0,
            ..Default::default()
        };
        let mut snaps = HashMap::new();
        let clean_snap = |nid: &str, up: f64, down: f64, lat: f64| ProbeSnapshot {
            node_id: nid.to_string(),
            ok: true,
            latency_ms: Some(lat),
            up_mbps: Some(up),
            down_mbps: Some(down),
            google_clean: Some(true),
            cf_loc: Some("TW".to_string()),
            tested_at: now_utc.to_rfc3339(),
            ..Default::default()
        };
        snaps.insert("node-a".to_string(), clean_snap("node-a", 12.0, 20.0, 90.0));
        snaps.insert("node-g".to_string(), clean_snap("node-g", 10.0, 20.0, 80.0));

        let mut topology = CompiledRoutingTopology::default();
        topology.bindings.insert(
            "node-g".to_string(),
            CompiledDialerBinding::GlobalPreAccel,
        );
        topology.bindings.insert(
            "node-a".to_string(),
            CompiledDialerBinding::Direct,
        );

        let mut pool = NodeHealthPool::new();
        // Push `node-g` EWMA latency above `WATCHDOG_CHRONIC_EWMA_DELAY_MS` (600ms) while remaining
        // `FullHealthy` (no hard cooldown / no failure), reproducing the 180s bounce-back trap.
        for _ in 0..8 {
            pool.record_probe_result("node-g", RuntimeDualHealth::FullHealthy, Some(950.0), now_inst);
        }
        let decision = decide_preaccel_return_smooth_switch(
            &group,
            &active_bare,
            &all_nodes,
            &all_nodes,
            std::slice::from_ref(&group),
            &snaps,
            &HashMap::new(),
            Some(&pool),
            &topology,
            true,
            true,
            &[],
            60,
            &HashSet::new(),
            now_inst,
            now_utc,
        );
        assert!(
            decision.is_none(),
            "must NOT bounce back from healthy bare node onto a chronically high-EWMA `[G]` node"
        );
    }

    #[test]
    fn retain_subscription_eligible_nodes_excludes_exhausted_and_expired_subs() {
        use catcloud_core::models::SubscriptionUnavailableReason;

        let mk_sub_node = |id: &str, sub_id: &str| ProxyNode {
            id: id.to_string(),
            sub_id: sub_id.to_string(),
            name: id.to_string(),
            protocol: "trojan".to_string(),
            server: format!("{id}.example.invalid"),
            port: 443,
            enabled: true,
            ..Default::default()
        };

        // 1. Mixed pool: exhausted & expired subs are stripped; healthy sub remains intact.
        let mut nodes = vec![
            mk_sub_node("tw-exhausted-1", "sub-new-ys"),
            mk_sub_node("tw-exhausted-2", "sub-new-ys"),
            mk_sub_node("tw-expired-1", "sub-old"),
            mk_sub_node("tw-healthy-1", "sub-ys2"),
            mk_sub_node("hk-healthy-2", "sub-luoyun"),
        ];
        let mut unavailable = HashMap::new();
        unavailable.insert(
            "sub-new-ys".to_string(),
            SubscriptionUnavailableReason::Exhausted,
        );
        unavailable.insert(
            "sub-old".to_string(),
            SubscriptionUnavailableReason::Expired,
        );
        retain_subscription_eligible_nodes(&mut nodes, &unavailable);
        let kept_ids: Vec<&str> = nodes.iter().map(|n| n.id.as_str()).collect();
        assert_eq!(kept_ids, vec!["tw-healthy-1", "hk-healthy-2"]);

        // 2. All-unavailable pool reduces cleanly to empty (so relay reference check skips instead
        //    of condemning healthy domestic relays through dead subscription exits).
        unavailable.insert(
            "sub-ys2".to_string(),
            SubscriptionUnavailableReason::Exhausted,
        );
        unavailable.insert(
            "sub-luoyun".to_string(),
            SubscriptionUnavailableReason::Expired,
        );
        retain_subscription_eligible_nodes(&mut nodes, &unavailable);
        assert!(nodes.is_empty());

        // 3. Empty unavailable map leaves all nodes untouched.
        let mut fresh = vec![mk_sub_node("tw-1", "sub-ys2")];
        retain_subscription_eligible_nodes(&mut fresh, &HashMap::new());
        assert_eq!(fresh.len(), 1);
    }

    #[test]
    fn relay_moderate_dip_production_plan_and_commit_enforces_direction_ttl_legacy_any_and_stale_gen()
    {
        use std::sync::Arc;
        use catcloud_core::models::PreAccelRelay;
        use catcloud_core::paths::AppPaths;
        use catcloud_core::process_guard::JobGuard;
        use catcloud_core::storage::{PreAccelRelayDialIdentity, Storage};

        let dir = std::env::temp_dir().join(format!(
            "catcloud-p103-prod-debounce-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let paths = AppPaths::from_data_dir(dir.clone(), true).unwrap();
        let storage = Storage::open_in_memory().unwrap();

        let relay = PreAccelRelay {
            id: "relay-1".into(),
            name: "Relay-SH".into(),
            server: "192.0.2.10".into(),
            port: 443,
            priority: 1,
            enabled: true,
            last_up_mbps: Some(6.0),
            last_down_mbps: Some(6.0),
            ..Default::default()
        };
        storage.upsert_preaccel_relay(&relay).unwrap();
        let ident = PreAccelRelayDialIdentity::from_relay(&relay);
        let fp = ident.fingerprint();

        let state = AppState::new(
            paths,
            AppConfig::default(),
            storage,
            Arc::new(JobGuard::new().unwrap()),
        );
        let t0 = Instant::now();

        let run_prod_round = |up: f64, down: f64, seq: u64, now: Instant| {
            let db = state.storage.lock().unwrap();
            let cur = db.get_preaccel_relay("relay-1").unwrap().unwrap();
            let pre_raw = state.peek_relay_low_down_streak_raw("relay-1");
            let planned = plan_relay_moderate_dip_transition_at(
                Some(up),
                Some(down),
                cur.last_up_mbps,
                cur.last_down_mbps,
                is_relay_throughput_degraded(&cur),
                pre_raw.as_ref(),
                now,
            );
            let (eff_up, eff_down, hold, confirmed) = match &planned.outcome {
                RelayModerateDipDebounceOutcome::HoldBaselineForDebounce {
                    effective_up_mbps,
                    effective_down_mbps,
                    ..
                } => (*effective_up_mbps, *effective_down_mbps, true, false),
                RelayModerateDipDebounceOutcome::Persist {
                    effective_up_mbps,
                    effective_down_mbps,
                    confirmed_after_debounce,
                    ..
                } => (
                    *effective_up_mbps,
                    *effective_down_mbps,
                    false,
                    *confirmed_after_debounce,
                ),
            };
            let tx = commit_planned_relay_e2e_update_at(
                &state,
                &db,
                "relay-1",
                &ident,
                Some(20.0),
                eff_up,
                eff_down,
                "Ref-TW",
                planned.expected_prev_streak,
                &planned.expected_prev_fp,
                planned.expected_prev_batch_seq,
                planned.expected_prev_gen,
                planned.expected_prev_dir,
                planned.commit_next_streak,
                planned.commit_next_dir,
                &fp,
                seq,
                now,
            )
            .unwrap();
            let after = db.get_preaccel_relay("relay-1").unwrap().unwrap();
            (tx, hold, confirmed, after)
        };

        // 1. Alternating directions (2/6 UpOnly at t0, then 6/2 DownOnly at t0+1m):
        //    MUST NOT confirm consecutive 2 rounds; round 2 resets to round-1 DownOnly hold!
        let (tx1, hold1, conf1, after1) = run_prod_round(2.0, 6.0, 1, t0);
        assert_eq!(tx1, commands::RelayStreakTxOutcome::Committed);
        assert!(hold1 && !conf1);
        assert_eq!(after1.last_up_mbps, Some(6.0));
        assert_eq!(
            state.peek_relay_low_down_streak_entry_at("relay-1", t0).4,
            commands::RelayModerateDipStreakDirection::UpOnly
        );

        let t_1m = t0 + Duration::from_secs(60);
        let (tx2, hold2, conf2, after2) = run_prod_round(6.0, 2.0, 2, t_1m);
        assert_eq!(tx2, commands::RelayStreakTxOutcome::Committed);
        assert!(
            hold2 && !conf2,
            "alternating UpOnly -> DownOnly MUST restart debounce as round 1 DownOnly"
        );
        assert_eq!(after2.last_down_mbps, Some(6.0));
        let (s2, _, _, _, dir2) = state.peek_relay_low_down_streak_entry_at("relay-1", t_1m);
        assert_eq!((s2, dir2), (1, commands::RelayModerateDipStreakDirection::DownOnly));

        // 2. Same direction at EXACT 20m boundary (`t_1m + 20m`): MUST confirm round 2!
        let t_exact_20m = t_1m + commands::RELAY_MODERATE_DIP_STREAK_TTL;
        let (tx3, hold3, conf3, after3) = run_prod_round(6.0, 2.0, 3, t_exact_20m);
        assert_eq!(tx3, commands::RelayStreakTxOutcome::Committed);
        assert!(
            !hold3 && conf3,
            "same-direction DownOnly at exact 20m TTL boundary must confirm consecutive 2 rounds"
        );
        assert_eq!(after3.last_down_mbps, Some(2.0));
        assert_eq!(
            state
                .peek_relay_low_down_streak_entry_at("relay-1", t_exact_20m)
                .0,
            0
        );

        // Restore healthy baseline (6/6) to test >20m TTL expiry, legacy `Any`, severe collapse, and stale gen.
        let t_restore = t_exact_20m + Duration::from_secs(10);
        let (tx_res, _, _, _) = run_prod_round(6.0, 6.0, 4, t_restore);
        assert_eq!(tx_res, commands::RelayStreakTxOutcome::Committed);

        // 3. Same direction BEYOND 20m TTL (`+20m1s`): MUST expire and hold as round 1 (not confirm)!
        let t_base2 = t_restore + Duration::from_secs(10);
        let (_, hold_u1, _, _) = run_prod_round(2.0, 6.0, 5, t_base2);
        assert!(hold_u1);
        let t_over_20m = t_base2 + commands::RELAY_MODERATE_DIP_STREAK_TTL + Duration::from_secs(1);
        let (tx_over, hold_over, conf_over, after_over) = run_prod_round(2.0, 6.0, 6, t_over_20m);
        assert_eq!(tx_over, commands::RelayStreakTxOutcome::Committed);
        assert!(
            hold_over && !conf_over,
            "same-direction dip after >20m TTL must restart as round 1 hold"
        );
        assert_eq!(after_over.last_up_mbps, Some(6.0));

        // 4. Stale generation conflict: simulate a concurrent writer bumping generation between
        //    pre-probe snapshot and commit -> CAS MUST return StreakConflict and skip DB write.
        let stale_raw = state.peek_relay_low_down_streak_raw("relay-1");
        let t_concurrent = t_over_20m + Duration::from_secs(30);
        // Concurrent reset bumps tombstone generation.
        state.reset_relay_low_down_streak("relay-1");
        let stale_planned = plan_relay_moderate_dip_transition_at(
            Some(2.0),
            Some(6.0),
            Some(6.0),
            Some(6.0),
            false,
            stale_raw.as_ref(),
            t_concurrent,
        );
        {
            let db = state.storage.lock().unwrap();
            let tx_stale = commit_planned_relay_e2e_update_at(
                &state,
                &db,
                "relay-1",
                &ident,
                Some(20.0),
                Some(2.0),
                Some(6.0),
                "Ref-TW",
                stale_planned.expected_prev_streak,
                &stale_planned.expected_prev_fp,
                stale_planned.expected_prev_batch_seq,
                stale_planned.expected_prev_gen,
                stale_planned.expected_prev_dir,
                stale_planned.commit_next_streak,
                stale_planned.commit_next_dir,
                &fp,
                7,
                t_concurrent,
            )
            .unwrap();
            assert_eq!(
                tx_stale,
                commands::RelayStreakTxOutcome::StreakConflict,
                "stale generation commit must be rejected before writing SQLite"
            );
            assert_eq!(db.get_preaccel_relay("relay-1").unwrap().unwrap().last_up_mbps, Some(6.0));
        }

        // 5. Legacy `Any` entry MUST NEVER be confirmed as round 2 by a directional dip.
        let t_any = t_concurrent + Duration::from_secs(30);
        let (_, _, _, cur_gen, cur_dir) = state.peek_relay_low_down_streak_entry_at("relay-1", t_any);
        assert_eq!(cur_dir, commands::RelayModerateDipStreakDirection::Any);
        let legacy_tx = state
            .try_commit_relay_streak_transaction_with_dir(
                "relay-1",
                0,
                "",
                0,
                cur_gen,
                commands::RelayModerateDipStreakDirection::Any,
                1,
                &fp,
                8,
                commands::RelayModerateDipStreakDirection::Any,
                t_any,
                || Ok::<bool, ()>(true),
            )
            .unwrap();
        assert_eq!(legacy_tx, commands::RelayStreakTxOutcome::Committed);
        let t_after_any = t_any + Duration::from_secs(30);
        let (tx_any_next, hold_any_next, conf_any_next, after_any_next) =
            run_prod_round(6.0, 2.0, 9, t_after_any);
        assert_eq!(tx_any_next, commands::RelayStreakTxOutcome::Committed);
        assert!(
            hold_any_next && !conf_any_next,
            "legacy Any streak entry must NOT be retroactively confirmed as round 2"
        );
        assert_eq!(after_any_next.last_down_mbps, Some(6.0));

        // 6. Severe collapse (< 1.0 Mbps) MUST still take effect immediately without debounce!
        let t_collapse = t_after_any + Duration::from_secs(30);
        let (tx_col, hold_col, conf_col, after_col) = run_prod_round(6.0, 0.5, 10, t_collapse);
        assert_eq!(tx_col, commands::RelayStreakTxOutcome::Committed);
        assert!(!hold_col && !conf_col);
        assert_eq!(after_col.last_down_mbps, Some(0.5));

        drop(state);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn disambiguated_node_log_label_resolves_duplicate_sub_names_and_long_id_prefix_collisions() {
        let mk_sub = |id: &str, name: &str| SubscriptionRecord {
            id: id.into(),
            name: name.into(),
            enabled: true,
            ..Default::default()
        };
        let mk_node = |id: &str, sub_id: &str, name: &str| ProxyNode {
            id: id.into(),
            sub_id: sub_id.into(),
            name: name.into(),
            enabled: true,
            ..Default::default()
        };

        // 1. Two DISTINCT subscriptions both named "日常", each with a node named "出口 A":
        //    labels MUST disambiguate with progressively unique entity IDs instead of colliding on "出口 A [日常]".
        let subs = vec![mk_sub("sub-1", "日常"), mk_sub("sub-2", "日常")];
        let nodes = vec![
            mk_node("node_abcdef1111", "sub-1", "出口 A"),
            mk_node("node_abcdef2222", "sub-2", "出口 A"),
            mk_node("node_unique999", "sub-1", "唯一节点"),
        ];
        let label1 = format_disambiguated_node_name_for_log("node_abcdef1111", &nodes, &subs, None);
        let label2 = format_disambiguated_node_name_for_log("node_abcdef2222", &nodes, &subs, None);
        assert_ne!(
            label1, label2,
            "duplicate sub display names and 6-char ID prefix collision MUST still yield unique labels"
        );
        assert_eq!(label1, "出口 A [日常 #abcdef1]");
        assert_eq!(label2, "出口 A [日常 #abcdef2]");

        // 2. Non-colliding raw name stays untouched.
        assert_eq!(
            format_disambiguated_node_name_for_log("node_unique999", &nodes, &subs, None),
            "唯一节点"
        );

        // 3. Same-subscription nodes with identical 6-char prefix also grow until unique.
        let same_sub_nodes = vec![
            mk_node("node_123456aa", "sub-1", "出口 B"),
            mk_node("node_123456ab", "sub-1", "出口 B"),
        ];
        let s1 = format_disambiguated_node_name_for_log("node_123456aa", &same_sub_nodes, &subs, None);
        let s2 = format_disambiguated_node_name_for_log("node_123456ab", &same_sub_nodes, &subs, None);
        assert_ne!(s1, s2);
        assert_eq!(s1, "出口 B [日常 #123456aa]");
        assert_eq!(s2, "出口 B [日常 #123456ab]");
    }

    #[test]
    fn manual_mode_blocks_all_automatic_pool_maintenance_switches_and_single_mode_wakes_independent_preaccel_return() {
        use catcloud_core::AppPaths;
        use catcloud_core::core_adapter::config_compiler::CompiledDialerBinding;
        use catcloud_core::models::{AppConfig, DEFAULT_CHEAP_FIRST_FORMULA};
        use catcloud_core::process_guard::JobGuard;
        use catcloud_core::storage::Storage;
        use std::sync::Arc;

        let now_inst = Instant::now();
        let now_utc = Utc::now();
        let fresh_ts = (now_utc - chrono::Duration::minutes(2)).to_rfc3339();

        let mk_node = |id: &str, host: &str, mult: f64, bare: bool| ProxyNode {
            id: id.into(),
            sub_id: "sub-1".into(),
            name: id.into(),
            protocol: "trojan".into(),
            server: host.into(),
            port: 443,
            multiplier: mult,
            entry_direct_verified: bare,
            preaccel_eligible: !bare,
            enabled: true,
            ..Default::default()
        };
        let mk_clean_snap = |id: &str, up: f64, down: f64| {
            let mut s = ProbeSnapshot {
                node_id: id.into(),
                tested_at: fresh_ts.clone(),
                ok: true,
                latency_ms: Some(80.0),
                google_clean: Some(true),
                up_mbps: Some(up),
                down_mbps: Some(down),
                ..Default::default()
            };
            s.per_probe_ok.insert("builtin_latency".into(), true);
            s.per_probe_ok.insert("builtin_google_cn".into(), true);
            s.per_probe_ok.insert("builtin_upload".into(), true);
            s.per_probe_ok.insert("builtin_download".into(), true);
            s.per_probe_tested_at
                .insert("builtin_google_cn".into(), fresh_ts.clone());
            s.per_probe_tested_at
                .insert("builtin_upload".into(), fresh_ts.clone());
            s.per_probe_tested_at
                .insert("builtin_download".into(), fresh_ts.clone());
            s
        };

        let n_active = mk_node("n-active", "active.example.invalid", 2.0, true);
        let n_fast = mk_node("n-fast", "fast.example.invalid", 0.5, false);
        let nodes = vec![n_active.clone(), n_fast.clone()];
        let mut snaps = HashMap::new();
        snaps.insert("n-active".into(), mk_clean_snap("n-active", 1.0, 1.0));
        snaps.insert("n-fast".into(), mk_clean_snap("n-fast", 40.0, 120.0));
        let mut fresh_samples = HashMap::new();
        fresh_samples.insert(
            "n-active".into(),
            SustainedUploadSample {
                ok: true,
                up_mbps: Some(1.0),
                down_ok: true,
                down_mbps: Some(1.0),
                latency_ms: Some(80.0),
                confirmed_slow: true,
                confirmed_slow_down: true,
            },
        );
        fresh_samples.insert(
            "n-fast".into(),
            SustainedUploadSample {
                ok: true,
                up_mbps: Some(40.0),
                down_ok: true,
                down_mbps: Some(120.0),
                latency_ms: Some(60.0),
                confirmed_slow: false,
                confirmed_slow_down: false,
            },
        );
        let mut topo = CompiledRoutingTopology::default();
        topo.bindings
            .insert("n-active".into(), CompiledDialerBinding::Direct);
        topo.bindings
            .insert("n-fast".into(), CompiledDialerBinding::GlobalPreAccel);

        let mut manual_group = MultiGroup {
            id: "grp-manual".into(),
            name: "手动固定组".into(),
            mode: MultiGroupMode::Manual,
            state: MultiGroupState::Healthy,
            member_node_ids: vec!["n-active".into(), "n-fast".into()],
            active_node_id: Some("n-active".into()),
            formula_expr: DEFAULT_CHEAP_FIRST_FORMULA.to_string(),
            independent_routing: true,
            ..Default::default()
        };
        let empty_cd = HashSet::new();
        let req_svcs = vec![AccountGuardService::GoogleClean];
        // 1. Manual group MUST NEVER trigger slow, cheap-return, or preaccel-return switches.
        assert!(
            decide_slow_active_smooth_switch(
                &manual_group,
                &n_active,
                &nodes,
                &snaps,
                &fresh_samples,
                None,
                &req_svcs,
                60,
                &empty_cd,
                now_inst,
                now_utc,
            )
            .is_none()
        );
        assert!(
            decide_cheaper_multiplier_smooth_switch(
                &manual_group,
                &n_active,
                &nodes,
                &snaps,
                &fresh_samples,
                None,
                &req_svcs,
                60,
                &empty_cd,
                now_inst,
                now_utc,
            )
            .is_none()
        );
        manual_group.formula_expr = catcloud_core::models::DEFAULT_COST_EFFECTIVE_FORMULA.into();
        assert!(
            decide_preaccel_return_smooth_switch(
                &manual_group,
                &n_active,
                &nodes,
                &nodes,
                std::slice::from_ref(&manual_group),
                &snaps,
                &fresh_samples,
                None,
                &topo,
                true,
                true,
                &req_svcs,
                60,
                &empty_cd,
                now_inst,
                now_utc,
            )
            .is_none()
        );

        // 2. Under `RouteTargetMode::Single`, `collect_pending_preaccel_return_group_ids` wakes
        //    non-Manual `independent_routing == true` groups while ignoring non-independent and Manual groups.
        let tmp = std::env::temp_dir().join(format!(
            "catcloud_single_indep_return_{}",
            uuid::Uuid::new_v4().simple()
        ));
        let paths = AppPaths::from_data_dir(tmp.clone(), true).expect("create temp AppPaths");
        let mut db = Storage::open(&paths.db_path).expect("open temp sqlite storage");
        let job_guard = Arc::new(JobGuard::new().expect("create JobGuard"));
        let mut cfg = AppConfig::default();
        cfg.route_mode = RouteTargetMode::Single;
        cfg.proxy_mode = ProxyMode::Rule;
        cfg.preaccel.enabled = true;
        cfg.active_group_id = Some("grp-non-indep".into());
        cfg.active_single_node_id = Some("n-active".into());
        cfg.account_guard.protected_services = vec!["google_clean".into()];

        let indep_auto = MultiGroup {
            id: "grp-indep-auto".into(),
            name: "独立自动组".into(),
            mode: MultiGroupMode::StickyBest,
            state: MultiGroupState::Healthy,
            member_node_ids: vec!["n-active".into(), "n-fast".into()],
            active_node_id: Some("n-active".into()),
            independent_routing: true,
            ..Default::default()
        };
        let non_indep_auto = MultiGroup {
            id: "grp-non-indep".into(),
            name: "普通非独立组".into(),
            mode: MultiGroupMode::StickyBest,
            state: MultiGroupState::Healthy,
            member_node_ids: vec!["n-active".into(), "n-fast".into()],
            active_node_id: Some("n-active".into()),
            independent_routing: false,
            ..Default::default()
        };
        let sub = SubscriptionRecord {
            id: "sub-1".into(),
            name: "Test Sub".into(),
            kind: catcloud_core::models::SubscriptionKind::Url,
            url_or_cmd: "https://example.invalid/sub.yaml".into(),
            enabled: true,
            ..Default::default()
        };
        let relay = PreAccelRelay {
            id: "relay-hz".into(),
            name: "Ali-HZ".into(),
            server: "203.0.113.88".into(),
            port: 443,
            enabled: true,
            last_probe_ms: Some(30.0),
            last_up_mbps: Some(25.0),
            last_down_mbps: Some(25.0),
            ..Default::default()
        };
        db.seed_builtin_probes().unwrap();
        db.upsert_subscription(&sub).unwrap();
        db.upsert_node(&n_active).unwrap();
        db.upsert_node(&n_fast).unwrap();
        db.upsert_multi_group(&indep_auto).unwrap();
        db.upsert_multi_group(&non_indep_auto).unwrap();
        db.upsert_multi_group(&manual_group).unwrap();
        db.upsert_preaccel_relay(&relay).unwrap();
        db.insert_probe_results_batch(&[
            ProbeResultRecord {
                node_id: "n-fast".into(),
                probe_id: "builtin_latency".into(),
                tested_at: fresh_ts.clone(),
                ok: true,
                latency_ms: Some(60.0),
                ..Default::default()
            },
            ProbeResultRecord {
                node_id: "n-fast".into(),
                probe_id: "builtin_google_cn".into(),
                tested_at: fresh_ts.clone(),
                ok: true,
                google_clean: Some(true),
                ..Default::default()
            },
            ProbeResultRecord {
                node_id: "n-fast".into(),
                probe_id: "builtin_upload".into(),
                tested_at: fresh_ts,
                ok: false,
                up_mbps: Some(0.5),
                ..Default::default()
            },
        ])
        .unwrap();
        let state = AppState::new(paths, cfg.clone(), db, job_guard);
        state.publish_test_topology(topo.clone());
        {
            let mut pool = state.node_health_pool.write().unwrap();
            pool.record_probe_result("n-fast", RuntimeDualHealth::FullHealthy, Some(60.0), now_inst);
        }
        state.record_group_auto_failover_node("grp-indep-auto", "n-active");
        state.record_group_auto_failover_node("grp-non-indep", "n-active");
        state.record_group_auto_failover_node("grp-manual", "n-active");

        let pending = collect_pending_preaccel_return_group_ids(
            &state,
            &cfg,
            &HashMap::new(),
            now_inst,
            now_utc,
        );
        assert!(
            pending.contains("grp-indep-auto"),
            "Single mode must still wake independent_routing auto group, got {pending:?}"
        );
        assert!(
            !pending.contains("grp-non-indep"),
            "Single mode must NOT promote non-independent active_group_id into primary, got {pending:?}"
        );
        assert!(
            !pending.contains("grp-manual"),
            "Manual group must never wake for automatic preaccel return, got {pending:?}"
        );
        drop(state);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn dirty_preaccel_node_speed_write_guard_and_live_relay_alignment() {
        use catcloud_core::core_adapter::config_compiler::CompiledDialerBinding;
        use catcloud_core::models::{AppConfig, ChainDialerTarget, PreAccelDispatchStrategy};

        // 1. >= 2 distinct physical entry hosts, 100% failed or < 2.0 Mbps, >= 1 prior >= 5.0 -> ABORT.
        assert!(should_abort_dirty_preaccel_node_speed_writes(&[
            PreaccelNodeSpeedSampleObs {
                entry_host: "2xp.example.invalid".into(),
                up_ok: true,
                up_mbps: Some(0.8),
                prior_up_mbps: Some(28.0),
            },
            PreaccelNodeSpeedSampleObs {
                entry_host: "hk-alt.example.invalid".into(),
                up_ok: false,
                up_mbps: None,
                prior_up_mbps: Some(3.0),
            },
        ]));

        // 2. Single physical entry host (case-insensitive duplicates) -> DO NOT abort (real single-host slowdown).
        assert!(!should_abort_dirty_preaccel_node_speed_writes(&[
            PreaccelNodeSpeedSampleObs {
                entry_host: "2xp.example.invalid".into(),
                up_ok: true,
                up_mbps: Some(0.5),
                prior_up_mbps: Some(25.0),
            },
            PreaccelNodeSpeedSampleObs {
                entry_host: " 2XP.EXAMPLE.INVALID ".into(),
                up_ok: false,
                up_mbps: None,
                prior_up_mbps: Some(20.0),
            },
        ]));

        // 3. Any node >= 2.0 Mbps -> DO NOT abort (shared relay is not collapsed).
        assert!(!should_abort_dirty_preaccel_node_speed_writes(&[
            PreaccelNodeSpeedSampleObs {
                entry_host: "2xp.example.invalid".into(),
                up_ok: true,
                up_mbps: Some(0.4),
                prior_up_mbps: Some(25.0),
            },
            PreaccelNodeSpeedSampleObs {
                entry_host: "hk-alt.example.invalid".into(),
                up_ok: true,
                up_mbps: Some(2.0),
                prior_up_mbps: Some(22.0),
            },
        ]));

        // 4. Zero nodes held prior >= 5.0 Mbps -> DO NOT abort (chronically slow / untested pool).
        assert!(!should_abort_dirty_preaccel_node_speed_writes(&[
            PreaccelNodeSpeedSampleObs {
                entry_host: "2xp.example.invalid".into(),
                up_ok: true,
                up_mbps: Some(0.9),
                prior_up_mbps: Some(4.9),
            },
            PreaccelNodeSpeedSampleObs {
                entry_host: "hk-alt.example.invalid".into(),
                up_ok: false,
                up_mbps: None,
                prior_up_mbps: None,
            },
        ]));

        // 5. Chain landing node resolves outer first-hop physical entry host; unaccelerated bucket
        //    and direct-bound nodes are strictly excluded from the domestic-preaccel write guard.
        let front = ProxyNode {
            id: "front-hk".into(),
            name: "Front-HK".into(),
            server: "FRONT-ENTRY.Example.Invalid".into(),
            port: 443,
            enabled: true,
            ..Default::default()
        };
        let landing = ProxyNode {
            id: "landing-tw".into(),
            name: "Landing-TW".into(),
            server: "landing-only.example.invalid".into(),
            port: 1080,
            enabled: true,
            chain_dialer: Some(ChainDialerTarget::Node {
                node_id: "front-hk".into(),
            }),
            ..Default::default()
        };
        let bare = ProxyNode {
            id: "bare-direct".into(),
            name: "Bare-Direct".into(),
            server: "bare.example.invalid".into(),
            port: 443,
            enabled: true,
            ..Default::default()
        };
        let all_nodes = vec![front.clone(), landing.clone(), bare.clone()];
        let node_map: HashMap<&str, &ProxyNode> =
            all_nodes.iter().map(|n| (n.id.as_str(), n)).collect();
        let mut topo = CompiledRoutingTopology::default();
        topo.bindings
            .insert("front-hk".into(), CompiledDialerBinding::GlobalPreAccel);
        topo.bindings.insert(
            "landing-tw".into(),
            CompiledDialerBinding::ChainNode {
                node_id: "front-hk".into(),
                proxy_name: "Front-HK".into(),
            },
        );
        topo.bindings
            .insert("bare-direct".into(), CompiledDialerBinding::Direct);

        assert_eq!(
            resolve_node_physical_entry_host(&landing, &node_map, &topo, &[]),
            "front-entry.example.invalid"
        );
        assert!(probe_node_traverses_domestic_preaccel(
            true, &landing, &node_map, &topo, &[]
        ));
        assert!(!probe_node_traverses_domestic_preaccel(
            false, &landing, &node_map, &topo, &[]
        ));
        assert!(!probe_node_traverses_domestic_preaccel(
            true, &bare, &node_map, &topo, &[]
        ));

        // 6. Live relay guidance alignment honors `degraded_direct`, `last_known_degraded_direct`,
        //    and `pinned_single_relay` backup promotion without stale duplicate-name drift.
        let mut cfg = AppConfig::default();
        cfg.preaccel.enabled = true;
        cfg.preaccel.dispatch_strategy = PreAccelDispatchStrategy::Auto;
        let mk_relay = |id: &str, name: &str, host: &str, prio: i32| PreAccelRelay {
            id: id.into(),
            name: name.into(),
            server: host.into(),
            port: 443,
            priority: prio,
            enabled: true,
            ..Default::default()
        };
        let relays = vec![
            mk_relay("r1", "阿里云443", "hz.example.invalid", 1),
            mk_relay("r2", "阿里云443", "sh.example.invalid", 2),
        ];
        let compiled_names = build_compiled_relay_id_to_proxy_name(&relays);
        let pinned_backup = LivePreAccelRelayGuidance {
            degraded_direct: false,
            pinned_single_relay: true,
            active_relay_name: Some(compiled_names["r2"].clone()),
            hard_unhealthy_relay_names: HashSet::from([compiled_names["r1"].clone()]),
            ..Default::default()
        };
        let (aligned, strat) = align_pool_maintenance_probe_relays(
            &cfg,
            relays.clone(),
            false,
            Some(&pinned_backup),
        );
        assert_eq!(strat, PreAccelDispatchStrategy::Fallback);
        assert_eq!(
            aligned.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
            vec!["r2"]
        );

        let (direct_empty, _) =
            align_pool_maintenance_probe_relays(&cfg, relays.clone(), true, None);
        assert!(direct_empty.is_empty());

        let degraded_guidance = LivePreAccelRelayGuidance {
            degraded_direct: true,
            ..Default::default()
        };
        let (direct_from_guidance, _) = align_pool_maintenance_probe_relays(
            &cfg,
            relays,
            false,
            Some(&degraded_guidance),
        );
        assert!(direct_from_guidance.is_empty());
    }

    #[test]
    fn v0328_p1_2_p2_1_p2_2_degraded_direct_filter_preempted_collapse_guard_and_affinity_audit_scope() {
        use catcloud_core::core_adapter::config_compiler::CompiledDialerBinding;

        // P1-2: Under `preaccel.enabled && preaccel_relays.is_empty()` (`degraded_direct`),
        // domestic-preaccel nodes (both GlobalPreAccel & AffinityPreAccel, including chained
        // landings whose front uses domestic preaccel) MUST be filtered out while native Direct
        // nodes are preserved.
        let mk_node = |id: &str, host: &str| ProxyNode {
            id: id.into(),
            name: id.into(),
            server: host.into(),
            port: 443,
            enabled: true,
            ..Default::default()
        };
        let n_global = mk_node("n-global", "tw-global.example.invalid");
        let n_affinity = mk_node("n-affinity", "hk-aff.example.invalid");
        let n_direct = mk_node("n-direct", "jp-direct.example.invalid");
        let all_nodes = vec![n_global.clone(), n_affinity.clone(), n_direct.clone()];
        let node_map: HashMap<&str, &ProxyNode> =
            all_nodes.iter().map(|n| (n.id.as_str(), n)).collect();
        let mut topo = CompiledRoutingTopology::default();
        topo.bindings
            .insert("n-global".into(), CompiledDialerBinding::GlobalPreAccel);
        topo.bindings.insert(
            "n-affinity".into(),
            CompiledDialerBinding::AffinityPreAccel("AFF-POOL-1".into()),
        );
        topo.bindings
            .insert("n-direct".into(), CompiledDialerBinding::Direct);

        let filtered_degraded = filter_pool_maintenance_nodes_for_degraded_direct(
            &all_nodes,
            true,
            true,
            &node_map,
            &topo,
            &[],
        );
        assert_eq!(
            filtered_degraded.iter().map(|n| n.id.as_str()).collect::<Vec<_>>(),
            vec!["n-direct"],
            "degraded_direct MUST exclude global & affinity preaccel nodes and keep only native direct nodes"
        );
        // When relays are healthy (`preaccel_relays_empty == false`) or preaccel is disabled,
        // all target nodes remain untouched.
        assert_eq!(
            filter_pool_maintenance_nodes_for_degraded_direct(
                &all_nodes,
                true,
                false,
                &node_map,
                &topo,
                &[],
            )
            .len(),
            3
        );
        assert_eq!(
            filter_pool_maintenance_nodes_for_degraded_direct(
                &all_nodes,
                false,
                true,
                &node_map,
                &topo,
                &[],
            )
            .len(),
            3
        );

        // P2-1: Preempted early exit (`yielded_early == true`) with < 2 distinct entry hosts
        // MUST skip an isolated collapsed sample that had a prior >= 5.0 Mbps snapshot, while
        // still persisting healthy samples or nodes without a prior high-speed snapshot.
        let collapsed_with_high_prior = PreaccelNodeSpeedSampleObs {
            entry_host: "2xp.example.invalid".into(),
            up_ok: true,
            up_mbps: Some(0.6),
            prior_up_mbps: Some(24.0),
        };
        let healthy_sample = PreaccelNodeSpeedSampleObs {
            entry_host: "2xp.example.invalid".into(),
            up_ok: true,
            up_mbps: Some(12.5),
            prior_up_mbps: Some(24.0),
        };
        let collapsed_without_high_prior = PreaccelNodeSpeedSampleObs {
            entry_host: "2xp.example.invalid".into(),
            up_ok: false,
            up_mbps: None,
            prior_up_mbps: Some(3.2),
        };
        let single_host_batch = vec![
            collapsed_with_high_prior.clone(),
            healthy_sample.clone(),
            collapsed_without_high_prior.clone(),
        ];
        assert!(should_skip_preempted_unverified_preaccel_collapse(
            true,
            &single_host_batch,
            &collapsed_with_high_prior
        ));
        assert!(!should_skip_preempted_unverified_preaccel_collapse(
            true,
            &single_host_batch,
            &healthy_sample
        ));
        assert!(!should_skip_preempted_unverified_preaccel_collapse(
            true,
            &single_host_batch,
            &collapsed_without_high_prior
        ));
        // Full completion (`yielded_early == false`) does NOT trigger preempted-skip.
        assert!(!should_skip_preempted_unverified_preaccel_collapse(
            false,
            &single_host_batch,
            &collapsed_with_high_prior
        ));

        // P2-2: Dirty-write abort wakes global preaccel audit ONLY when at least one blocked node
        // belongs to GlobalPreAccel; pure AffinityPreAccel batches never wake global relay audit.
        assert!(!should_notify_global_preaccel_audit_on_dirty_write(
            false, false, true, true, false, true, false
        ));
        assert!(should_notify_global_preaccel_audit_on_dirty_write(
            true, false, true, true, false, true, false
        ));
        assert!(!should_notify_global_preaccel_audit_on_dirty_write(
            true, true, true, true, false, true, false
        ));
    }

    #[test]
    fn stage48_review_b_mixed_group_smooth_switches_prefer_single_hop_over_chained() {
        use catcloud_core::models::{ChainDialerTarget, DEFAULT_CHEAP_FIRST_FORMULA};

        let now_utc = Utc::now();
        let now_inst = Instant::now();
        let req_services = vec![AccountGuardService::GoogleClean];
        let empty_cd = HashSet::new();

        let mut active_direct = mk_node("n-active", "Active-Direct");
        active_direct.entry_direct_verified = true;
        active_direct.multiplier = 3.0;
        let front = mk_node("n-front", "Front-Relay");
        let mut single_hop = mk_node("n-single", "Single-Hop");
        single_hop.multiplier = 1.0;
        let mut chained_fast = mk_node("n-chain", "Chained-Fast");
        chained_fast.multiplier = 0.5;
        chained_fast.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: "n-front".into(),
        });

        let topo_nodes = vec![
            active_direct.clone(),
            front.clone(),
            single_hop.clone(),
            chained_fast.clone(),
        ];
        let group_nodes = vec![
            active_direct.clone(),
            single_hop.clone(),
            chained_fast.clone(),
        ];

        let mut topology = CompiledRoutingTopology::default();
        topology
            .bindings
            .insert("n-active".into(), CompiledDialerBinding::Direct);
        topology
            .bindings
            .insert("n-front".into(), CompiledDialerBinding::GlobalPreAccel);
        topology
            .bindings
            .insert("n-single".into(), CompiledDialerBinding::GlobalPreAccel);
        topology.bindings.insert(
            "n-chain".into(),
            CompiledDialerBinding::ChainNode {
                node_id: "n-front".into(),
                proxy_name: "Front-Relay".into(),
            },
        );

        let mut snaps = HashMap::new();
        let mut s_active = mk_clean_fresh_snap("n-active", now_utc, Some(1));
        s_active.up_mbps = Some(10.0);
        s_active.down_mbps = Some(40.0);
        s_active.latency_ms = Some(110.0);
        snaps.insert("n-active".into(), s_active);

        let mut s_single = mk_clean_fresh_snap("n-single", now_utc, Some(1));
        s_single.up_mbps = Some(20.0);
        s_single.down_mbps = Some(80.0);
        s_single.latency_ms = Some(80.0);
        snaps.insert("n-single".into(), s_single);

        let mut s_chain = mk_clean_fresh_snap("n-chain", now_utc, Some(1));
        s_chain.up_mbps = Some(80.0);
        s_chain.down_mbps = Some(240.0);
        s_chain.latency_ms = Some(35.0);
        snaps.insert("n-chain".into(), s_chain);

        let mut fresh_samples = HashMap::new();
        fresh_samples.insert(
            "n-active".into(),
            SustainedUploadSample {
                ok: true,
                up_mbps: Some(0.8),
                down_ok: true,
                down_mbps: Some(40.0),
                latency_ms: Some(110.0),
                confirmed_slow: true,
                confirmed_slow_down: false,
            },
        );
        fresh_samples.insert(
            "n-single".into(),
            SustainedUploadSample {
                ok: true,
                up_mbps: Some(20.0),
                down_ok: true,
                down_mbps: Some(80.0),
                latency_ms: Some(80.0),
                confirmed_slow: false,
                confirmed_slow_down: false,
            },
        );
        fresh_samples.insert(
            "n-chain".into(),
            SustainedUploadSample {
                ok: true,
                up_mbps: Some(80.0),
                down_ok: true,
                down_mbps: Some(240.0),
                latency_ms: Some(35.0),
                confirmed_slow: false,
                confirmed_slow_down: false,
            },
        );

        let mixed_group = MultiGroup {
            id: "g-mixed-smooth".into(),
            name: "混合平滑组".into(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec!["n-active".into(), "n-single".into(), "n-chain".into()],
            active_node_id: Some("n-active".into()),
            ..Default::default()
        };

        // 1. PreAccel return: healthy single-hop strictly beats higher-score chained landing.
        let preaccel_dec = decide_preaccel_return_smooth_switch_with_subs(
            &mixed_group,
            &active_direct,
            &group_nodes,
            &topo_nodes,
            std::slice::from_ref(&mixed_group),
            &snaps,
            &fresh_samples,
            None,
            &topology,
            true,
            true,
            &req_services,
            30,
            &empty_cd,
            now_inst,
            now_utc,
            None,
        )
        .expect("preaccel return decision");
        assert_eq!(
            preaccel_dec.to_node_id, "n-single",
            "preaccel return in mixed group must strictly prefer healthy single-hop over higher-score chained"
        );

        // 2. Slow-active smooth switch: healthy single-hop strictly beats faster chained landing.
        let slow_dec = decide_slow_active_smooth_switch_with_subs(
            &mixed_group,
            &active_direct,
            &group_nodes,
            &snaps,
            &fresh_samples,
            None,
            &req_services,
            30,
            &empty_cd,
            now_inst,
            now_utc,
            None,
            Some(&topo_nodes),
        )
        .expect("slow-active smooth switch decision");
        assert_eq!(
            slow_dec.to_node_id, "n-single",
            "slow-active smooth switch in mixed group must strictly prefer healthy single-hop over faster chained"
        );

        // 3. Cheaper-multiplier smooth switch: healthy 1.0x single-hop strictly beats 0.5x chained landing.
        let cheap_group = MultiGroup {
            formula_expr: DEFAULT_CHEAP_FIRST_FORMULA.to_string(),
            ..mixed_group.clone()
        };
        let cheap_dec = decide_cheaper_multiplier_smooth_switch_with_subs(
            &cheap_group,
            &active_direct,
            &group_nodes,
            &snaps,
            &fresh_samples,
            None,
            &req_services,
            30,
            &empty_cd,
            now_inst,
            now_utc,
            None,
            Some(&topo_nodes),
        )
        .expect("cheaper-multiplier smooth switch decision");
        assert_eq!(
            cheap_dec.to_node_id, "n-single",
            "cheaper-multiplier smooth switch in mixed group must strictly prefer healthy single-hop over cheaper chained"
        );

        // 4. Fallback when no healthy single-hop exists: chained landing still works cleanly.
        let chain_only_group = MultiGroup {
            member_node_ids: vec!["n-active".into(), "n-chain".into()],
            ..mixed_group
        };
        let chain_only_nodes = vec![active_direct.clone(), chained_fast];
        let chain_fallback = decide_preaccel_return_smooth_switch_with_subs(
            &chain_only_group,
            &active_direct,
            &chain_only_nodes,
            &topo_nodes,
            std::slice::from_ref(&chain_only_group),
            &snaps,
            &fresh_samples,
            None,
            &topology,
            true,
            true,
            &req_services,
            30,
            &empty_cd,
            now_inst,
            now_utc,
            None,
        )
        .expect("chained fallback must still trigger when no single-hop peer exists");
        assert_eq!(chain_fallback.to_node_id, "n-chain");
    }

    #[test]
    fn stage49_fallback_return_and_four_branch_role_guards_hold() {
        let now_inst = Instant::now();
        let now_utc = Utc::now();
        let recent_iso = (now_utc - chrono::Duration::seconds(30)).to_rfc3339();
        let req_services = vec![AccountGuardService::GoogleClean];
        let empty_cd = HashSet::new();
        let empty_dep = HashSet::new();

        let make_node = |id: &str, name: &str, mult: f64| ProxyNode {
            id: id.to_string(),
            sub_id: "sub-1".to_string(),
            name: name.to_string(),
            protocol: "anytls".to_string(),
            server: format!("{id}.example.com"),
            port: 443,
            enabled: true,
            multiplier: mult,
            ..Default::default()
        };
        let make_clean_snap = |id: &str, up: f64, down: f64, web_captcha_only: bool| {
            let mut per_ok = HashMap::new();
            per_ok.insert("builtin_latency".to_string(), true);
            per_ok.insert("builtin_upload".to_string(), true);
            per_ok.insert("builtin_download".to_string(), true);
            per_ok.insert("builtin_google_cn".to_string(), true);
            per_ok.insert("builtin_unlock_gemini".to_string(), !web_captcha_only);
            let mut per_tested = HashMap::new();
            per_tested.insert("builtin_upload".to_string(), recent_iso.clone());
            per_tested.insert("builtin_download".to_string(), recent_iso.clone());
            per_tested.insert("builtin_google_cn".to_string(), recent_iso.clone());
            per_tested.insert("builtin_unlock_gemini".to_string(), recent_iso.clone());
            let mut unlocked = HashMap::new();
            unlocked.insert("gemini".to_string(), !web_captcha_only);
            let mut details = HashMap::new();
            if web_captcha_only {
                details.insert(
                    "builtin_unlock_gemini".to_string(),
                    "semantic_gemini: unlocked=false, reason=gemini_or_antigravity_blocked, app=blocked(status=302,url=true,body=false), app_redirect_kind=sorry_captcha, cloudcode=ok(status=401), google_clean=true, yt_gl=TW, cf_loc=TW, ip_risk=clean, flags=[], asn=AS3462".to_string(),
                );
            }
            ProbeSnapshot {
                node_id: id.to_string(),
                ok: true,
                latency_ms: Some(90.0),
                up_mbps: Some(up),
                down_mbps: Some(down),
                tested_at: recent_iso.clone(),
                google_clean: Some(true),
                unlocked_sites: unlocked,
                per_probe_detail: details,
                per_probe_ok: per_ok,
                per_probe_tested_at: per_tested,
                ..Default::default()
            }
        };

        let front1 = make_node("f1", "HK1", 1.0);
        let front2 = make_node("f2", "HK2", 1.0);
        let mut tw_pooled = make_node("tw-pool", "TW-HiNet-Pool", 1.0);
        tw_pooled.chain_dialer = Some(catcloud_core::models::ChainDialerTarget::Group {
            group_id: "g-front".to_string(),
        });
        let tw_captcha = make_node("tw-cap", "TW-Home-Captcha", 1.0);
        let jp_fb_a = make_node("jp-fb-a", "JP-Fallback-A", 1.0);
        let jp_fb_b = make_node("jp-fb-b", "JP-Fallback-B", 0.5);

        let front_group = MultiGroup {
            id: "g-front".to_string(),
            name: "HKFront".to_string(),
            member_node_ids: vec!["f1".into(), "f2".into()],
            ..Default::default()
        };
        let mut main_group = MultiGroup {
            id: "g-main".to_string(),
            name: "TWMain".to_string(),
            mode: MultiGroupMode::StickyBest,
            member_node_ids: vec![
                "tw-pool".into(),
                "tw-cap".into(),
                "jp-fb-a".into(),
                "jp-fb-b".into(),
            ],
            fallback_member_node_ids: vec!["jp-fb-a".into(), "jp-fb-b".into()],
            active_node_id: Some("jp-fb-a".into()),
            ..Default::default()
        };
        let all_nodes = vec![
            front1.clone(),
            front2.clone(),
            tw_pooled.clone(),
            tw_captcha.clone(),
            jp_fb_a.clone(),
            jp_fb_b.clone(),
        ];
        let group_nodes = vec![
            tw_pooled.clone(),
            tw_captcha.clone(),
            jp_fb_a.clone(),
            jp_fb_b.clone(),
        ];
        let all_groups = vec![front_group, main_group.clone()];

        let mut snaps = HashMap::new();
        snaps.insert("tw-pool".into(), make_clean_snap("tw-pool", 18.0, 20.0, false));
        snaps.insert("tw-cap".into(), make_clean_snap("tw-cap", 16.0, 18.0, true));
        snaps.insert("jp-fb-a".into(), make_clean_snap("jp-fb-a", 1.0, 1.0, false));
        snaps.insert("jp-fb-b".into(), make_clean_snap("jp-fb-b", 30.0, 30.0, false));

        let mut fresh_samples = HashMap::new();
        fresh_samples.insert(
            "jp-fb-a".into(),
            SustainedUploadSample {
                ok: true,
                up_mbps: Some(1.0),
                down_ok: true,
                down_mbps: Some(1.0),
                latency_ms: Some(70.0),
                confirmed_slow: true,
                confirmed_slow_down: true,
            },
        );
        fresh_samples.insert(
            "tw-pool".into(),
            SustainedUploadSample {
                ok: true,
                up_mbps: Some(18.0),
                down_ok: true,
                down_mbps: Some(20.0),
                latency_ms: Some(85.0),
                confirmed_slow: false,
                confirmed_slow_down: false,
            },
        );
        fresh_samples.insert(
            "tw-cap".into(),
            SustainedUploadSample {
                ok: true,
                up_mbps: Some(16.0),
                down_ok: true,
                down_mbps: Some(18.0),
                latency_ms: Some(80.0),
                confirmed_slow: false,
                confirmed_slow_down: false,
            },
        );

        // 1. User-selected fallback (`active_is_auto_failover == false`) is NEVER displaced by
        //    fallback-return, slow-active, or cheap-first maintenance switches.
        assert!(
            decide_fallback_member_return_smooth_switch_with_subs(
                &main_group,
                &jp_fb_a,
                &group_nodes,
                &all_nodes,
                &all_groups,
                &snaps,
                &fresh_samples,
                None,
                false,
                &req_services,
                30,
                &empty_cd,
                &empty_dep,
                None,
                now_inst,
                now_utc,
                None,
            )
            .is_none(),
            "manual fallback selection must not auto-return to primary"
        );
        assert!(
            decide_slow_active_smooth_switch_with_subs_and_groups_and_origin(
                &main_group,
                &jp_fb_a,
                &group_nodes,
                &snaps,
                &fresh_samples,
                None,
                &req_services,
                30,
                &empty_cd,
                now_inst,
                now_utc,
                None,
                Some(&all_nodes),
                Some(&all_groups),
                false,
                None,
            )
            .is_none(),
            "manual fallback selection must not be indirectly displaced by slow-active switch"
        );

        // 2. Auto-failed-over fallback returns smoothly to recovered multi-front pooled primary,
        //    and blocks primaries that are still inside 10m recent_failover_departures or whose
        //    L2 sample was dirty-write aborted this round.
        let ret_dec = decide_fallback_member_return_smooth_switch_with_subs(
            &main_group,
            &jp_fb_a,
            &group_nodes,
            &all_nodes,
            &all_groups,
            &snaps,
            &fresh_samples,
            None,
            true,
            &req_services,
            30,
            &empty_cd,
            &empty_dep,
            None,
            now_inst,
            now_utc,
            None,
        )
        .expect("auto fallback must return to recovered zero-captcha pooled primary");
        assert_eq!(ret_dec.to_node_id, "tw-pool");
        assert!(!ret_dec.target_web_captcha_only);

        let blocked_pool: HashSet<String> = ["tw-pool".to_string()].into_iter().collect();
        let ret_captcha = decide_fallback_member_return_smooth_switch_with_subs(
            &main_group,
            &jp_fb_a,
            &group_nodes,
            &all_nodes,
            &all_groups,
            &snaps,
            &fresh_samples,
            None,
            true,
            &req_services,
            30,
            &empty_cd,
            &empty_dep,
            Some(&blocked_pool),
            now_inst,
            now_utc,
            None,
        )
        .expect("clean /sorry/index residential primary must still pull traffic off fallback");
        assert_eq!(ret_captcha.to_node_id, "tw-cap");
        assert!(ret_captcha.target_web_captcha_only);

        let departed_all_primaries: HashSet<String> =
            ["tw-pool".to_string(), "tw-cap".to_string()]
                .into_iter()
                .collect();
        assert!(
            decide_fallback_member_return_smooth_switch_with_subs(
                &main_group,
                &jp_fb_a,
                &group_nodes,
                &all_nodes,
                &all_groups,
                &snaps,
                &fresh_samples,
                None,
                true,
                &req_services,
                30,
                &empty_cd,
                &departed_all_primaries,
                None,
                now_inst,
                now_utc,
                None,
            )
            .is_none(),
            "primaries inside 10m recent_failover_departures must not immediately bounce back"
        );

        // 3. When active is a primary node, slow-active & cheap-first switches MUST NEVER demote
        //    it onto a faster/cheaper in-group fallback seat.
        main_group.active_node_id = Some("tw-pool".into());
        fresh_samples.insert(
            "tw-pool".into(),
            SustainedUploadSample {
                ok: true,
                up_mbps: Some(1.2),
                down_ok: true,
                down_mbps: Some(1.2),
                latency_ms: Some(90.0),
                confirmed_slow: true,
                confirmed_slow_down: true,
            },
        );
        fresh_samples.remove("tw-cap");
        snaps.remove("tw-cap");
        let slow_primary_to_fb = decide_slow_active_smooth_switch_with_subs_and_groups_and_origin(
            &main_group,
            &tw_pooled,
            &group_nodes,
            &snaps,
            &fresh_samples,
            None,
            &req_services,
            30,
            &empty_cd,
            now_inst,
            now_utc,
            None,
            Some(&all_nodes),
            Some(&all_groups),
            true,
            None,
        );
        assert!(
            slow_primary_to_fb.is_none(),
            "slow-active switch must never demote a primary node into an in-group fallback seat"
        );
        let cheap_main = MultiGroup {
            formula_expr: catcloud_core::models::DEFAULT_CHEAP_FIRST_FORMULA.to_string(),
            ..main_group
        };
        let cheap_primary_to_fb =
            decide_cheaper_multiplier_smooth_switch_with_subs_and_groups_and_origin(
                &cheap_main,
                &tw_pooled,
                &group_nodes,
                &snaps,
                &fresh_samples,
                None,
                &req_services,
                30,
                &empty_cd,
                now_inst,
                now_utc,
                None,
                Some(&all_nodes),
                Some(&all_groups),
                true,
                None,
            );
        assert!(
            cheap_primary_to_fb.is_none(),
            "cheap-first switch must never demote a primary node into a cheaper fallback seat"
        );
    }
}
