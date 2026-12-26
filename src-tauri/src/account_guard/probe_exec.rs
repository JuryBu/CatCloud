use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use catcloud_core::core_adapter::binary_resolver::resolve_mihomo_binary;
use catcloud_core::models::{
    ChainResolutionIndex, HostRelayAffinity, MultiGroup, PreAccelDispatchStrategy, PreAccelRelay,
    ProbeDefinition, ProbeResultRecord, ProbeSnapshot, ProxyNode,
};
use catcloud_core::preaccel::generator::build_compiled_relay_id_to_proxy_name;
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
use crate::watchdog::LivePreAccelRelayGuidance;

use super::cycle::resolve_group_required_account_guard_services;
use super::policy::{
    evaluate_pre_switch_fresh_snapshot, google_home_passes_for_snapshot,
    project_report_verdict_for_services, report_indicates_channel_l1_stall,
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

const LIVE_PREACCEL_GUIDANCE_MAX_AGE: Duration = Duration::from_secs(180);

/// Clear all static DB degradation fields (`last_up_mbps`, `last_down_mbps`, `last_mbps`,
/// `last_direct_up_mbps`, `last_direct_down_mbps`, `last_probe_ms`) on an ephemeral clone of a
/// runtime-verified live active relay so `isolated_runner`'s static DB-degraded re-sorter
/// (`is_relay_degraded_in_pool`) can never sink the runtime backup behind another relay.
fn clear_ephemeral_relay_degradation_metrics(relay: &mut PreAccelRelay) {
    relay.last_up_mbps = None;
    relay.last_down_mbps = None;
    relay.last_mbps = None;
    relay.last_direct_up_mbps = None;
    relay.last_direct_down_mbps = None;
    relay.last_probe_ms = None;
}

/// Align static DB-ordered pre-acceleration relays with fresh runtime `preaccel_guard` state:
/// - If the main core has temporarily degraded to `DIRECT` (all relays unreachable), yield an empty
///   relay pool so isolated probes do not stall against confirmed-dead relays.
/// - Reorder using authoritative `build_compiled_relay_id_to_proxy_name` matching:
///   - When the main core is explicitly pinned to a live backup relay (`pinned_single_relay`),
///     drop LB/Auto multi-host hashing down to `Fallback`, promote the live backup to index `0`
///     (unconditionally clearing its ephemeral clone's 6 static DB degradation fields so
///     `isolated_runner`'s DB-degraded re-sorter never flips another relay ahead of it), and
///     exclude hard-unhealthy relays.
///   - Under active LB (`lb_active == true`, covering both `LoadBalance` and multi-host `Auto`)
///     when NOT pinned to a single backup, filter out hard-unhealthy and soft-degraded relays
///     (falling back to excluding hard-unhealthy only if all relays are soft-degraded).
///   - Under non-LB `Fallback` / `Auto`, promote any non-hard-unhealthy live `active_relay_name`
///     to index `0` (clearing its 6 ephemeral static degradation fields), follow with `healthy`
///     then `soft_degraded`, and omit confirmed `hard_unhealthy` relays whenever at least one
///     non-hard-unhealthy relay exists (preventing `isolated_runner` from inverting a dead primary
///     back ahead of a degraded live backup).
pub(crate) fn apply_live_relay_guidance_to_probe_relays(
    mut enabled_relays: Vec<PreAccelRelay>,
    dispatch: PreAccelDispatchStrategy,
    lb_active: bool,
    guidance: Option<&LivePreAccelRelayGuidance>,
) -> (Vec<PreAccelRelay>, PreAccelDispatchStrategy) {
    let Some(guidance) = guidance else {
        return (enabled_relays, dispatch);
    };
    if enabled_relays.is_empty() {
        return (enabled_relays, dispatch);
    }
    if guidance.degraded_direct {
        return (Vec::new(), dispatch);
    }

    // Build compiled Mihomo names from canonical priority order (matching `preaccel_guard` &
    // `runtime.yaml`) so duplicate-name disambiguation suffixes `(2)` match identically.
    let mut canonical_for_names = enabled_relays.clone();
    canonical_for_names.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
    let id_to_compiled_name = build_compiled_relay_id_to_proxy_name(&canonical_for_names);

    let active_name = guidance
        .active_relay_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let is_hard_unhealthy = |relay: &PreAccelRelay| -> bool {
        id_to_compiled_name
            .get(&relay.id)
            .is_some_and(|cname| guidance.hard_unhealthy_relay_names.contains(cname))
    };
    let is_soft_degraded = |relay: &PreAccelRelay| -> bool {
        id_to_compiled_name
            .get(&relay.id)
            .is_some_and(|cname| guidance.soft_degraded_relay_names.contains(cname))
    };
    let matches_active = |relay: &PreAccelRelay| -> bool {
        active_name.is_some_and(|target_name| {
            id_to_compiled_name
                .get(&relay.id)
                .is_some_and(|cname| cname == target_name)
        })
    };

    // Case 1: Main core explicitly pinned a single live backup (e.g. `SwitchToBackup` or
    // cross-cloud failover). Mirror that exact backup choice in `Fallback` mode so multi-host
    // `Auto` / `LoadBalance` never hashes isolated probes back onto the quarantined primary.
    if guidance.pinned_single_relay {
        if let Some(pos) = enabled_relays
            .iter()
            .position(|r| matches_active(r) && !is_hard_unhealthy(r))
        {
            let mut active_clone = enabled_relays.remove(pos);
            clear_ephemeral_relay_degradation_metrics(&mut active_clone);
            let mut ordered: Vec<PreAccelRelay> = Vec::with_capacity(enabled_relays.len() + 1);
            ordered.push(active_clone);
            let mut soft: Vec<PreAccelRelay> = Vec::new();
            for r in enabled_relays.drain(..) {
                if is_hard_unhealthy(&r) {
                    continue;
                }
                if is_soft_degraded(&r) {
                    soft.push(r);
                } else {
                    ordered.push(r);
                }
            }
            ordered.extend(soft);
            return (ordered, PreAccelDispatchStrategy::Fallback);
        }
    }

    // Case 2: Active multi-host LoadBalance (covers both `LoadBalance` and multi-host `Auto`).
    if lb_active || dispatch == PreAccelDispatchStrategy::LoadBalance {
        let fully_healthy: Vec<PreAccelRelay> = enabled_relays
            .iter()
            .filter(|r| !is_hard_unhealthy(r) && !is_soft_degraded(r))
            .cloned()
            .collect();
        if !fully_healthy.is_empty() {
            return (fully_healthy, dispatch);
        }
        let non_hard_unhealthy: Vec<PreAccelRelay> = enabled_relays
            .iter()
            .filter(|r| !is_hard_unhealthy(r))
            .cloned()
            .collect();
        if !non_hard_unhealthy.is_empty() {
            return (non_hard_unhealthy, dispatch);
        }
        return (enabled_relays, dispatch);
    }

    // Case 3: Non-LB `Fallback` / `Auto`: promote live non-hard-unhealthy `active_relay_name` to
    // index 0 (clearing its 6 static DB degradation metrics), followed by `healthy` then `soft`,
    // and drop confirmed `hard_unhealthy` relays whenever any viable relay exists.
    let mut healthy: Vec<PreAccelRelay> = Vec::with_capacity(enabled_relays.len());
    let mut soft: Vec<PreAccelRelay> = Vec::new();
    let mut hard: Vec<PreAccelRelay> = Vec::new();
    let mut promoted_active: Option<PreAccelRelay> = None;
    for mut relay in enabled_relays.drain(..) {
        if promoted_active.is_none() && matches_active(&relay) && !is_hard_unhealthy(&relay) {
            clear_ephemeral_relay_degradation_metrics(&mut relay);
            promoted_active = Some(relay);
        } else if is_hard_unhealthy(&relay) {
            hard.push(relay);
        } else if is_soft_degraded(&relay) {
            soft.push(relay);
        } else {
            healthy.push(relay);
        }
    }
    let mut out = Vec::with_capacity(healthy.len() + soft.len() + 1);
    if let Some(active_relay) = promoted_active {
        out.push(active_relay);
    }
    out.extend(healthy);
    out.extend(soft);
    if out.is_empty() {
        out.extend(hard);
    }
    (out, dispatch)
}

pub(crate) fn load_preaccel_probe_plan(
    st: &AppState,
    cfg: &catcloud_core::models::AppConfig,
) -> (Vec<PreAccelRelay>, PreAccelDispatchStrategy) {
    if !cfg.preaccel.enabled || st.chain_runtime.last_known_degraded_direct() {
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
    let live_guidance = st
        .chain_runtime
        .live_preaccel_relay_guidance(LIVE_PREACCEL_GUIDANCE_MAX_AGE);
    apply_live_relay_guidance_to_probe_relays(
        enabled_relays,
        dispatch,
        lb_active,
        live_guidance.as_ref(),
    )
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
/// that actually carries domestic `:443` traffic for a structured `chain_dialer` or legacy
/// `raw_config["dialer-proxy"]` / `dialer_proxy` landing node.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn resolve_chain_entry_relay_node<'a>(
    node: &'a ProxyNode,
    nodes_by_id: &HashMap<&str, &'a ProxyNode>,
    groups_by_id: &HashMap<&str, &'a MultiGroup>,
) -> Option<&'a ProxyNode> {
    let owned_nodes: HashMap<&'a str, &'a ProxyNode> = nodes_by_id
        .values()
        .copied()
        .filter_map(|n| {
            let nid = n.id.trim();
            (!nid.is_empty()).then_some((nid, n))
        })
        .collect();
    let owned_groups: HashMap<&'a str, &'a MultiGroup> = groups_by_id
        .values()
        .copied()
        .filter_map(|g| {
            let gid = g.id.trim();
            (!gid.is_empty()).then_some((gid, g))
        })
        .collect();
    ChainResolutionIndex::from_maps(owned_nodes, owned_groups)
        .resolve_chain_entry_relay_node(node)
}

/// Partition isolated-probe target nodes by the effective domestic `:443` pre-acceleration relay
/// affinity of the node that actually exits domestic `:443`:
/// - For non-chained nodes, inspect `node` directly and apply affinity override to `probe_node`.
/// - For chained landing nodes (`node.has_effective_chain_dialer()`), NEVER set
///   `preaccel_override = Some(true)` or clear `entry_direct_verified` on the landing node itself;
///   instead resolve the underlying upstream entry relay node (up to 2 explicit hops via
///   [`ChainResolutionIndex::resolve_chain_entry_relay_node`]), bucket by that entry relay's
///   affinity relays, and apply the affinity override to that entry relay's copy inside the
///   bucket's `chain_ctx.extra_nodes`.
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
        let nid = n.id.trim();
        if !nid.is_empty() {
            nodes_by_id.insert(nid, n);
        }
    }
    for (n, _) in items {
        let nid = n.id.trim();
        if !nid.is_empty() {
            nodes_by_id.entry(nid).or_insert(n);
        }
    }
    let groups_by_id: HashMap<&'a str, &'a MultiGroup> = all_groups
        .iter()
        .filter_map(|g| {
            let gid = g.id.trim();
            (!gid.is_empty()).then_some((gid, g))
        })
        .collect();
    let chain_index = ChainResolutionIndex::from_maps(nodes_by_id, groups_by_id);

    struct RawBucket<T> {
        key: Option<Vec<String>>,
        relays: Vec<PreAccelRelay>,
        strategy: PreAccelDispatchStrategy,
        items: Vec<(ProxyNode, T)>,
        affinity_override_node_ids: HashSet<String>,
    }

    let mut raw_buckets: Vec<RawBucket<T>> = Vec::new();
    for (node, payload) in items {
        if node.has_effective_chain_dialer() {
            let entry_affinity = if !preaccel_relays.is_empty() {
                chain_index
                    .resolve_chain_entry_relay_node(node)
                    .and_then(|entry_node| {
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
                    })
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
                        && !n.has_effective_chain_dialer()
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

/// Typed single-batch L0 connectivity observation distinguishing an actual attempted network
/// timeout/transport failure from unmeasured/client-setup/cancelled/auth-denied outcomes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum L0FailureKind {
    Timeout,
    TransportError,
    HttpError(u16),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum L0ProbeObservation {
    Passed { status: u16, latency_ms: u64 },
    AttemptedFailed { kind: L0FailureKind },
    NotMeasuredOrUnknown,
}

impl L0ProbeObservation {
    pub(super) fn is_attempted_channel_failure(self) -> bool {
        matches!(
            self,
            Self::AttemptedFailed {
                kind: L0FailureKind::Timeout | L0FailureKind::TransportError
            }
        )
    }
}

pub(super) struct ProbeBatchReceipt {
    pub reports: HashMap<String, AccountGuardNodeCheckReport>,
    pub l0_observations: HashMap<String, L0ProbeObservation>,
}

/// Lightweight single-shot L0 connectivity probe executed alongside L1 account-guard checks
/// inside the same short-lived isolated core. Returns a confirmed `ok = true` `builtin_latency`
/// record on HTTP 200..=399 success together with a typed per-batch `L0ProbeObservation` so
/// callers never confuse unmeasured/client-error/cancelled nodes with real transport failures.
async fn probe_lightweight_l0_latency_detailed(
    proxy_port: u16,
    node_id: &str,
    probe_defs: &[ProbeDefinition],
    timeout: Duration,
) -> (Option<(ProbeResultRecord, u64)>, L0ProbeObservation) {
    let target_url = probe_defs
        .iter()
        .find(|d| d.id == "builtin_latency")
        .map(|d| d.target_url.trim())
        .filter(|u| !u.is_empty())
        .unwrap_or("https://cp.cloudflare.com/generate_204");
    let Ok(client) = build_isolated_http_client(proxy_port, timeout) else {
        return (None, L0ProbeObservation::NotMeasuredOrUnknown);
    };
    let started = Instant::now();
    let send_res = tokio::time::timeout(timeout, client.get(target_url).send()).await;
    let resp = match send_res {
        Err(_) => {
            return (
                None,
                L0ProbeObservation::AttemptedFailed {
                    kind: L0FailureKind::Timeout,
                },
            );
        }
        Ok(Err(err)) => {
            let kind = if err.is_timeout() {
                L0FailureKind::Timeout
            } else if err.is_builder() {
                return (None, L0ProbeObservation::NotMeasuredOrUnknown);
            } else {
                L0FailureKind::TransportError
            };
            return (None, L0ProbeObservation::AttemptedFailed { kind });
        }
        Ok(Ok(resp)) => resp,
    };
    let status = resp.status().as_u16();
    if status != 204 && !(200..400).contains(&status) {
        let obs = if matches!(status, 401 | 403 | 407 | 429) {
            L0ProbeObservation::NotMeasuredOrUnknown
        } else {
            L0ProbeObservation::AttemptedFailed {
                kind: L0FailureKind::HttpError(status),
            }
        };
        return (None, obs);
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
    let ms = rounded_ms.round().max(1.0) as u64;
    (
        Some((rec, ms)),
        L0ProbeObservation::Passed {
            status,
            latency_ms: ms,
        },
    )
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
    Ok(probe_nodes_batch_locked_detailed(
        st,
        cfg,
        nodes_and_services,
        probe_defs,
        per_request_timeout,
        cancel_rx,
    )
    .await?
    .reports)
}

/// Detailed variant of `probe_nodes_batch_locked` that additionally returns per-node typed L0
/// probe observations strictly scoped to this batch (never persisted to SQLite).
pub(super) async fn probe_nodes_batch_locked_detailed(
    st: &AppState,
    cfg: &catcloud_core::models::AppConfig,
    nodes_and_services: &[(ProxyNode, Vec<AccountGuardService>, usize)],
    probe_defs: &[ProbeDefinition],
    per_request_timeout: Duration,
    cancel_rx: &mut tokio::sync::watch::Receiver<bool>,
) -> Result<ProbeBatchReceipt, String> {
    if nodes_and_services.is_empty() {
        return Ok(ProbeBatchReceipt {
            reports: HashMap::new(),
            l0_observations: HashMap::new(),
        });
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
    let mut l0_observations: HashMap<String, L0ProbeObservation> =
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
                    return (
                        nid,
                        svcs,
                        Err(catcloud_core::CatError::Process("cancelled".into())),
                        None,
                        L0ProbeObservation::NotMeasuredOrUnknown,
                    );
                };
                let (l1_res, (l0_res, l0_obs)) = tokio::join!(
                    run_account_guard_probe_for_node_with_config(
                        port,
                        &nid,
                        &defs,
                        &svcs,
                        per_request_timeout,
                        probe_cfg,
                    ),
                    probe_lightweight_l0_latency_detailed(port, &nid, &defs, l0_timeout),
                );
                (nid, svcs, l1_res, l0_res, l0_obs)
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
                        Some(Ok((nid, svcs, Ok(mut report), l0_res, l0_obs))) => {
                            // Treat partial single-provider timeouts (Google + >=1 core AI passed)
                            // as channel-healthy (`FullHealthy`) when L0 204 also succeeded, so
                            // healthy active lines are never penalized as `Degraded` or kicked
                            // back into backoff cooldown by an unrelated single-site outage.
                            let channel_l1_healthy =
                                !report_indicates_channel_l1_stall(Some(&report), &svcs);
                            l0_observations.insert(nid.clone(), l0_obs);
                            if let Some((l0_rec, ms)) = l0_res {
                                report.records.push(l0_rec);
                                let dual_h = if channel_l1_healthy {
                                    RuntimeDualHealth::FullHealthy
                                } else {
                                    RuntimeDualHealth::Degraded
                                };
                                l0_health_by_node.insert(nid.clone(), (dual_h, ms));
                            } else if !channel_l1_healthy {
                                l0_failed_ids.push(nid.clone());
                            }
                            out.insert(nid, report);
                        }
                        Some(Ok((nid, _svcs, Err(err), l0_res, l0_obs))) => {
                            l0_observations.insert(nid.clone(), l0_obs);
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

    Ok(ProbeBatchReceipt {
        reports: out,
        l0_observations,
    })
}

const BLOCKED_AI_COUNTRY_CODES: &[&str] =
    &["CN", "HK", "MO", "RU", "BY", "KP", "IR", "SY", "CU"];

fn is_blocked_country_code(raw: Option<&str>) -> bool {
    let Some(cc) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    BLOCKED_AI_COUNTRY_CODES
        .iter()
        .any(|blocked| cc.eq_ignore_ascii_case(blocked))
}

/// Returns `true` when an existing persisted `ProbeSnapshot` currently marks the node as
/// explicitly risky (`proxy_risk`, `google_clean == Some(false)`, or any core unlock `false`).
/// While a node is in explicit risk state, partial `Inconclusive` reports MUST NOT persist L1
/// records (only confirmed L0 `builtin_latency`), preventing partial whitewashing or resetting
/// `latest_required_l1_tested_at` dirty-recheck cooldowns.
pub(crate) fn existing_snapshot_has_explicit_l1_risk(snap: Option<&ProbeSnapshot>) -> bool {
    let Some(s) = snap else {
        return false;
    };
    s.ip_risk_level.as_deref() == Some("proxy_risk")
        || s.google_clean == Some(false)
        || is_blocked_country_code(s.yt_gl.as_deref())
        || s.unlocked_sites
            .iter()
            .any(|(site, &v)| !v && !(site == "gemini" && s.is_gemini_web_sorry_captcha_only()))
}

/// Decide whether an individual record inside an `AccountGuardVerdict::Inconclusive` report
/// may safely be persisted into SQLite:
/// - Confirmed `ok == true` L0 `builtin_latency` samples are always kept.
/// - When `existing_has_risk == true` or `report_ip_risk == Some("proxy_risk")`, refuse all L1
///   records so only a full `Clean` verdict can clear a previously flagged node.
/// - Confirmed `ok == true && google_clean == Some(true)` `builtin_google_cn` records with a
///   non-blocked `yt_gl` are kept so unrelated single-provider timeouts never expire fresh Google
///   cleanliness.
/// - Confirmed `ok == true` `builtin_unlock_*` records are kept ONLY when they carry an
///   informative non-`proxy_risk` IP purity signal (rejecting `"unknown"` without `ip_clean`),
///   and `builtin_unlock_gemini` additionally requires `google_confirmed_clean == true`.
/// - Any failed (`!ok`) or unconfirmed record is NEVER persisted.
pub(crate) fn should_persist_record_in_inconclusive_report(
    rec: &ProbeResultRecord,
    google_confirmed_clean: bool,
    report_ip_risk: Option<&str>,
    existing_has_risk: bool,
) -> bool {
    if !rec.ok {
        return false;
    }
    if rec.probe_id == "builtin_latency" {
        return true;
    }
    if existing_has_risk
        || report_ip_risk == Some("proxy_risk")
        || rec.ip_risk_level.as_deref() == Some("proxy_risk")
    {
        return false;
    }
    if is_blocked_country_code(rec.yt_gl.as_deref()) {
        return false;
    }
    if rec.probe_id == "builtin_google_cn" {
        return rec.google_clean == Some(true);
    }
    if rec.probe_id.starts_with("builtin_unlock_") {
        let uninformative_unknown_ip = rec
            .ip_risk_level
            .as_deref()
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("unknown"))
            && rec.ip_clean.is_none();
        if uninformative_unknown_ip {
            return false;
        }
        if rec.probe_id == "builtin_unlock_gemini" {
            return google_confirmed_clean;
        }
        return true;
    }
    false
}

/// Persist verified (`Clean` or `RiskDetected`) L1 records into SQLite, prune old rows, and
/// notify frontend views.
/// - Within an `Inconclusive` node report, failed/timed-out records are intentionally NOT
///   persisted so transient network blips never wipe valid green badges; individually confirmed
///   `ok == true` L1 services are persisted ONLY for non-dirty nodes with informative non-risk
///   IP signals (and Gemini gated behind confirmed `google_clean == Some(true)`), keeping healthy
///   services fresh without ever whitewashing `proxy_risk` or stalling `dirty_recheck` cooldowns.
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
                AccountGuardVerdict::Inconclusive { ip_risk_level, .. } => {
                    let existing_snap = db.get_probe_snapshot(&report.node_id, None).ok().flatten();
                    let existing_has_risk =
                        existing_snapshot_has_explicit_l1_risk(existing_snap.as_ref());
                    let google_confirmed_clean = report.records.iter().any(|r| {
                        r.probe_id == "builtin_google_cn"
                            && r.ok
                            && r.google_clean == Some(true)
                            && !is_blocked_country_code(r.yt_gl.as_deref())
                    });
                    for rec in &report.records {
                        if should_persist_record_in_inconclusive_report(
                            rec,
                            google_confirmed_clean,
                            ip_risk_level.as_deref(),
                            existing_has_risk,
                        ) && db.insert_probe_result(rec).is_ok()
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
    // Any node that just completed a real live L1 `Clean` (or web-only Gemini `/sorry` CAPTCHA
    // with all other services & CloudCode verified clean) immediately clears its independent L1
    // TLS-stall cooldown (never while holding `st.storage` lock).
    for (nid, report) in reports {
        if matches!(report.verdict, AccountGuardVerdict::Clean { .. })
            || catcloud_core::probe::is_verdict_gemini_web_sorry_captcha_only(&report.verdict)
        {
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
        false,
    )
    .await
}

/// Strict pre-switch cleanliness gate used by recovery-only fast silent-drop escapes and chronic
/// degradation switches: honors a fresh SQLite-verified `Clean` L1 snapshot at 0 ms (still
/// enforcing the 24h chronic-dirty guard and immediate `RiskDetected` short-circuit) so freshly
/// verified standby nodes are NOT starved when an earlier uncached candidate exhausts live-probe
/// budget, while still refusing to fail-open on `Inconclusive` when no fresh clean snapshot exists.
pub async fn verify_candidate_clean_before_switch_strict_fresh_or_live(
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
        true,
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
    strict_inconclusive: bool,
) -> PreSwitchVerifyOutcome {
    let cfg = st.snapshot_config();
    if !strict_inconclusive && (!cfg.account_guard.enabled || !cfg.account_guard.pre_switch_verify) {
        return PreSwitchVerifyOutcome::Clean;
    }
    // Resolve group-scoped required services using the single shared account-guard policy:
    // primary groups guard the full global set union `hard_gates`; non-primary independent groups
    // guard only services matched by their `hard_gates` or `match_rules` (preserving global IP
    // `proxy_risk` checks even when no AI service applies).
    let is_primary = {
        let (_, topology) = st.routing_snapshot();
        st.storage
            .lock()
            .ok()
            .and_then(|db| {
                let groups = db.list_multi_groups().ok()?;
                let nodes = db.list_nodes().ok()?;
                commands::resolve_verified_primary_group_id(&cfg, &groups, &nodes, Some(&topology))
            })
            .as_deref()
            .map_or(!group.independent_routing, |pid| pid == group.id.as_str())
    };
    let required_services = resolve_group_required_account_guard_services(
        is_primary,
        group,
        &cfg.account_guard.protected_services,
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

    // When no AI/Google service applies to this non-primary group (e.g. a dedicated listener-only
    // or pure streaming group with no AI rules/gates), still block global `proxy_risk` while
    // skipping irrelevant AI service probes.
    if required_services.is_empty() {
        if let Some(snap) = effective_snap
            && snap.ip_risk_level.as_deref() == Some("proxy_risk")
        {
            return PreSwitchVerifyOutcome::RiskDetected {
                reasons: vec!["多源 IP 风险库判定为高危代理/滥用 IP".to_string()],
            };
        }
        return PreSwitchVerifyOutcome::Clean;
    }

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
                strict_inconclusive,
            ),
        );
    }

    // Preempt any in-flight low-priority background `pool_maintenance` L2 probe immediately so
    // urgent watchdog failover pre-switch verification does not time out waiting on the lock.
    st.cancel_in_flight_pool_maintenance();

    let started = Instant::now();
    let lock_wait = if strict_inconclusive {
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
            format_pre_switch_inconclusive_reason("隔离探针锁忙碌", strict_inconclusive),
        );
    };

    if st.shutting_down.load(Ordering::SeqCst) || st.probe_running.load(Ordering::SeqCst) {
        return resolve_pre_switch_fallback_outcome(
            effective_snap,
            &required_services,
            format_pre_switch_inconclusive_reason(
                "隔离测速已切换至其他任务",
                strict_inconclusive,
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
            format_pre_switch_inconclusive_reason("切前验净剩余时间不足", strict_inconclusive),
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
    } else if strict_inconclusive {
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
            let projected = reports
                .get(&candidate.id)
                .map(|r| project_report_verdict_for_services(r, &required_services));
            match projected {
                Some(AccountGuardVerdict::Clean { .. }) => PreSwitchVerifyOutcome::Clean,
                Some(verdict @ AccountGuardVerdict::RiskDetected { .. }) => {
                    if catcloud_core::probe::is_verdict_gemini_web_sorry_captcha_only(&verdict) {
                        PreSwitchVerifyOutcome::Clean
                    } else if let AccountGuardVerdict::RiskDetected { reasons, .. } = verdict {
                        PreSwitchVerifyOutcome::RiskDetected { reasons }
                    } else {
                        unreachable!()
                    }
                }
                _ => {
                    st.wake_account_guard();
                    resolve_pre_switch_fallback_outcome(
                        effective_snap,
                        &required_services,
                        format_pre_switch_inconclusive_reason(
                            "切前验净结果未明",
                            strict_inconclusive,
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
                    strict_inconclusive,
                ),
            )
        }
    }
}
