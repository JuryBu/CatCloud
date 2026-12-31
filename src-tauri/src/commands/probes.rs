use std::collections::BTreeSet;
use std::collections::HashMap;
use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;
use catcloud_core::core_adapter::binary_resolver::resolve_mihomo_binary;
use catcloud_core::models::ChainResolutionIndex;
use catcloud_core::models::HostRelayAffinity;
use catcloud_core::models::MultiGroup;
use catcloud_core::models::PreAccelDispatchStrategy;
use catcloud_core::models::PreAccelRelay;
use catcloud_core::models::ProbeDefinition;
use catcloud_core::models::ProbeSnapshot;
use catcloud_core::models::ProxyNode;
use catcloud_core::models::RouteTargetMode;
use catcloud_core::models::is_ipv6_only_node;
use catcloud_core::models::resolve_effective_domestic_entry_node_in_slice;
use catcloud_core::preaccel::generator::is_relay_degraded_in_pool;
use catcloud_core::preaccel::{
    NodePreAccelTarget, list_direct_hosts_eligible_for_relay_reprobe, normalize_relay_host_key,
    resolve_effective_affinity_relays, resolve_node_preaccel_target, select_physical_host_relays,
};
use catcloud_core::probe::DEFAULT_READY_TIMEOUT;
use catcloud_core::probe::FunnelOptions;
use catcloud_core::probe::FunnelTier;
use catcloud_core::probe::IsolatedChainContext;
use catcloud_core::probe::IsolatedProbeCore;
use catcloud_core::probe::ProbeRegistry;
use catcloud_core::probe::run_funnel_for_node;
use catcloud_core::storage::normalize_affinity_host_key;
use serde::Deserialize;
use serde::Serialize;
use tauri::AppHandle;
use tauri::Emitter;
use tauri::State;

use crate::commands::core_lifecycle::refresh_node_proxy_name_map;
use crate::commands::core_lifecycle::trigger_reload_if_running_with_options;
use crate::commands::groups_strategy::reconcile_group_best_node_internal;
use crate::commands::groups_strategy::{
    select_reconcilable_active_group_ids, select_reconcilable_active_group_ids_with_topology,
};
use crate::commands::preaccel::spawn_refresh_443_entry_geo;
use crate::commands::state::AppState;
use crate::commands::state::EVENT_PROBE_PROGRESS;
use crate::commands::tray_runtime::ProbeRunningGuard;
use crate::commands::tray_runtime::emit_config_updated;
use crate::commands::tray_runtime::emit_nodes_updated;
use crate::commands::tray_runtime::has_existing_enabled_active_relay;
use crate::commands::tray_runtime::is_preaccel_pool_lb_effective;
use crate::commands::tray_runtime::sync_tray_and_window_side_effects;

/// Maximum end-to-end L0 direct latency (ms) to auto-classify a server host as a domestic /
/// relay-incompatible direct entry (`entry_is_cn = 2`) when pre-accelerated L0 failed while the
/// domestic relay itself is verified alive end-to-end.
///
/// NOTE: `latency_ms` here is full end-to-end HTTPS 204 RTT through the overseas exit (e.g.
/// `cp.cloudflare.com`), NOT raw TCP handshake RTT to the domestic entry IP. Domestic BGP/IEPL
/// airport entries measure ~230-355ms (residential ~500-900ms) end-to-end
/// while failing 100% through cloud-datacenter relays; `relay_confirmed_alive` already guards
/// against dead relays misclassifying ordinary overseas nodes.
pub(in crate::commands) const AUTO_DIRECT_ENTRY_MAX_LATENCY_MS: f64 = 2500.0;

/// Maximum distinct physical-host candidate relays tested per affinity probe run.
const AFFINITY_PROBE_MAX_RELAYS: usize = 4;
/// Maximum representative target hosts probed concurrently inside one ephemeral affinity probe core.
const AFFINITY_PROBE_BATCH_SIZE: usize = 12;
/// Hard per-request timeout for L0 affinity reachability checks through an alternate domestic relay.
const AFFINITY_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayAffinityReprobeReport {
    pub checked_hosts: usize,
    pub matched_hosts: Vec<String>,
    pub still_direct_hosts: Vec<String>,
    #[serde(default)]
    pub unlocked_hosts: Vec<String>,
    pub reloaded: bool,
    pub message: String,
}

/// Select up to `max_hosts` healthy (non-degraded) enabled physical-host representative relays
/// (preferring TCP stream protocols and highest priority per physical host), excluding any
/// physical host present in `exclude_hosts`.
fn select_alternate_physical_host_relays(
    enabled_relays: &[PreAccelRelay],
    exclude_hosts: &HashSet<String>,
    max_hosts: usize,
) -> Vec<PreAccelRelay> {
    if enabled_relays.is_empty() || max_hosts == 0 {
        return Vec::new();
    }
    let healthy: Vec<PreAccelRelay> = enabled_relays
        .iter()
        .filter(|r| {
            r.enabled
                && !r.server.trim().is_empty()
                && r.port > 0
                && !is_relay_degraded_in_pool(r, enabled_relays)
        })
        .cloned()
        .collect();
    if healthy.is_empty() {
        return Vec::new();
    }
    let selection = select_physical_host_relays(&healthy);
    selection
        .primary_host_relays
        .into_iter()
        .filter(|r| {
            let hk = normalize_relay_host_key(&r.server);
            !hk.is_empty() && !exclude_hosts.contains(&hk)
        })
        .take(max_hosts)
        .collect()
}

struct AffinityRelayProbeOutcome {
    /// `host_key -> ordered Vec<relay_id>` recording ONLY the exact relay IDs that actually passed
    /// live L0 reachability verification (never blindly adding untested protocols on the same host).
    matched_relay_ids_by_host: HashMap<String, Vec<String>>,
    /// `host_key -> distinct normalized relay physical host keys` actually probed in this run.
    tested_hosts_by_host: HashMap<String, Vec<String>>,
    cancelled: bool,
}

/// Probe representative nodes for each `(host_key, ProxyNode)` through up to `AFFINITY_PROBE_MAX_RELAYS`
/// distinct physical-host candidate relays using short-lived isolated Mihomo cores (`<=12` hosts/batch,
/// `<=3s` L0 timeout), honoring `cancel_rx` with `tokio::select! { biased; }` throughout.
async fn probe_hosts_through_candidate_relays(
    mihomo_bin: &std::path::Path,
    temp_root: &std::path::Path,
    job_guard: &catcloud_core::process_guard::JobGuard,
    host_reps: &[(String, ProxyNode)],
    candidate_relays: &[PreAccelRelay],
    already_tested_by_host: Option<&HashMap<String, HashSet<String>>>,
    skip_443_native: bool,
    cancel_rx: &mut tokio::sync::watch::Receiver<bool>,
) -> AffinityRelayProbeOutcome {
    probe_hosts_through_candidate_relays_with_limit(
        mihomo_bin,
        temp_root,
        job_guard,
        host_reps,
        candidate_relays,
        already_tested_by_host,
        skip_443_native,
        AFFINITY_PROBE_MAX_RELAYS,
        cancel_rx,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn probe_hosts_through_candidate_relays_with_limit(
    mihomo_bin: &std::path::Path,
    temp_root: &std::path::Path,
    job_guard: &catcloud_core::process_guard::JobGuard,
    host_reps: &[(String, ProxyNode)],
    candidate_relays: &[PreAccelRelay],
    already_tested_by_host: Option<&HashMap<String, HashSet<String>>>,
    skip_443_native: bool,
    max_relays: usize,
    cancel_rx: &mut tokio::sync::watch::Receiver<bool>,
) -> AffinityRelayProbeOutcome {
    let mut matched_relay_ids_by_host: HashMap<String, Vec<String>> = HashMap::new();
    let mut tested_hosts_by_host: HashMap<String, Vec<String>> = HashMap::new();
    let mut cancelled = false;

    for alt_relay in candidate_relays.iter().take(max_relays) {
        if *cancel_rx.borrow() {
            cancelled = true;
            break;
        }
        let relay_host_key = normalize_relay_host_key(&alt_relay.server);
        if relay_host_key.is_empty() {
            continue;
        }

        // Filter representative hosts that need testing against this candidate physical relay host.
        // Chained landing nodes are strictly excluded from bare relay affinity representative probing.
        let pending_for_relay: Vec<(String, ProxyNode)> = host_reps
            .iter()
            .filter(|(host_key, rep)| {
                if rep.has_effective_chain_dialer() {
                    return false;
                }
                if is_ipv6_only_node(rep) && !alt_relay.supports_ipv6 {
                    return false;
                }
                if let Some(tested_map) = already_tested_by_host
                    && tested_map
                        .get(host_key)
                        .is_some_and(|set| set.contains(&relay_host_key))
                {
                    return false;
                }
                true
            })
            .map(|(host_key, rep)| {
                let mut cloned = rep.clone();
                // Force isolated YAML generation to chain this rep through `alt_relay` without
                // ever mutating `entry_is_cn = 2` in SQLite.
                cloned.entry_direct_verified = false;
                cloned.preaccel_override = Some(true);
                (host_key.clone(), cloned)
            })
            .collect();

        if pending_for_relay.is_empty() {
            continue;
        }

        for batch in pending_for_relay.chunks(AFFINITY_PROBE_BATCH_SIZE) {
            if *cancel_rx.borrow() {
                cancelled = true;
                break;
            }
            let batch_nodes: Vec<ProxyNode> = batch.iter().map(|(_, n)| n.clone()).collect();
            let alt_core = match tokio::select! {
                biased;
                _ = cancel_rx.wait_for(|&c| c) => {
                    cancelled = true;
                    break;
                }
                res = IsolatedProbeCore::spawn_with_options_and_preaccel(
                    mihomo_bin,
                    temp_root,
                    job_guard,
                    &batch_nodes,
                    &[],
                    DEFAULT_READY_TIMEOUT,
                    Some(alt_relay),
                    skip_443_native,
                ) => res,
            } {
                Ok(core) => core,
                Err(err) => {
                    tracing::debug!(
                        relay_id = %alt_relay.id,
                        "affinity alternate relay probe core spawn failed: {err}"
                    );
                    continue;
                }
            };

            let mut join_set = tokio::task::JoinSet::new();
            for (host_key, node) in batch {
                let Some(port) = alt_core.port_for_node(&node.id) else {
                    continue;
                };
                let hk = host_key.clone();
                let mut task_cancel = cancel_rx.clone();
                join_set.spawn(async move {
                    let ok = match catcloud_core::probe::build_isolated_http_client(
                        port,
                        AFFINITY_PROBE_TIMEOUT,
                    ) {
                        Ok(client) => {
                            let started = Instant::now();
                            tokio::select! {
                                biased;
                                _ = task_cancel.wait_for(|&c| c) => false,
                                resp = client.get("https://cp.cloudflare.com/generate_204").send() => {
                                    matches!(resp, Ok(r) if r.status().as_u16() == 204)
                                        && {
                                            let ms = started.elapsed().as_secs_f64() * 1000.0;
                                            ms.is_finite() && ms > 0.0 && ms <= AUTO_DIRECT_ENTRY_MAX_LATENCY_MS
                                        }
                                }
                            }
                        }
                        Err(_) => false,
                    };
                    (hk, ok)
                });
            }

            let mut batch_outcomes: Vec<(String, bool)> = Vec::with_capacity(batch.len());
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
                            Some(Ok(item)) => batch_outcomes.push(item),
                            Some(Err(_)) => {}
                            None => break,
                        }
                    }
                }
            }
            let _ = alt_core.shutdown().await;
            if cancelled {
                break;
            }

            for (hk, ok) in batch_outcomes {
                let tested_entry = tested_hosts_by_host.entry(hk.clone()).or_default();
                if !tested_entry.contains(&relay_host_key) {
                    tested_entry.push(relay_host_key.clone());
                }
                if ok {
                    let matched_entry = matched_relay_ids_by_host.entry(hk).or_default();
                    if !matched_entry.contains(&alt_relay.id) {
                        matched_entry.push(alt_relay.id.clone());
                    }
                }
            }
        }

        if cancelled {
            break;
        }
    }

    AffinityRelayProbeOutcome {
        matched_relay_ids_by_host,
        tested_hosts_by_host,
        cancelled,
    }
}

/// Filter out hosts whose default primary relay passed a same-window reverse re-check right after
/// an alternate relay succeeded, preventing transient jitter on normal overseas hosts
/// (`entry_direct_verified == false`) from permanently locking the host onto a narrow backup relay.
pub(in crate::commands) fn filter_affinity_false_positives_after_primary_recheck(
    matched_by_host: &mut HashMap<String, Vec<String>>,
    primary_recheck_passed_hosts: &HashSet<String>,
    direct_verified_hosts: &HashSet<String>,
) -> Vec<String> {
    let mut cleared = Vec::new();
    for host in primary_recheck_passed_hosts {
        if direct_verified_hosts.contains(host) {
            continue;
        }
        if matched_by_host.remove(host).is_some() {
            cleared.push(host.clone());
        }
    }
    cleared.sort();
    cleared
}

fn normalize_probe_server_host(server: &str) -> String {
    server
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

/// Merge newly discovered affinity relay IDs and tested physical relay hosts with any existing
/// SQLite `host_relay_affinity` row so temporarily disabled or out-of-window (e.g. 5th+) relays
/// still present in `preaccel_relays` are NEVER wiped out.
pub(in crate::commands) fn merge_and_upsert_host_relay_affinity(
    db: &catcloud_core::storage::Storage,
    host_key: &str,
    new_relay_ids: &[String],
    new_tested_hosts: &[String],
    all_known_relay_ids: &HashSet<String>,
) -> catcloud_core::CatResult<HostRelayAffinity> {
    let prev = db.get_host_relay_affinity(host_key).ok().flatten();
    let mut merged_relay_ids: Vec<String> = Vec::new();
    if let Some(ref existing) = prev {
        for rid in &existing.relay_ids {
            let trimmed = rid.trim();
            if !trimmed.is_empty()
                && all_known_relay_ids.contains(trimmed)
                && !merged_relay_ids.iter().any(|x| x == trimmed)
            {
                merged_relay_ids.push(trimmed.to_string());
            }
        }
    }
    for rid in new_relay_ids {
        let trimmed = rid.trim();
        if !trimmed.is_empty() && !merged_relay_ids.iter().any(|x| x == trimmed) {
            merged_relay_ids.push(trimmed.to_string());
        }
    }

    let mut merged_tested: Vec<String> = Vec::new();
    if let Some(ref existing) = prev {
        for h in &existing.tested_relay_hosts {
            let norm = normalize_relay_host_key(h);
            if !norm.is_empty() && !merged_tested.contains(&norm) {
                merged_tested.push(norm);
            }
        }
    }
    for h in new_tested_hosts {
        let norm = normalize_relay_host_key(h);
        if !norm.is_empty() && !merged_tested.contains(&norm) {
            merged_tested.push(norm);
        }
    }

    db.upsert_host_relay_affinity(host_key, &merged_relay_ids, &merged_tested)
}

/// Select probe-verified direct hosts (`entry_is_cn = 2`) targeted by affinity reprobing.
///
/// Matches CLI `probe-affinity --force` semantics: even when `force == true`, hosts that already
/// have at least one active enabled affinity relay are skipped so existing valid affinities are
/// never disrupted or wiped.
pub(in crate::commands) fn select_direct_hosts_for_affinity_reprobe(
    direct_hosts: &[String],
    existing_affinities: &HashMap<String, HostRelayAffinity>,
    enabled_relays: &[PreAccelRelay],
    force: bool,
) -> Vec<String> {
    if !force {
        return list_direct_hosts_eligible_for_relay_reprobe(
            direct_hosts,
            existing_affinities,
            enabled_relays,
        );
    }
    let enabled_relay_ids: HashSet<&str> = enabled_relays
        .iter()
        .filter(|r| r.enabled)
        .map(|r| r.id.as_str())
        .collect();
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw in direct_hosts {
        let norm = normalize_affinity_host_key(raw);
        if norm.is_empty() || !seen.insert(norm.clone()) {
            continue;
        }
        let has_active_affinity = existing_affinities.get(&norm).is_some_and(|aff| {
            aff.relay_ids
                .iter()
                .any(|rid| enabled_relay_ids.contains(rid.as_str()))
        });
        if !has_active_affinity {
            out.push(norm);
        }
    }
    out.sort();
    out
}

/// Select ALL hosts currently bound to a narrow active relay affinity (including `entry_is_cn == 2`
/// direct-verified hosts) that should be re-checked during `force == true` reprobe and atomically
/// unlocked back to the global relay pool once EVERY enabled physical relay host is healthy and
/// verified reachable (or updated with newly reachable partial `relay_ids` otherwise).
pub(in crate::commands) fn select_narrow_affinity_hosts_for_force_unlock(
    _direct_hosts: &[String],
    existing_affinities: &HashMap<String, HostRelayAffinity>,
    enabled_relays: &[PreAccelRelay],
) -> Vec<String> {
    let enabled_relay_ids: HashSet<&str> = enabled_relays
        .iter()
        .filter(|r| r.enabled)
        .map(|r| r.id.as_str())
        .collect();
    let mut out: Vec<String> = existing_affinities
        .iter()
        .filter_map(|(hk, aff)| {
            let norm = normalize_affinity_host_key(hk);
            if norm.is_empty() {
                return None;
            }
            let has_active_affinity = aff
                .relay_ids
                .iter()
                .any(|rid| enabled_relay_ids.contains(rid.as_str()));
            if has_active_affinity {
                Some(norm)
            } else {
                None
            }
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Inspect enabled non-chained non-UDP nodes on `host_key` to determine:
/// - `host_has_native_443`: whether any node uses native `:443`;
/// - `host_confirmed_overseas`: whether every inspected node is explicitly confirmed overseas
///   (`!entry_direct_verified && entry_is_cn == Some(false)`).
pub(in crate::commands) fn inspect_host_443_and_overseas_flags(
    all_nodes: &[ProxyNode],
    host_key: &str,
) -> (bool, bool) {
    let mut has_native_443 = false;
    let mut saw_any = false;
    let mut all_confirmed_overseas = true;
    for node in all_nodes {
        if !node.enabled
            || node.has_effective_chain_dialer()
            || node.is_udp_only_transport()
            || node.preaccel_override == Some(false)
        {
            continue;
        }
        if normalize_affinity_host_key(&node.server) != host_key {
            continue;
        }
        saw_any = true;
        if node.is_443_native {
            has_native_443 = true;
        }
        if node.entry_direct_verified || node.entry_is_cn != Some(false) {
            all_confirmed_overseas = false;
        }
    }
    (has_native_443, saw_any && all_confirmed_overseas)
}

/// Strict `--force` global pool unlock gate shared with CLI:
/// - Multi-physical-host pools (`distinct_enabled_physical_hosts >= 2`, regardless of dispatch
///   strategy `Auto`/`LB`/`Fallback`) require EVERY enabled physical host to be healthy AND
///   verified reachable in this probe before allowing atomic unlock (`DELETE host_relay_affinity` +
///   clearing `entry_is_cn = 2` -> `NULL`).
/// - Single-physical-host pools (`== 1`) only unlock non-native-`:443` hosts or hosts already
///   explicitly confirmed overseas, so domestic `:443` entries are never wrongly promoted without
///   multi-cloud corroboration.
pub(in crate::commands) fn can_unlock_host_to_global_pool(
    distinct_enabled_physical_hosts: usize,
    healthy_physical_hosts_count: usize,
    passed_physical_hosts_count: usize,
    host_has_native_443: bool,
    host_confirmed_overseas: bool,
) -> bool {
    if distinct_enabled_physical_hosts == 0
        || healthy_physical_hosts_count < distinct_enabled_physical_hosts
        || passed_physical_hosts_count < distinct_enabled_physical_hosts
    {
        return false;
    }
    if distinct_enabled_physical_hosts >= 2 {
        true
    } else {
        !host_has_native_443 || host_confirmed_overseas
    }
}

/// Merge partial-pass `--force` unlock probe results back into `host_relay_affinity` while keeping
/// `entry_is_cn = 2` intact: drops enabled relays belonging to tested physical hosts that failed
/// this probe, retains still-existing disabled/untested relay IDs, and appends newly passing IDs.
pub(in crate::commands) fn merge_partial_unlock_affinity_for_persist(
    existing: Option<&HostRelayAffinity>,
    passed_relay_ids: &[String],
    tested_physical_hosts: &HashSet<String>,
    enabled_relay_host_by_id: &HashMap<&str, String>,
    all_known_relay_ids: &HashSet<String>,
) -> (Vec<String>, Vec<String>) {
    let mut merged_relay_ids: Vec<String> = Vec::new();
    let mut seen_relays: HashSet<String> = HashSet::new();
    if let Some(prev) = existing {
        for rid in &prev.relay_ids {
            let trimmed = rid.trim();
            if trimmed.is_empty() || !all_known_relay_ids.contains(trimmed) {
                continue;
            }
            let covered_by_probe = enabled_relay_host_by_id
                .get(trimmed)
                .is_some_and(|hk| tested_physical_hosts.contains(hk));
            if !covered_by_probe && seen_relays.insert(trimmed.to_string()) {
                merged_relay_ids.push(trimmed.to_string());
            }
        }
    }
    for rid in passed_relay_ids {
        let trimmed = rid.trim();
        if !trimmed.is_empty() && seen_relays.insert(trimmed.to_string()) {
            merged_relay_ids.push(trimmed.to_string());
        }
    }

    let mut tested_set: BTreeSet<String> = BTreeSet::new();
    if let Some(prev) = existing {
        for h in &prev.tested_relay_hosts {
            let norm = normalize_relay_host_key(h);
            if !norm.is_empty() {
                tested_set.insert(norm);
            }
        }
    }
    for h in tested_physical_hosts {
        let norm = normalize_relay_host_key(h);
        if !norm.is_empty() {
            tested_set.insert(norm);
        }
    }
    (merged_relay_ids, tested_set.into_iter().collect())
}

/// Outcome of attempting to atomically unlock a host's narrow affinity and `entry_is_cn = 2`
/// marker in SQLite. Callers MUST NEVER fall through to narrow-affinity writeback on
/// `FailedSkipWriteback` (or `Unlocked` / `AlreadyClean`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::commands) enum HostAffinityUnlockDisposition {
    /// Deleted an affinity row and/or cleared `entry_is_cn = 2` rows; record in `unlocked_hosts`.
    Unlocked,
    /// Unlock query succeeded with `(false, 0)` (already clean); skip narrow-affinity writeback.
    AlreadyClean,
    /// SQLite returned `Err`; warning logged and narrow-affinity writeback MUST be skipped.
    FailedSkipWriteback,
}

pub(in crate::commands) fn evaluate_host_affinity_unlock_result(
    unlock_result: catcloud_core::CatResult<(bool, usize)>,
    host_key: &str,
) -> HostAffinityUnlockDisposition {
    match unlock_result {
        Ok((deleted, cleared)) => {
            if deleted || cleared > 0 {
                HostAffinityUnlockDisposition::Unlocked
            } else {
                HostAffinityUnlockDisposition::AlreadyClean
            }
        }
        Err(err) => {
            tracing::warn!(
                host = %catcloud_core::sanitize::redact_ip_or_host(host_key),
                error = %err,
                "unlock_host_affinity_and_clear_direct_verified failed in SQLite; skipping narrow-affinity writeback"
            );
            HostAffinityUnlockDisposition::FailedSkipWriteback
        }
    }
}

/// Synchronously classify newly unlocked hosts (`entry_is_cn` -> `0`/`1`) via GeoIP before hot
/// reload (mirroring CLI `probe-affinity`), persist recognized results into SQLite, and return
/// `true` ONLY when unclassified non-UDP `:443`/entry hosts still remain in SQLite so callers
/// avoid both domestic-`:443` wrapping windows and redundant double hot reloads.
pub(in crate::commands) async fn backfill_unlocked_hosts_entry_geo_before_reload(
    storage: &std::sync::Mutex<catcloud_core::storage::Storage>,
    runtime_dir: &std::path::Path,
    unlocked_hosts: &[String],
) -> bool {
    if unlocked_hosts.is_empty() {
        return false;
    }
    let mmdb_path = ["Country.mmdb", "country.mmdb"]
        .iter()
        .map(|name| runtime_dir.join(name))
        .find(|p| p.is_file());
    let classified = catcloud_core::preaccel::entry_geo::classify_443_hosts_is_cn(
        unlocked_hosts,
        mmdb_path.as_deref(),
    )
    .await;
    let Ok(db) = storage.lock() else {
        tracing::warn!(
            "failed to lock SQLite storage while persisting synchronous entry-geo backfill for unlocked hosts"
        );
        return true;
    };
    if !classified.is_empty() {
        if let Err(err) = db.update_nodes_entry_is_cn_by_server(&classified) {
            tracing::warn!(
                error = %err,
                "failed to persist synchronous entry-geo backfill for unlocked hosts"
            );
            return true;
        }
    }
    match db.list_443_servers_needing_geo(false) {
        Ok(remaining) => !remaining.is_empty(),
        Err(err) => {
            tracing::warn!(
                error = %err,
                "failed to query remaining unclassified 443 hosts after synchronous entry-geo backfill"
            );
            true
        }
    }
}

/// Resolve the terminal upstream proxy node that actually faces domestic `:443` pre-acceleration
/// by walking structured `chain_dialer` and legacy `raw_config["dialer-proxy"]` / `dialer_proxy`
/// bindings up to `MAX_EXPLICIT_CHAIN_DIALER_HOPS` (2) hops.
///
/// - Non-chained nodes return `node` directly.
/// - 2-hop / 3-hop chained nodes walk `node -> relay_1 [-> relay_2]` via
///   [`resolve_effective_domestic_entry_node_in_slice`] and return the underlying entry node that
///   actually exits through domestic `:443`.
/// - Missing, disabled, empty-group, or cyclic targets stop safely without looping.
#[cfg_attr(not(test), allow(dead_code))]
pub(in crate::commands) fn resolve_effective_domestic_entry_node<'a>(
    node: &'a ProxyNode,
    all_nodes: &'a [ProxyNode],
    all_groups: &'a [MultiGroup],
) -> &'a ProxyNode {
    resolve_effective_domestic_entry_node_in_slice(node, all_nodes, all_groups)
}

/// Build a bucket-scoped `IsolatedChainContext` for an affinity probe bucket:
/// applies `entry_direct_verified = false` and `preaccel_override = Some(true)` strictly to the
/// resolved bottom-most non-chained entry node copies in `extra_nodes`, never mutating chained
/// landing nodes themselves.
pub(in crate::commands) fn build_affinity_bucket_chain_context(
    base_ctx: &IsolatedChainContext,
    override_entry_node_ids: &HashSet<String>,
) -> IsolatedChainContext {
    let mut ctx = base_ctx.clone();
    if override_entry_node_ids.is_empty() {
        return ctx;
    }
    for extra in &mut ctx.extra_nodes {
        if !extra.has_effective_chain_dialer() && override_entry_node_ids.contains(&extra.id) {
            extra.entry_direct_verified = false;
            extra.preaccel_override = Some(true);
        }
    }
    ctx
}

fn build_direct_synced_chain_context(
    base_ctx: &IsolatedChainContext,
    confirmed_direct_hosts: &HashSet<String>,
) -> IsolatedChainContext {
    let mut ctx = base_ctx.clone();
    if confirmed_direct_hosts.is_empty() {
        return ctx;
    }
    for extra in &mut ctx.extra_nodes {
        if !extra.has_effective_chain_dialer()
            && extra.preaccel_override.is_none()
            && !extra.entry_direct_verified
        {
            let norm_host = normalize_probe_server_host(&extra.server);
            if confirmed_direct_hosts.contains(&norm_host) {
                extra.entry_is_cn = Some(true);
                extra.entry_direct_verified = true;
            }
        }
    }
    ctx
}

/// Filter `direct_hosts` to keep only hosts backed by at least one enabled non-chained node,
/// ensuring chained landing nodes never participate in direct-host relay affinity reprobing.
pub(in crate::commands) fn filter_non_chain_direct_hosts(
    direct_hosts: &[String],
    all_nodes: &[ProxyNode],
) -> Vec<String> {
    let non_chain_hosts: HashSet<String> = all_nodes
        .iter()
        .filter(|n| n.enabled && !n.has_effective_chain_dialer())
        .map(|n| normalize_affinity_host_key(&n.server))
        .filter(|h| !h.is_empty())
        .collect();
    direct_hosts
        .iter()
        .filter(|h| non_chain_hosts.contains(&normalize_affinity_host_key(h)))
        .cloned()
        .collect()
}

pub(in crate::commands) fn is_node_eligible_for_auto_direct_retry(
    node: &ProxyNode,
    skip_443_native: bool,
) -> bool {
    !node.has_effective_chain_dialer()
        && node.preaccel_override.is_none()
        && node.should_apply_preaccel(skip_443_native)
        && !node.is_udp_only_transport()
        && !is_ipv6_only_node(node)
}

pub(in crate::commands) fn should_persist_auto_direct_entry(
    relay_confirmed_alive: bool,
    direct_l0_ok: bool,
    direct_latency_ms: Option<f64>,
) -> bool {
    relay_confirmed_alive
        && direct_l0_ok
        && direct_latency_ms.is_some_and(|ms| ms.is_finite() && ms > 0.0 && ms <= AUTO_DIRECT_ENTRY_MAX_LATENCY_MS)
}

#[tauri::command]
pub fn list_probe_definitions(state: State<'_, AppState>) -> Result<Vec<ProbeDefinition>, String> {
    let db = state.storage.lock().map_err(|e| e.to_string())?;
    db.list_probe_definitions().map_err(|e| e.to_string())
}


#[tauri::command]
pub fn upsert_probe_definition(
    state: State<'_, AppState>,
    mut probe: ProbeDefinition,
) -> Result<ProbeDefinition, String> {
    if probe.id.trim().is_empty() {
        probe.id = format!("probe-{}", uuid::Uuid::new_v4().simple());
    }
    catcloud_core::probe::validate_definition(&probe).map_err(|e| e.to_string())?;
    let db = state.storage.lock().map_err(|e| e.to_string())?;
    db.upsert_probe_definition(&probe).map_err(|e| e.to_string())?;
    Ok(probe)
}


#[tauri::command]
pub fn delete_probe_definition(
    state: State<'_, AppState>,
    probe_id: String,
) -> Result<bool, String> {
    let db = state.storage.lock().map_err(|e| e.to_string())?;
    db.delete_probe_definition(&probe_id).map_err(|e| e.to_string())
}


#[tauri::command]
pub fn list_probe_snapshots(
    state: State<'_, AppState>,
) -> Result<HashMap<String, ProbeSnapshot>, String> {
    let db = state.storage.lock().map_err(|e| e.to_string())?;
    let ids = db.list_node_ids().map_err(|e| e.to_string())?;
    db.get_probe_snapshots_batch(&ids, None)
        .map_err(|e| e.to_string())
}


#[tauri::command]
pub fn cancel_isolated_probes(state: State<'_, AppState>) -> Result<bool, String> {
    let was_running = state.probe_running.load(Ordering::SeqCst);
    if let Ok(guard) = state.probe_cancel_tx.lock() {
        if let Some(ref tx) = *guard {
            let _ = tx.send(true);
        }
    }
    Ok(was_running)
}


#[tauri::command]
pub fn get_direct_hosts_eligible_for_relay_reprobe(
    state: State<'_, AppState>,
) -> Result<Vec<String>, String> {
    let db = state.storage.lock().map_err(|e| e.to_string())?;
    let raw_direct_hosts = db
        .list_direct_verified_node_hosts()
        .map_err(|e| e.to_string())?;
    let all_nodes = db.list_nodes().map_err(|e| e.to_string())?;
    let direct_hosts = filter_non_chain_direct_hosts(&raw_direct_hosts, &all_nodes);
    let affinities = db
        .list_host_relay_affinities()
        .map_err(|e| e.to_string())?;
    let enabled_relays = db
        .list_preaccel_relays(true)
        .map_err(|e| e.to_string())?;
    Ok(list_direct_hosts_eligible_for_relay_reprobe(
        &direct_hosts,
        &affinities,
        &enabled_relays,
    ))
}


#[tauri::command]
pub async fn reprobe_direct_hosts_relay_affinity(
    app: AppHandle,
    state: State<'_, AppState>,
    force: Option<bool>,
) -> Result<RelayAffinityReprobeReport, String> {
    let (cancel_tx, mut cancel_rx) = tokio::sync::watch::channel(false);
    if state
        .probe_running
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("已有测速任务正在进行，请先暂停或等待完成".to_string());
    }
    if let Ok(mut guard) = state.probe_cancel_tx.lock() {
        *guard = Some(cancel_tx);
    }
    let _running_guard = ProbeRunningGuard::enter(&app, &state);
    state.cancel_in_flight_account_guard();
    let _isolated_probe_guard = state.isolated_probe_lock.lock().await;

    let cfg = state.snapshot_config();
    let extra_candidates = state.extra_binary_candidates();
    let resolution = resolve_mihomo_binary(&cfg, &state.paths, &extra_candidates, false)
        .map_err(|e| format!("查找代理核心失败：{e}"))?;
    let Some(mihomo_bin) = resolution.path else {
        return Err("未找到 Mihomo 内核文件，无法执行直连主机亲和复测".to_string());
    };

    let is_force = force.unwrap_or(false);
    let (direct_hosts, existing_affinities, enabled_relays, all_known_relay_ids, all_nodes) = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        let direct_hosts = db
            .list_direct_verified_node_hosts()
            .map_err(|e| e.to_string())?;
        let affinities = db
            .list_host_relay_affinities()
            .map_err(|e| e.to_string())?;
        let all_relays = db
            .list_preaccel_relays(false)
            .map_err(|e| e.to_string())?;
        let all_known_relay_ids: HashSet<String> =
            all_relays.iter().map(|r| r.id.clone()).collect();
        let mut enabled_relays: Vec<PreAccelRelay> = all_relays
            .into_iter()
            .filter(|r| r.enabled && !r.server.trim().is_empty() && r.port > 0)
            .collect();
        enabled_relays.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
        let all_nodes = db.list_nodes().map_err(|e| e.to_string())?;
        let direct_hosts = filter_non_chain_direct_hosts(&direct_hosts, &all_nodes);
        (
            direct_hosts,
            affinities,
            enabled_relays,
            all_known_relay_ids,
            all_nodes,
        )
    };

    let target_hosts = select_direct_hosts_for_affinity_reprobe(
        &direct_hosts,
        &existing_affinities,
        &enabled_relays,
        is_force,
    );
    let narrow_unlock_hosts = if is_force {
        select_narrow_affinity_hosts_for_force_unlock(
            &direct_hosts,
            &existing_affinities,
            &enabled_relays,
        )
    } else {
        Vec::new()
    };

    if target_hosts.is_empty() && narrow_unlock_hosts.is_empty() {
        return Ok(RelayAffinityReprobeReport {
            checked_hosts: 0,
            matched_hosts: Vec::new(),
            still_direct_hosts: Vec::new(),
            unlocked_hosts: Vec::new(),
            reloaded: false,
            message: "当前没有需要重新匹配或复核解锁国内中转的主机".to_string(),
        });
    }

    let empty_exclude: HashSet<String> = HashSet::new();
    let all_healthy_physical_relays = select_alternate_physical_host_relays(
        &enabled_relays,
        &empty_exclude,
        enabled_relays.len(),
    );
    let preaccel_host_selection = select_physical_host_relays(&enabled_relays);
    let distinct_enabled_physical_hosts = preaccel_host_selection.distinct_host_count;
    // Regardless of `Auto`/`LB`/`Fallback`, `--force` unlock checks EVERY healthy enabled
    // physical host so multi-cloud pools require full-pool reachability before atomic unlock.
    let unlock_check_relays: Vec<PreAccelRelay> = all_healthy_physical_relays.clone();

    let already_tested_map: Option<HashMap<String, HashSet<String>>> = if is_force {
        None
    } else {
        Some(
            existing_affinities
                .iter()
                .map(|(hk, aff)| {
                    let set: HashSet<String> = aff
                        .tested_relay_hosts
                        .iter()
                        .map(|h| normalize_relay_host_key(h))
                        .filter(|h| !h.is_empty())
                        .collect();
                    (hk.clone(), set)
                })
                .collect(),
        )
    };
    let candidate_relays: Vec<PreAccelRelay> = if target_hosts.is_empty() {
        Vec::new()
    } else if let Some(ref tested_map) = already_tested_map {
        // Prioritize physical relay hosts that at least one target host has NOT yet tested,
        // so pools with >4 physical hosts never starve a newly added 5th physical host.
        all_healthy_physical_relays
            .iter()
            .filter(|r| {
                let rh = normalize_relay_host_key(&r.server);
                !rh.is_empty()
                    && target_hosts.iter().any(|hk| {
                        !tested_map
                            .get(hk)
                            .is_some_and(|set| set.contains(&rh))
                    })
            })
            .take(AFFINITY_PROBE_MAX_RELAYS)
            .cloned()
            .collect()
    } else {
        all_healthy_physical_relays.clone()
    };
    if candidate_relays.is_empty() && (narrow_unlock_hosts.is_empty() || unlock_check_relays.is_empty()) {
        return Ok(RelayAffinityReprobeReport {
            checked_hosts: 0,
            matched_hosts: Vec::new(),
            still_direct_hosts: target_hosts,
            unlocked_hosts: Vec::new(),
            reloaded: false,
            message: "当前没有可用的健康国内中转可供亲和复测".to_string(),
        });
    }

    let pick_rep_for_host = |host_key: &str, prefer_direct_verified: bool, allow_v6: bool| {
        let find_match = |require_direct: bool, require_v4: bool| {
            all_nodes.iter().find(|n| {
                n.enabled
                    && !n.has_effective_chain_dialer()
                    && (!require_direct || n.entry_direct_verified)
                    && !n.is_udp_only_transport()
                    && n.preaccel_override != Some(false)
                    && (!require_v4 || !is_ipv6_only_node(n))
                    && normalize_affinity_host_key(&n.server) == host_key
            })
        };
        if prefer_direct_verified {
            find_match(true, true)
                .or_else(|| find_match(false, true))
                .or_else(|| if allow_v6 { find_match(false, false) } else { None })
                .cloned()
        } else {
            find_match(false, true)
                .or_else(|| if allow_v6 { find_match(false, false) } else { None })
                .cloned()
        }
    };

    let any_candidate_supports_ipv6 = candidate_relays.iter().any(|r| r.supports_ipv6);
    let mut host_reps: Vec<(String, ProxyNode)> = Vec::with_capacity(target_hosts.len());
    if !candidate_relays.is_empty() {
        for host_key in &target_hosts {
            if let Some(node) = pick_rep_for_host(host_key, true, any_candidate_supports_ipv6) {
                host_reps.push((host_key.clone(), node));
            }
        }
    }

    let unlock_supports_ipv6 =
        !unlock_check_relays.is_empty() && unlock_check_relays.iter().all(|r| r.supports_ipv6);
    let mut unlock_reps: Vec<(String, ProxyNode)> = Vec::with_capacity(narrow_unlock_hosts.len());
    if is_force && !unlock_check_relays.is_empty() {
        for host_key in &narrow_unlock_hosts {
            if let Some(node) = pick_rep_for_host(host_key, false, unlock_supports_ipv6) {
                unlock_reps.push((host_key.clone(), node));
            }
        }
    }

    if host_reps.is_empty() && unlock_reps.is_empty() {
        return Ok(RelayAffinityReprobeReport {
            checked_hosts: 0,
            matched_hosts: Vec::new(),
            still_direct_hosts: Vec::new(),
            unlocked_hosts: Vec::new(),
            reloaded: false,
            message: "未找到可复测的已启用代表节点".to_string(),
        });
    }

    let temp_root = state.paths.runtime_dir.join("probe_sandbox");
    std::fs::create_dir_all(&temp_root).map_err(|e| e.to_string())?;

    let direct_outcome = if !host_reps.is_empty() {
        let direct_limit = if is_force {
            candidate_relays.len().max(1)
        } else {
            AFFINITY_PROBE_MAX_RELAYS
        };
        Some(
            probe_hosts_through_candidate_relays_with_limit(
                &mihomo_bin,
                &temp_root,
                &state.job_guard,
                &host_reps,
                &candidate_relays,
                already_tested_map.as_ref(),
                cfg.preaccel.skip_443_native,
                direct_limit,
                &mut cancel_rx,
            )
            .await,
        )
    } else {
        None
    };

    let direct_cancelled = direct_outcome.as_ref().is_some_and(|o| o.cancelled);
    let unlock_outcome = if !direct_cancelled && !unlock_reps.is_empty() {
        Some(
            probe_hosts_through_candidate_relays_with_limit(
                &mihomo_bin,
                &temp_root,
                &state.job_guard,
                &unlock_reps,
                &unlock_check_relays,
                None,
                cfg.preaccel.skip_443_native,
                unlock_check_relays.len().max(1),
                &mut cancel_rx,
            )
            .await,
        )
    } else {
        None
    };

    drop(_isolated_probe_guard);

    if direct_cancelled || unlock_outcome.as_ref().is_some_and(|o| o.cancelled) {
        return Ok(RelayAffinityReprobeReport {
            checked_hosts: 0,
            matched_hosts: Vec::new(),
            still_direct_hosts: Vec::new(),
            unlocked_hosts: Vec::new(),
            reloaded: false,
            message: "已手动取消直连主机亲和中转复测".to_string(),
        });
    }

    let enabled_relay_id_set: HashSet<&str> =
        enabled_relays.iter().map(|r| r.id.as_str()).collect();
    let enabled_relay_host_by_id: HashMap<&str, String> = enabled_relays
        .iter()
        .map(|r| (r.id.as_str(), normalize_relay_host_key(&r.server)))
        .collect();
    let checked_hosts = host_reps.len() + unlock_reps.len();
    let mut matched_hosts: Vec<String> = Vec::new();
    let mut still_direct_hosts: Vec<String> = Vec::new();
    let mut unlocked_hosts: Vec<String> = Vec::new();

    {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        if let Some(ref outcome) = direct_outcome {
            for (host_key, _) in &host_reps {
                let new_matched = outcome
                    .matched_relay_ids_by_host
                    .get(host_key)
                    .cloned()
                    .unwrap_or_default();
                let newly_tested = outcome
                    .tested_hosts_by_host
                    .get(host_key)
                    .cloned()
                    .unwrap_or_default();

                let passed_phys: HashSet<String> = new_matched
                    .iter()
                    .filter_map(|rid| enabled_relay_host_by_id.get(rid.as_str()))
                    .filter(|h| !h.is_empty())
                    .cloned()
                    .collect();
                let (host_has_native_443, host_confirmed_overseas) =
                    inspect_host_443_and_overseas_flags(&all_nodes, host_key);
                if is_force
                    && can_unlock_host_to_global_pool(
                        distinct_enabled_physical_hosts,
                        all_healthy_physical_relays.len(),
                        passed_phys.len(),
                        host_has_native_443,
                        host_confirmed_overseas,
                    )
                {
                    match evaluate_host_affinity_unlock_result(
                        db.unlock_host_affinity_and_clear_direct_verified(host_key),
                        host_key,
                    ) {
                        HostAffinityUnlockDisposition::Unlocked => {
                            unlocked_hosts.push(host_key.clone());
                            continue;
                        }
                        HostAffinityUnlockDisposition::AlreadyClean
                        | HostAffinityUnlockDisposition::FailedSkipWriteback => {
                            continue;
                        }
                    }
                }

                // Strictly preserve `entry_is_cn = 2` as the direct-fallback safety net on partial
                // pass, and merge against the latest SQLite row so temporarily disabled or
                // out-of-window relays still present in `preaccel_relays` are NEVER wiped out.
                let merged = merge_and_upsert_host_relay_affinity(
                    &db,
                    host_key,
                    &new_matched,
                    &newly_tested,
                    &all_known_relay_ids,
                );
                let has_active_affinity = merged
                    .as_ref()
                    .map(|aff| {
                        aff.relay_ids
                            .iter()
                            .any(|rid| enabled_relay_id_set.contains(rid.as_str()))
                    })
                    .unwrap_or_else(|_| !new_matched.is_empty());
                if has_active_affinity {
                    matched_hosts.push(host_key.clone());
                } else {
                    still_direct_hosts.push(host_key.clone());
                }
            }
        }
        if let Some(ref u_outcome) = unlock_outcome {
            for (host_key, _) in &unlock_reps {
                let passed_ids = u_outcome
                    .matched_relay_ids_by_host
                    .get(host_key)
                    .cloned()
                    .unwrap_or_default();
                let passed_phys: HashSet<String> = passed_ids
                    .iter()
                    .filter_map(|rid| enabled_relay_host_by_id.get(rid.as_str()))
                    .filter(|h| !h.is_empty())
                    .cloned()
                    .collect();
                let (host_has_native_443, host_confirmed_overseas) =
                    inspect_host_443_and_overseas_flags(&all_nodes, host_key);
                if can_unlock_host_to_global_pool(
                    distinct_enabled_physical_hosts,
                    all_healthy_physical_relays.len(),
                    passed_phys.len(),
                    host_has_native_443,
                    host_confirmed_overseas,
                ) {
                    if evaluate_host_affinity_unlock_result(
                        db.unlock_host_affinity_and_clear_direct_verified(host_key),
                        host_key,
                    ) == HostAffinityUnlockDisposition::Unlocked
                    {
                        unlocked_hosts.push(host_key.clone());
                    }
                } else if !passed_ids.is_empty() {
                    let tested_hosts: HashSet<String> = u_outcome
                        .tested_hosts_by_host
                        .get(host_key)
                        .map(|list| list.iter().cloned().collect())
                        .unwrap_or_default();
                    let prev = db.get_host_relay_affinity(host_key).ok().flatten();
                    let (updated_ids, updated_tested) = merge_partial_unlock_affinity_for_persist(
                        prev.as_ref(),
                        &passed_ids,
                        &tested_hosts,
                        &enabled_relay_host_by_id,
                        &all_known_relay_ids,
                    );
                    let changed = prev.as_ref().is_none_or(|p| {
                        p.relay_ids != updated_ids || p.tested_relay_hosts != updated_tested
                    });
                    if changed
                        && db
                            .upsert_host_relay_affinity(host_key, &updated_ids, &updated_tested)
                            .is_ok()
                    {
                        matched_hosts.push(host_key.clone());
                    }
                }
            }
        }
    }

    // Synchronously backfill GeoIP `entry_is_cn` (`0`/`1`) for newly unlocked hosts BEFORE hot
    // reload (matching CLI `preaccel.rs`) so true domestic `:443` entries are never transiently
    // wrapped through domestic relays and redundant double hot reloads are avoided.
    let needs_background_entry_geo_fallback = if !unlocked_hosts.is_empty() {
        backfill_unlocked_hosts_entry_geo_before_reload(
            &state.storage,
            &state.paths.runtime_dir,
            &unlocked_hosts,
        )
        .await
    } else {
        false
    };

    let mut reloaded = false;
    if !matched_hosts.is_empty() || !unlocked_hosts.is_empty() {
        let latest_cfg = state.snapshot_config();
        if state.snapshot_runtime().running || state.adapter.has_live_controller().await {
            if let Some(reload_outcome) =
                trigger_reload_if_running_with_options(&app, &state, false, false).await
            {
                reloaded = reload_outcome.applied;
            }
        }
        if needs_background_entry_geo_fallback {
            spawn_refresh_443_entry_geo(&app, false);
        }
        emit_nodes_updated(&app);
        emit_config_updated(&app, &latest_cfg);
        sync_tray_and_window_side_effects(&app, &state, &latest_cfg);
        state.log_app_event(
            "info",
            "国内提速",
            &format!(
                "主机亲和复测完成：检查 {} 个主机，新匹配亲和中转 {} 个，解锁冗余窄亲和回归全局双活 {} 个，保持直连 {} 个{}",
                checked_hosts,
                matched_hosts.len(),
                unlocked_hosts.len(),
                still_direct_hosts.len(),
                if reloaded { "，已平滑热重载生效" } else { "" }
            ),
        );
    } else {
        state.log_app_event(
            "info",
            "国内提速",
            &format!(
                "主机亲和复测完成：检查 {} 个主机，暂未发现可新增亲和或可解锁的主机",
                checked_hosts
            ),
        );
    }

    let message = if !matched_hosts.is_empty() || !unlocked_hosts.is_empty() {
        format!(
            "已复测 {} 个主机：{} 个匹配专属亲和中转，{} 个解锁历史窄亲和回归全局双活{}",
            checked_hosts,
            matched_hosts.len(),
            unlocked_hosts.len(),
            if reloaded { "并平滑热重载生效" } else { "" }
        )
    } else {
        format!(
            "已复测 {} 个主机，现有中转路由保持不变",
            checked_hosts
        )
    };

    Ok(RelayAffinityReprobeReport {
        checked_hosts,
        matched_hosts,
        still_direct_hosts,
        unlocked_hosts,
        reloaded,
        message,
    })
}


#[tauri::command]
pub async fn run_isolated_probes(
    app: AppHandle,
    state: State<'_, AppState>,
    node_ids: Vec<String>,
    probe_ids: Vec<String>,
    max_tier: Option<String>,
    include_keepalive: Option<bool>,
    use_preaccel: Option<bool>,
) -> Result<serde_json::Value, String> {
    let (cancel_tx, mut cancel_rx) = tokio::sync::watch::channel(false);
    if state
        .probe_running
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("已有测速任务正在进行，请先暂停或等待完成".to_string());
    }
    if let Ok(mut guard) = state.probe_cancel_tx.lock() {
        *guard = Some(cancel_tx);
    }
    let _running_guard = ProbeRunningGuard::enter(&app, &state);
    state.cancel_in_flight_account_guard();
    let _isolated_probe_guard = state.isolated_probe_lock.lock().await;

    let cfg = state.snapshot_config();
    let extra_candidates = state.extra_binary_candidates();
    let resolution = resolve_mihomo_binary(&cfg, &state.paths, &extra_candidates, false)
        .map_err(|e| format!("查找代理核心失败：{e}"))?;
    let Some(mihomo_bin) = resolution.path else {
        return Err("未找到 Mihomo 内核文件，无法执行后台测速".to_string());
    };

    let resolved_tier = match max_tier
        .as_deref()
        .map(str::trim)
        .unwrap_or("full")
        .to_ascii_lowercase()
        .as_str()
    {
        "latency" | "fast" | "l0" => FunnelTier::L0Connectivity,
        "unlock" | "clean" | "lite" | "l1" => FunnelTier::L1CleanAndUnlock,
        _ => FunnelTier::L2ThroughputAndKeepalive,
    };
    let keepalive_enabled = include_keepalive.unwrap_or(false);
    let want_preaccel = use_preaccel.unwrap_or(cfg.preaccel.enabled);

    let (
        all_nodes,
        all_groups,
        target_nodes,
        probe_defs,
        preaccel_relays,
        mut existing_affinities,
        all_known_relay_ids,
    ) = {
        let db = state.storage.lock().map_err(|e| e.to_string())?;
        let all_nodes = db.list_nodes().map_err(|e| e.to_string())?;
        let all_groups = db.list_multi_groups().map_err(|e| e.to_string())?;
        let target_nodes: Vec<ProxyNode> = if node_ids.is_empty() {
            all_nodes.iter().filter(|n| n.enabled).cloned().collect()
        } else {
            let id_map: HashMap<&str, &ProxyNode> =
                all_nodes.iter().map(|n| (n.id.as_str(), n)).collect();
            let mut seen_ids: std::collections::HashSet<&str> =
                std::collections::HashSet::with_capacity(node_ids.len());
            node_ids
                .iter()
                .filter(|id| seen_ids.insert(id.as_str()))
                .filter_map(|id| id_map.get(id.as_str()).map(|n| (*n).clone()))
                .collect()
        };
        let all_defs = db.list_probe_definitions().map_err(|e| e.to_string())?;
        let selected_defs: Vec<ProbeDefinition> = if probe_ids.is_empty() {
            all_defs
        } else {
            all_defs
                .into_iter()
                .filter(|d| probe_ids.contains(&d.id))
                .collect()
        };
        let filtered_defs: Vec<ProbeDefinition> = selected_defs
            .into_iter()
            .filter(|d| keepalive_enabled || d.kind != catcloud_core::models::ProbeKind::Keepalive)
            .collect();
        let all_relays = db.list_preaccel_relays(false).unwrap_or_default();
        let all_known_relay_ids: HashSet<String> =
            all_relays.iter().map(|r| r.id.clone()).collect();
        let preaccel_relays: Vec<PreAccelRelay> = if want_preaccel {
            let mut enabled_relays: Vec<PreAccelRelay> = all_relays
                .into_iter()
                .filter(|r| r.enabled && !r.server.trim().is_empty() && r.port > 0)
                .collect();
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
            enabled_relays
        } else {
            Vec::new()
        };
        let existing_affinities: HashMap<String, HostRelayAffinity> = if want_preaccel {
            db.list_host_relay_affinities().unwrap_or_default()
        } else {
            HashMap::new()
        };
        (
            all_nodes,
            all_groups,
            target_nodes,
            filtered_defs,
            preaccel_relays,
            existing_affinities,
            all_known_relay_ids,
        )
    };

    let base_chain_ctx = IsolatedChainContext {
        extra_nodes: all_nodes.clone(),
        extra_groups: all_groups.clone(),
    };

    let used_preaccel = !preaccel_relays.is_empty();
    let preaccel_host_selection = catcloud_core::preaccel::select_physical_host_relays(&preaccel_relays);
    let has_valid_active_relay = has_existing_enabled_active_relay(
        cfg.preaccel.active_relay_id.as_deref(),
        &preaccel_relays,
    );
    let preaccel_lb_active = is_preaccel_pool_lb_effective(
        cfg.preaccel.dispatch_strategy,
        cfg.preaccel.active_relay_id.as_deref(),
        &preaccel_relays,
        preaccel_host_selection.distinct_host_count,
    );
    let effective_probe_dispatch_strategy = if preaccel_lb_active {
        cfg.preaccel.dispatch_strategy
    } else if cfg.preaccel.dispatch_strategy == PreAccelDispatchStrategy::Auto
        && has_valid_active_relay
    {
        PreAccelDispatchStrategy::Fallback
    } else {
        cfg.preaccel.dispatch_strategy
    };
    let preaccel_relay_name = if preaccel_relays.is_empty() {
        None
    } else if preaccel_relays.len() == 1 {
        Some(preaccel_relays[0].name.clone())
    } else if preaccel_lb_active {
        Some(format!(
            "多云均衡池（{} 台物理云 / {} 条中转）",
            preaccel_host_selection.distinct_host_count,
            preaccel_relays.len()
        ))
    } else {
        Some(format!(
            "{}（自动主备共 {} 条）",
            preaccel_relays[0].name,
            preaccel_relays.len()
        ))
    };

    if target_nodes.is_empty() {
        return Err("请先选择至少一个节点后再开始测速".to_string());
    }
    if probe_defs.is_empty() {
        return Err("当前没有可用的测速项目".to_string());
    }

    let latency_probe_ids: HashSet<String> = probe_defs
        .iter()
        .filter(|d| d.kind == catcloud_core::models::ProbeKind::Latency)
        .map(|d| d.id.clone())
        .collect();

    let mut registry = ProbeRegistry::new();
    for def in probe_defs {
        registry.register(def).map_err(|e| e.to_string())?;
    }
    let registry = Arc::new(registry);

    let temp_root = state.paths.runtime_dir.join("probe_sandbox");
    std::fs::create_dir_all(&temp_root).map_err(|e| e.to_string())?;

    let options = Arc::new(FunnelOptions {
        max_tier: resolved_tier,
        sustained_upload_pass2: true,
        ..FunnelOptions::default()
    });

    let total_count = target_nodes.len();
    let mut completed_count: usize = 0;
    let mut cancelled = false;
    let mut snapshots: HashMap<String, ProbeSnapshot> = HashMap::new();
    let mut summary_acc = IsolatedProbeRunAccumulator::default();
    let mut errors: Vec<String> = Vec::new();
    let mut confirmed_direct_hosts: HashSet<String> = HashSet::new();
    let mut auto_direct_hosts: HashSet<String> = HashSet::new();
    let mut confirmed_affinity_hosts: HashMap<String, Vec<String>> = HashMap::new();
    let mut exhausted_affinity_hosts: HashSet<String> = HashSet::new();
    let mut any_new_affinity_matched = false;
    let relay_by_id: HashMap<String, PreAccelRelay> = preaccel_relays
        .iter()
        .map(|r| (r.id.clone(), r.clone()))
        .collect();
    let initial_primary_relay: Option<PreAccelRelay> = preaccel_relays
        .iter()
        .find(|r| !is_relay_degraded_in_pool(r, &preaccel_relays))
        .or_else(|| preaccel_relays.first())
        .cloned();
    let initial_primary_relay_host: Option<String> = initial_primary_relay
        .as_ref()
        .map(|r| normalize_relay_host_key(&r.server))
        .filter(|h| !h.is_empty());
    let all_healthy_physical_relays = select_alternate_physical_host_relays(
        &preaccel_relays,
        &HashSet::new(),
        preaccel_relays.len(),
    );
    let affinity_exclude_hosts: HashSet<String> = if preaccel_lb_active {
        HashSet::new()
    } else {
        initial_primary_relay_host.iter().cloned().collect()
    };
    let alternate_affinity_relays = select_alternate_physical_host_relays(
        &preaccel_relays,
        &affinity_exclude_hosts,
        AFFINITY_PROBE_MAX_RELAYS,
    );
    let can_auto_direct_retry = used_preaccel && !latency_probe_ids.is_empty();
    state.log_app_event(
        "info",
        "后台测速",
        &format!(
            "开始后台测速：目标节点 {} 个，档位 {}，国内提速 {}",
            total_count,
            max_tier.as_deref().unwrap_or("full"),
            if used_preaccel {
                preaccel_relay_name.as_deref().unwrap_or("已开启")
            } else {
                "关闭"
            }
        ),
    );

    const BATCH_SIZE: usize = 12;
    // Bandwidth tests (L2 upload/download) must run strictly serially (concurrency = 1) so
    // sandbox probing never saturates the host's physical uplink and degrades live proxy traffic.
    // Lightweight L0/L1 latency & unlock checks use bounded concurrency = 3.
    let includes_bandwidth = resolved_tier == FunnelTier::L2ThroughputAndKeepalive
        && registry.list().iter().any(|d| {
            matches!(
                d.kind,
                catcloud_core::models::ProbeKind::Upload
                    | catcloud_core::models::ProbeKind::Download
            )
        });
    let effective_concurrency: usize = if includes_bandwidth { 1 } else { 3 };
    let chain_index = ChainResolutionIndex::new(&all_nodes, &all_groups);

    for raw_chunk in target_nodes.chunks(BATCH_SIZE) {
        if *cancel_rx.borrow() {
            cancelled = true;
            break;
        }

        // Pre-bucket nodes whose effective bottom-most domestic `:443` entry host already has an
        // effective enabled affinity relay pool (either persisted in SQLite before this run or
        // discovered in an earlier chunk). For chained landing nodes (`has_effective_chain_dialer()`),
        // bucketing strictly follows the resolved upstream relay entry node and NEVER sets
        // `preaccel_override = Some(true)` on the chained landing node itself; instead the override
        // is applied only to that upstream entry node's copy in the bucket's `IsolatedChainContext`.
        let mut pre_routed_affinity_buckets: Vec<(
            Vec<String>,
            Vec<PreAccelRelay>,
            Vec<ProxyNode>,
            HashSet<String>,
        )> = Vec::new();
        let mut chunk_buf: Vec<ProxyNode> = Vec::with_capacity(raw_chunk.len());
        for n in raw_chunk {
            let effective_entry = chain_index.resolve_effective_domestic_entry_node(n);
            let entry_norm_host = normalize_probe_server_host(&effective_entry.server);
            if used_preaccel
                && !effective_entry.has_effective_chain_dialer()
                && let NodePreAccelTarget::AffinityRelays(aff_relays) =
                    resolve_node_preaccel_target(
                        effective_entry,
                        cfg.preaccel.skip_443_native,
                        &preaccel_relays,
                        Some(&existing_affinities),
                    )
            {
                let key: Vec<String> = aff_relays.iter().map(|r| r.id.clone()).collect();
                if !entry_norm_host.is_empty() {
                    confirmed_affinity_hosts
                        .entry(entry_norm_host)
                        .or_insert_with(|| key.clone());
                }
                let mut probe_node = n.clone();
                let mut override_entry_id: Option<String> = None;
                if !probe_node.has_effective_chain_dialer() {
                    probe_node.entry_direct_verified = false;
                    probe_node.preaccel_override = Some(true);
                } else {
                    override_entry_id = Some(effective_entry.id.clone());
                }
                if let Some(bucket) = pre_routed_affinity_buckets
                    .iter_mut()
                    .find(|(k, _, _, _)| *k == key)
                {
                    bucket.2.push(probe_node);
                    if let Some(eid) = override_entry_id {
                        bucket.3.insert(eid);
                    }
                } else {
                    let relays_owned: Vec<PreAccelRelay> =
                        aff_relays.into_iter().cloned().collect();
                    let mut entry_ids = HashSet::new();
                    if let Some(eid) = override_entry_id {
                        entry_ids.insert(eid);
                    }
                    pre_routed_affinity_buckets.push((key, relays_owned, vec![probe_node], entry_ids));
                }
                continue;
            }
            let mut cloned = n.clone();
            if !cloned.has_effective_chain_dialer()
                && cloned.preaccel_override.is_none()
                && !cloned.entry_direct_verified
                && confirmed_direct_hosts.contains(&entry_norm_host)
            {
                cloned.entry_is_cn = Some(true);
                cloned.entry_direct_verified = true;
            }
            chunk_buf.push(cloned);
        }
        let chunk = chunk_buf.as_slice();

        let mut chunk_final_results: HashMap<
            String,
            (ProbeSnapshot, Vec<catcloud_core::models::ProbeResultRecord>),
        > = HashMap::with_capacity(raw_chunk.len());
        let mut failed_wrapped_auto_ids: HashSet<String> = HashSet::new();
        let mut deferred_wrapped_failures: HashMap<
            String,
            (String, catcloud_core::probe::FunnelRunReport),
        > = HashMap::new();
        let mut fast_skipped_to_direct_names: HashMap<String, String> = HashMap::new();
        let mut chunk_wrapped_l0_ok = false;
        let host_wrapped_fail_counts: Arc<std::sync::Mutex<HashMap<String, usize>>> =
            Arc::new(std::sync::Mutex::new(HashMap::new()));
        let host_wrapped_ok_hosts: Arc<std::sync::Mutex<HashSet<String>>> =
            Arc::new(std::sync::Mutex::new(HashSet::new()));
        let mut chunk_relay_confirmed_alive = false;
        let mut confirmed_wrapped_fail_hosts: HashSet<String> = HashSet::new();

        let chunk_dirty_node_ids: HashSet<String> = {
            let ids: Vec<String> = raw_chunk.iter().map(|n| n.id.clone()).collect();
            state
                .storage
                .lock()
                .ok()
                .and_then(|db| db.get_probe_snapshots_batch(&ids, None).ok())
                .map(|snaps| {
                    snaps
                        .into_iter()
                        .filter(|(_, s)| s.recent_google_dirty_count > 0)
                        .map(|(id, _)| id)
                        .collect()
                })
                .unwrap_or_default()
        };

        if !chunk.is_empty() {
        let chunk_chain_ctx =
            build_direct_synced_chain_context(&base_chain_ctx, &confirmed_direct_hosts);
        let probe_core = match tokio::select! {
            biased;
            _ = cancel_rx.wait_for(|&c| c) => Err("cancelled".to_string()),
            res = IsolatedProbeCore::spawn_with_options_and_preaccel_pool_and_chain(
                &mihomo_bin,
                &temp_root,
                &state.job_guard,
                chunk,
                &[],
                DEFAULT_READY_TIMEOUT,
                &preaccel_relays,
                effective_probe_dispatch_strategy,
                cfg.preaccel.lb_strategy,
                cfg.preaccel.skip_443_native,
                Some(&chunk_chain_ctx),
            ) => {
                res.map_err(|e| e.to_string())
            }
        } {
            Ok(core) => core,
            Err(err) if err == "cancelled" => {
                cancelled = true;
                break;
            }
            Err(err) => {
                errors.push(format!("后台测速核心启动失败：{err}"));
                break;
            }
        };

        let wrapped_node_ids: HashSet<String> = if used_preaccel {
            chunk
                .iter()
                .filter(|n| {
                    !n.has_effective_chain_dialer()
                        && n.should_apply_preaccel(cfg.preaccel.skip_443_native)
                })
                .map(|n| n.id.clone())
                .collect()
        } else {
            HashSet::new()
        };
        let auto_retry_eligible_ids: HashSet<String> = if can_auto_direct_retry {
            chunk
                .iter()
                .filter(|n| is_node_eligible_for_auto_direct_retry(n, cfg.preaccel.skip_443_native))
                .map(|n| n.id.clone())
                .collect()
        } else {
            HashSet::new()
        };

        enum ChunkProbeWorkerMsg {
            Measured(Result<catcloud_core::probe::FunnelRunReport, String>),
            FastSkippedToDirect,
        }

        let sem = Arc::new(tokio::sync::Semaphore::new(effective_concurrency));
        let (tx, mut rx) = tokio::sync::mpsc::channel::<(
            String,
            String,
            String,
            ChunkProbeWorkerMsg,
        )>(chunk.len().max(1));

        let mut spawned = 0usize;
        let mut join_handles = Vec::with_capacity(chunk.len());
        for node in chunk {
            let Some(port) = probe_core.port_for_node(&node.id) else {
                continue;
            };
            spawned += 1;
            let sem_ref = Arc::clone(&sem);
            let reg_ref = Arc::clone(&registry);
            let mut node_opts = (*options).clone();
            if chunk_dirty_node_ids.contains(&node.id) {
                node_opts.google_home_passes = 3;
            }
            let job_ref = Arc::clone(&state.job_guard);
            let mut worker_cancel_rx = cancel_rx.clone();
            let tx_ref = tx.clone();
            let nid = node.id.clone();
            let nname = node.name.clone();
            let norm_host = normalize_probe_server_host(&node.server);
            let auto_retry_eligible = auto_retry_eligible_ids.contains(&node.id);
            let fail_counts_ref = Arc::clone(&host_wrapped_fail_counts);
            let ok_hosts_ref = Arc::clone(&host_wrapped_ok_hosts);

            join_handles.push(tokio::spawn(async move {
                let permit = tokio::select! {
                    biased;
                    _ = worker_cancel_rx.wait_for(|&c| c) => return,
                    p = sem_ref.acquire_owned() => match p {
                        Ok(p) => p,
                        Err(_) => return,
                    }
                };
                if *worker_cancel_rx.borrow() {
                    drop(permit);
                    return;
                }
                if auto_retry_eligible && !norm_host.is_empty() {
                    let host_ok = ok_hosts_ref
                        .lock()
                        .map(|s| s.contains(&norm_host))
                        .unwrap_or(false);
                    let host_fails = fail_counts_ref
                        .lock()
                        .map(|m| *m.get(&norm_host).unwrap_or(&0))
                        .unwrap_or(0);
                    if !host_ok && host_fails >= 2 {
                        drop(permit);
                        let _ = tx_ref
                            .send((nid, nname, norm_host, ChunkProbeWorkerMsg::FastSkippedToDirect))
                            .await;
                        return;
                    }
                }
                let res = tokio::select! {
                    biased;
                    _ = worker_cancel_rx.wait_for(|&c| c) => {
                        drop(permit);
                        return;
                    }
                    r = run_funnel_for_node(&reg_ref, &nid, port, &node_opts, Some(&job_ref), None) => {
                        r.map_err(|e| e.to_string())
                    }
                };
                drop(permit);
                let _ = tx_ref
                    .send((nid, nname, norm_host, ChunkProbeWorkerMsg::Measured(res)))
                    .await;
            }));
        }
        drop(tx);

        let mut batch_received = 0usize;
        while batch_received < spawned {
            let recv_item = tokio::select! {
                biased;
                _ = cancel_rx.wait_for(|&c| c) => {
                    cancelled = true;
                    break;
                }
                item = rx.recv() => item,
            };
            let Some((nid, nname, norm_host, worker_msg)) = recv_item else {
                cancelled |= *cancel_rx.borrow();
                break;
            };
            batch_received += 1;

            let outcome = match worker_msg {
                ChunkProbeWorkerMsg::FastSkippedToDirect => {
                    failed_wrapped_auto_ids.insert(nid.clone());
                    fast_skipped_to_direct_names.insert(nid.clone(), nname.clone());
                    let _ = app.emit(
                        EVENT_PROBE_PROGRESS,
                        serde_json::json!({
                            "node_id": nid,
                            "node_name": nname,
                            "completed": completed_count,
                            "total": total_count,
                            "cancelled": false,
                            "done": false,
                            "snapshot": null,
                            "error": "同入口经提速超时，转直连对照复测中…"
                        }),
                    );
                    continue;
                }
                ChunkProbeWorkerMsg::Measured(res) => res,
            };

            match outcome {
                Ok(report) => {
                    let l0_ok = if !latency_probe_ids.is_empty() {
                        report
                            .records
                            .iter()
                            .any(|r| latency_probe_ids.contains(&r.probe_id) && r.ok)
                    } else {
                        report.snapshot.ok
                            && report
                                .snapshot
                                .latency_ms
                                .is_some_and(|v| v.is_finite() && v > 0.0)
                    };
                    if wrapped_node_ids.contains(&nid) {
                        if l0_ok {
                            chunk_wrapped_l0_ok = true;
                            if !norm_host.is_empty() {
                                if let Ok(mut ok_set) = host_wrapped_ok_hosts.lock() {
                                    ok_set.insert(norm_host.clone());
                                }
                            }
                        } else if auto_retry_eligible_ids.contains(&nid) {
                            if !norm_host.is_empty() {
                                if let Ok(mut counts) = host_wrapped_fail_counts.lock() {
                                    *counts.entry(norm_host.clone()).or_insert(0) += 1;
                                }
                            }
                            failed_wrapped_auto_ids.insert(nid.clone());
                            // Defer persisting the transient wrapped-timeout failure until direct
                            // contrast re-probe finishes so users do not see false full-red timeouts
                            // for direct-optimized entries.
                            deferred_wrapped_failures.insert(nid.clone(), (nname.clone(), report));
                            let _ = app.emit(
                                EVENT_PROBE_PROGRESS,
                                serde_json::json!({
                                    "node_id": nid,
                                    "node_name": nname,
                                    "completed": completed_count,
                                    "total": total_count,
                                    "cancelled": false,
                                    "done": false,
                                    "snapshot": null,
                                    "error": "经提速超时，即将自动直连复测…"
                                }),
                            );
                            continue;
                        }
                    }
                    completed_count += 1;
                    chunk_final_results
                        .insert(nid.clone(), (report.snapshot.clone(), report.records.clone()));
                    // Persist new probe records then read back the merged full snapshot from SQLite
                    // so fast latency checks never wipe previously measured upload/download/unlock data.
                    let snap = if let Ok(mut db) = state.storage.lock() {
                        if !report.records.is_empty() {
                            let _ = db.insert_probe_results_batch(&report.records);
                        }
                        db.get_probe_snapshot(&nid, None)
                            .ok()
                            .flatten()
                            .unwrap_or(report.snapshot)
                    } else {
                        report.snapshot
                    };
                    update_node_health_pool_after_isolated_probe(
                        &state,
                        &nid,
                        &report.records,
                        &latency_probe_ids,
                        &snap,
                    );
                    snapshots.insert(nid.clone(), snap.clone());
                    let _ = app.emit(
                        EVENT_PROBE_PROGRESS,
                        serde_json::json!({
                            "node_id": nid,
                            "node_name": nname,
                            "completed": completed_count,
                            "total": total_count,
                            "cancelled": false,
                            "done": false,
                            "snapshot": snap,
                            "error": null
                        }),
                    );
                }
                Err(err) => {
                    completed_count += 1;
                    errors.push(format!("{nname}: {err}"));
                    let _ = app.emit(
                        EVENT_PROBE_PROGRESS,
                        serde_json::json!({
                            "node_id": nid,
                            "node_name": nname,
                            "completed": completed_count,
                            "total": total_count,
                            "cancelled": false,
                            "done": false,
                            "snapshot": null,
                            "error": err
                        }),
                    );
                }
            }

            if *cancel_rx.borrow() {
                cancelled = true;
                break;
            }
        }

        if cancelled {
            for h in &join_handles {
                h.abort();
            }
            let _ = tokio::time::timeout(Duration::from_millis(150), async {
                for h in join_handles {
                    let _ = h.await;
                }
            })
            .await;
        } else {
            for h in join_handles {
                let _ = h.await;
            }
        }
        // Verify end-to-end relay forwarding BEFORE shutting down `probe_core` whenever every
        // wrapped node in this chunk failed L0, so dead/auth-broken relays never falsely persist
        // `entry_is_cn = 2` on nearby overseas nodes.
        chunk_relay_confirmed_alive = if !cancelled
            && can_auto_direct_retry
            && !failed_wrapped_auto_ids.is_empty()
        {
            if chunk_wrapped_l0_ok {
                true
            } else {
                tokio::select! {
                    biased;
                    _ = cancel_rx.wait_for(|&c| c) => {
                        cancelled = true;
                        false
                    }
                    alive = probe_core
                        .probe_relay_e2e_alive(preaccel_relays.len(), Duration::from_secs(2)) => alive,
                }
            }
        } else {
            false
        };
        // Guard against transient single-node jitter locking a normal overseas host into
        // `entry_is_cn = 2`: confirm each failed host either failed across >=2 wrapped nodes in
        // this chunk OR failed an extra cross-window 2s wrapped 204 re-check while `probe_core`
        // is still alive, and NEVER mark any host that succeeded wrapped in this batch.
        if !cancelled && chunk_relay_confirmed_alive && !failed_wrapped_auto_ids.is_empty() {
            let ok_hosts_snapshot: HashSet<String> = host_wrapped_ok_hosts
                .lock()
                .map(|g| g.clone())
                .unwrap_or_default();
            let fail_counts_snapshot: HashMap<String, usize> = host_wrapped_fail_counts
                .lock()
                .map(|g| g.clone())
                .unwrap_or_default();
            let mut single_node_host_recheck: HashMap<String, u16> = HashMap::new();
            for node in chunk {
                if !failed_wrapped_auto_ids.contains(&node.id) {
                    continue;
                }
                let norm = normalize_probe_server_host(&node.server);
                if norm.is_empty() || ok_hosts_snapshot.contains(&norm) {
                    continue;
                }
                if fail_counts_snapshot.get(&norm).copied().unwrap_or(0) >= 2 {
                    confirmed_wrapped_fail_hosts.insert(norm);
                } else if !single_node_host_recheck.contains_key(&norm)
                    && let Some(port) = probe_core.port_for_node(&node.id)
                {
                    single_node_host_recheck.insert(norm, port);
                }
            }
            for (norm_host, port) in single_node_host_recheck {
                if *cancel_rx.borrow() {
                    cancelled = true;
                    break;
                }
                let still_failed = match catcloud_core::probe::build_isolated_http_client(
                    port,
                    Duration::from_secs(2),
                ) {
                    Ok(client) => tokio::select! {
                        biased;
                        _ = cancel_rx.wait_for(|&c| c) => {
                            cancelled = true;
                            false
                        }
                        resp = client.get("https://cp.cloudflare.com/generate_204").send() => {
                            !matches!(resp, Ok(r) if r.status().as_u16() == 204)
                        }
                    },
                    Err(_) => false,
                };
                if cancelled {
                    break;
                }
                if still_failed {
                    confirmed_wrapped_fail_hosts.insert(norm_host);
                }
            }
        }
        let _ = probe_core.shutdown().await;
        }

        // Per-host alternate physical-relay affinity probe BEFORE direct contrast fallback:
        // when the default primary relay is verified alive yet `confirmed_wrapped_fail_hosts`
        // failed through it, test up to 4 other healthy physical-host relays (1 rep node per host,
        // <=12/batch, <=3s L0 timeout). Only exact relay IDs that pass live L0 are recorded in
        // `host_relay_affinity`; `entry_is_cn = 2` is NEVER wiped.
        let mut chunk_false_positive_hosts: HashSet<String> = HashSet::new();
        if !cancelled
            && chunk_relay_confirmed_alive
            && !confirmed_wrapped_fail_hosts.is_empty()
            && !alternate_affinity_relays.is_empty()
        {
            let mut host_reps: Vec<(String, ProxyNode)> = Vec::new();
            let mut seen_rep_hosts: HashSet<String> = HashSet::new();
            for node in chunk {
                if !failed_wrapped_auto_ids.contains(&node.id) {
                    continue;
                }
                let norm = normalize_probe_server_host(&node.server);
                if norm.is_empty()
                    || !confirmed_wrapped_fail_hosts.contains(&norm)
                    || confirmed_affinity_hosts.contains_key(&norm)
                    || exhausted_affinity_hosts.contains(&norm)
                {
                    continue;
                }
                if seen_rep_hosts.insert(norm.clone()) {
                    host_reps.push((norm, node.clone()));
                }
            }

            if !host_reps.is_empty() {
                let mut aff_outcome = probe_hosts_through_candidate_relays(
                    &mihomo_bin,
                    &temp_root,
                    &state.job_guard,
                    &host_reps,
                    &alternate_affinity_relays,
                    None,
                    cfg.preaccel.skip_443_native,
                    &mut cancel_rx,
                )
                .await;
                if aff_outcome.cancelled {
                    cancelled = true;
                } else {
                    // Same-window reverse re-check for hosts NOT already verified direct-only
                    // (`entry_is_cn == 2`): prevents a momentary target jitter from locking a
                    // normal overseas host onto a single backup relay.
                    // - Fallback mode: re-check the active healthy primary relay.
                    // - Multi-cloud LB mode: require ALL enabled healthy physical-cloud primary
                    //   relays to pass so legitimate single-cloud affinity (reachable on Cloud A
                    //   only, blocked on Cloud B) is NEVER falsely invalidated.
                    let direct_verified_rep_hosts: HashSet<String> = host_reps
                        .iter()
                        .filter(|(_, n)| n.entry_direct_verified)
                        .map(|(hk, _)| hk.clone())
                        .collect();
                    let recheck_reps: Vec<(String, ProxyNode)> = host_reps
                        .iter()
                        .filter(|(hk, n)| {
                            !n.entry_direct_verified
                                && aff_outcome
                                    .matched_relay_ids_by_host
                                    .get(hk)
                                    .is_some_and(|v| !v.is_empty())
                        })
                        .cloned()
                        .collect();
                    let reverse_check_relays: Vec<PreAccelRelay> = if preaccel_lb_active {
                        all_healthy_physical_relays.clone()
                    } else {
                        initial_primary_relay.iter().cloned().collect()
                    };
                    if !recheck_reps.is_empty() && !reverse_check_relays.is_empty() {
                        let rev_outcome = probe_hosts_through_candidate_relays(
                            &mihomo_bin,
                            &temp_root,
                            &state.job_guard,
                            &recheck_reps,
                            &reverse_check_relays,
                            None,
                            cfg.preaccel.skip_443_native,
                            &mut cancel_rx,
                        )
                        .await;
                        if rev_outcome.cancelled {
                            cancelled = true;
                        } else {
                            let required_pass_count = reverse_check_relays.len();
                            let primary_passed: HashSet<String> = rev_outcome
                                .matched_relay_ids_by_host
                                .into_iter()
                                .filter(|(_, ids)| ids.len() >= required_pass_count)
                                .map(|(hk, _)| hk)
                                .collect();
                            let cleared = filter_affinity_false_positives_after_primary_recheck(
                                &mut aff_outcome.matched_relay_ids_by_host,
                                &primary_passed,
                                &direct_verified_rep_hosts,
                            );
                            for hk in cleared {
                                confirmed_wrapped_fail_hosts.remove(&hk);
                                if let Ok(mut ok_guard) = host_wrapped_ok_hosts.lock() {
                                    ok_guard.insert(hk.clone());
                                }
                                chunk_false_positive_hosts.insert(hk);
                            }
                        }
                    }
                    if !cancelled {
                    let mut newly_matched_count = 0usize;
                    if let Ok(db) = state.storage.lock() {
                        for (host_key, _) in &host_reps {
                            if chunk_false_positive_hosts.contains(host_key) {
                                continue;
                            }
                            let mut all_tested_hosts: Vec<String> = Vec::new();
                            if let Some(ref primary_hk) = initial_primary_relay_host {
                                all_tested_hosts.push(primary_hk.clone());
                            }
                            if let Some(tested_alt) =
                                aff_outcome.tested_hosts_by_host.get(host_key)
                            {
                                for hk in tested_alt {
                                    if !hk.is_empty() && !all_tested_hosts.contains(hk) {
                                        all_tested_hosts.push(hk.clone());
                                    }
                                }
                            }
                            let reachable_ids = aff_outcome
                                .matched_relay_ids_by_host
                                .get(host_key)
                                .cloned()
                                .unwrap_or_default();
                            // Persist affinity result by merging with existing DB row (preserving
                            // still-present disabled or out-of-window relays and unioning tested
                            // relay hosts); NEVER wipe `entry_is_cn = 2`.
                            if let Ok(merged_aff) = merge_and_upsert_host_relay_affinity(
                                &db,
                                host_key,
                                &reachable_ids,
                                &all_tested_hosts,
                                &all_known_relay_ids,
                            ) {
                                existing_affinities.insert(host_key.clone(), merged_aff);
                            }
                            if !reachable_ids.is_empty() {
                                confirmed_affinity_hosts
                                    .insert(host_key.clone(), reachable_ids);
                                any_new_affinity_matched = true;
                                newly_matched_count += 1;
                            } else {
                                exhausted_affinity_hosts.insert(host_key.clone());
                            }
                        }
                    }
                    if newly_matched_count > 0 {
                        state.log_app_event(
                            "info",
                            "国内提速",
                            &format!(
                                "多中转亲和探测发现 {} 个入口主机可通过其他物理主机中转可达，已自动绑定专属亲和中转",
                                newly_matched_count
                            ),
                        );
                    }
                    }
                }
            }
        }

        // Measure pre-routed affinity nodes, newly affinity-matched nodes, AND transient-jitter
        // false-positive hosts (re-probed via the healthy primary/global pool) while removing all
        // of them from `failed_wrapped_auto_ids` so NONE can fall through to bare-direct contrast
        // and get misclassified as `entry_is_cn = 2`.
        if !cancelled {
            let mut affinity_measure_buckets = pre_routed_affinity_buckets;
            for node in chunk {
                if node.has_effective_chain_dialer() || !failed_wrapped_auto_ids.contains(&node.id) {
                    continue;
                }
                let norm = normalize_probe_server_host(&node.server);
                if norm.is_empty() {
                    continue;
                }
                if chunk_false_positive_hosts.contains(&norm) && !preaccel_relays.is_empty() {
                    failed_wrapped_auto_ids.remove(&node.id);
                    let key: Vec<String> = preaccel_relays.iter().map(|r| r.id.clone()).collect();
                    let mut probe_node = node.clone();
                    probe_node.entry_direct_verified = false;
                    probe_node.preaccel_override = Some(true);
                    if let Some(bucket) = affinity_measure_buckets
                        .iter_mut()
                        .find(|(k, _, _, _)| *k == key)
                    {
                        bucket.2.push(probe_node);
                    } else {
                        affinity_measure_buckets.push((
                            key,
                            preaccel_relays.clone(),
                            vec![probe_node],
                            HashSet::new(),
                        ));
                    }
                    continue;
                }
                if !confirmed_affinity_hosts.contains_key(&norm) {
                    continue;
                }
                let aff_relays: Vec<PreAccelRelay> = {
                    let resolved = resolve_effective_affinity_relays(
                        node,
                        &preaccel_relays,
                        Some(&existing_affinities),
                    );
                    if !resolved.is_empty() {
                        resolved.into_iter().cloned().collect()
                    } else {
                        confirmed_affinity_hosts
                            .get(&norm)
                            .map(|ids| {
                                ids.iter()
                                    .filter_map(|id| relay_by_id.get(id).cloned())
                                    .collect()
                            })
                            .unwrap_or_default()
                    }
                };
                if !aff_relays.is_empty() {
                    failed_wrapped_auto_ids.remove(&node.id);
                    let key: Vec<String> = aff_relays.iter().map(|r| r.id.clone()).collect();
                    let mut probe_node = node.clone();
                    probe_node.entry_direct_verified = false;
                    probe_node.preaccel_override = Some(true);
                    if let Some(bucket) = affinity_measure_buckets
                        .iter_mut()
                        .find(|(k, _, _, _)| *k == key)
                    {
                        bucket.2.push(probe_node);
                    } else {
                        affinity_measure_buckets.push((
                            key,
                            aff_relays,
                            vec![probe_node],
                            HashSet::new(),
                        ));
                    }
                }
            }

            for (bucket_relay_ids, bucket_relays, aff_nodes, override_entry_ids) in
                affinity_measure_buckets
            {
                if *cancel_rx.borrow() {
                    cancelled = true;
                    break;
                }
                if bucket_relays.is_empty() || aff_nodes.is_empty() {
                    continue;
                }
                let bucket_chain_ctx =
                    build_affinity_bucket_chain_context(&base_chain_ctx, &override_entry_ids);
                let aff_core_res = tokio::select! {
                    biased;
                    _ = cancel_rx.wait_for(|&c| c) => Err("cancelled".to_string()),
                    res = IsolatedProbeCore::spawn_with_options_and_preaccel_pool_and_chain(
                        &mihomo_bin,
                        &temp_root,
                        &state.job_guard,
                        &aff_nodes,
                        &[],
                        DEFAULT_READY_TIMEOUT,
                        &bucket_relays,
                        PreAccelDispatchStrategy::Fallback,
                        cfg.preaccel.lb_strategy,
                        cfg.preaccel.skip_443_native,
                        Some(&bucket_chain_ctx),
                    ) => res.map_err(|e| e.to_string()),
                };
                match aff_core_res {
                    Ok(aff_core) => {
                        let a_sem = Arc::new(tokio::sync::Semaphore::new(effective_concurrency));
                        let (a_tx, mut a_rx) = tokio::sync::mpsc::channel::<(
                            String,
                            String,
                            Result<catcloud_core::probe::FunnelRunReport, String>,
                        )>(aff_nodes.len().max(1));
                        let mut a_spawned = 0usize;
                        let mut a_handles = Vec::with_capacity(aff_nodes.len());
                        for node in &aff_nodes {
                            let Some(port) = aff_core.port_for_node(&node.id) else {
                                continue;
                            };
                            a_spawned += 1;
                            let sem_ref = Arc::clone(&a_sem);
                            let reg_ref = Arc::clone(&registry);
                            let mut node_opts = (*options).clone();
                            if chunk_dirty_node_ids.contains(&node.id) {
                                node_opts.google_home_passes = 3;
                            }
                            let job_ref = Arc::clone(&state.job_guard);
                            let mut worker_cancel_rx = cancel_rx.clone();
                            let tx_ref = a_tx.clone();
                            let nid = node.id.clone();
                            let nname = node.name.clone();
                            a_handles.push(tokio::spawn(async move {
                                let permit = tokio::select! {
                                    biased;
                                    _ = worker_cancel_rx.wait_for(|&c| c) => return,
                                    p = sem_ref.acquire_owned() => match p {
                                        Ok(p) => p,
                                        Err(_) => return,
                                    }
                                };
                                if *worker_cancel_rx.borrow() {
                                    drop(permit);
                                    return;
                                }
                                let res = tokio::select! {
                                    biased;
                                    _ = worker_cancel_rx.wait_for(|&c| c) => {
                                        drop(permit);
                                        return;
                                    }
                                    r = run_funnel_for_node(&reg_ref, &nid, port, &node_opts, Some(&job_ref), None) => {
                                        r.map_err(|e| e.to_string())
                                    }
                                };
                                drop(permit);
                                let _ = tx_ref.send((nid, nname, res)).await;
                            }));
                        }
                        drop(a_tx);

                        let mut a_received = 0usize;
                        while a_received < a_spawned {
                            let item = tokio::select! {
                                biased;
                                _ = cancel_rx.wait_for(|&c| c) => {
                                    cancelled = true;
                                    break;
                                }
                                it = a_rx.recv() => it,
                            };
                            let Some((nid, nname, outcome)) = item else {
                                cancelled |= *cancel_rx.borrow();
                                break;
                            };
                            a_received += 1;
                            match outcome {
                                Ok(report) => {
                                    deferred_wrapped_failures.remove(&nid);
                                    fast_skipped_to_direct_names.remove(&nid);
                                    completed_count += 1;
                                    chunk_final_results.insert(
                                        nid.clone(),
                                        (report.snapshot.clone(), report.records.clone()),
                                    );
                                    let snap = if let Ok(mut db) = state.storage.lock() {
                                        if !report.records.is_empty() {
                                            let _ = db.insert_probe_results_batch(&report.records);
                                        }
                                        db.get_probe_snapshot(&nid, None)
                                            .ok()
                                            .flatten()
                                            .unwrap_or(report.snapshot)
                                    } else {
                                        report.snapshot
                                    };
                                    update_node_health_pool_after_isolated_probe(
                                        &state,
                                        &nid,
                                        &report.records,
                                        &latency_probe_ids,
                                        &snap,
                                    );
                                    snapshots.insert(nid.clone(), snap.clone());
                                    let _ = app.emit(
                                        EVENT_PROBE_PROGRESS,
                                        serde_json::json!({
                                            "node_id": nid,
                                            "node_name": nname,
                                            "completed": completed_count,
                                            "total": total_count,
                                            "cancelled": false,
                                            "done": false,
                                            "snapshot": snap,
                                            "error": null
                                        }),
                                    );
                                }
                                Err(err) => {
                                    deferred_wrapped_failures.remove(&nid);
                                    fast_skipped_to_direct_names.remove(&nid);
                                    completed_count += 1;
                                    errors.push(format!("{nname}: {err}"));
                                    let _ = app.emit(
                                        EVENT_PROBE_PROGRESS,
                                        serde_json::json!({
                                            "node_id": nid,
                                            "node_name": nname,
                                            "completed": completed_count,
                                            "total": total_count,
                                            "cancelled": false,
                                            "done": false,
                                            "snapshot": null,
                                            "error": err
                                        }),
                                    );
                                }
                            }
                            if *cancel_rx.borrow() {
                                cancelled = true;
                                break;
                            }
                        }
                        if cancelled {
                            for h in &a_handles {
                                h.abort();
                            }
                            let _ = tokio::time::timeout(Duration::from_millis(150), async {
                                for h in a_handles {
                                    let _ = h.await;
                                }
                            })
                            .await;
                        } else {
                            for h in a_handles {
                                let _ = h.await;
                            }
                        }
                        let _ = aff_core.shutdown().await;
                        if cancelled {
                            break;
                        }
                    }
                    Err(err) if err == "cancelled" => {
                        cancelled = true;
                        break;
                    }
                    Err(err) => {
                        tracing::debug!(
                            relay_ids = ?bucket_relay_ids,
                            "affinity relay batch probe skipped: {err}"
                        );
                        for node in &aff_nodes {
                            if !deferred_wrapped_failures.contains_key(&node.id)
                                && !fast_skipped_to_direct_names.contains_key(&node.id)
                            {
                                completed_count += 1;
                                let msg = format!("亲和中转测速核心启动失败：{err}");
                                errors.push(format!("{}: {msg}", node.name));
                                let _ = app.emit(
                                    EVENT_PROBE_PROGRESS,
                                    serde_json::json!({
                                        "node_id": node.id,
                                        "node_name": node.name,
                                        "completed": completed_count,
                                        "total": total_count,
                                        "cancelled": false,
                                        "done": false,
                                        "snapshot": null,
                                        "error": msg
                                    }),
                                );
                            }
                        }
                    }
                }
            }
        }

        // Auto-direct fallback contrast re-probe for domestic/optimized non-443 entries that
        // time out when wrapped through domestic cloud relays (relay-on-relay rejection):
        // only enabled when latency probes are selected; re-probes L0-failed auto-wrapped nodes
        // without preaccel, replaces their failed results when direct succeeds, and only persists
        // `entry_is_cn = 2` when the relay itself passed E2E forwarding verification in this chunk
        // AND direct latency <= AUTO_DIRECT_ENTRY_MAX_LATENCY_MS (2500ms).
        if !cancelled && can_auto_direct_retry && !failed_wrapped_auto_ids.is_empty() {
            let direct_retry_nodes: Vec<ProxyNode> = chunk
                .iter()
                .filter(|n| !n.has_effective_chain_dialer() && failed_wrapped_auto_ids.contains(&n.id))
                .cloned()
                .collect();
            if !direct_retry_nodes.is_empty() {
                let direct_core_res = tokio::select! {
                    biased;
                    _ = cancel_rx.wait_for(|&c| c) => Err("cancelled".to_string()),
                    res = IsolatedProbeCore::spawn_with_options_and_preaccel_pool(
                        &mihomo_bin,
                        &temp_root,
                        &state.job_guard,
                        &direct_retry_nodes,
                        &[],
                        DEFAULT_READY_TIMEOUT,
                        &[],
                        effective_probe_dispatch_strategy,
                        cfg.preaccel.lb_strategy,
                        cfg.preaccel.skip_443_native,
                    ) => res.map_err(|e| e.to_string())
                };
                match direct_core_res {
                    Ok(direct_core) => {
                        let d_sem = Arc::new(tokio::sync::Semaphore::new(effective_concurrency));
                        let (d_tx, mut d_rx) = tokio::sync::mpsc::channel::<(
                            String,
                            String,
                            String,
                            Result<catcloud_core::probe::FunnelRunReport, String>,
                        )>(direct_retry_nodes.len().max(1));
                        let mut d_spawned = 0usize;
                        let mut d_handles = Vec::with_capacity(direct_retry_nodes.len());
                        for node in &direct_retry_nodes {
                            let Some(port) = direct_core.port_for_node(&node.id) else {
                                continue;
                            };
                            d_spawned += 1;
                            let sem_ref = Arc::clone(&d_sem);
                            let reg_ref = Arc::clone(&registry);
                            let mut node_opts = (*options).clone();
                            if chunk_dirty_node_ids.contains(&node.id) {
                                node_opts.google_home_passes = 3;
                            }
                            let job_ref = Arc::clone(&state.job_guard);
                            let mut worker_cancel_rx = cancel_rx.clone();
                            let tx_ref = d_tx.clone();
                            let nid = node.id.clone();
                            let nname = node.name.clone();
                            let nserver = node.server.clone();
                            d_handles.push(tokio::spawn(async move {
                                let permit = tokio::select! {
                                    biased;
                                    _ = worker_cancel_rx.wait_for(|&c| c) => return,
                                    p = sem_ref.acquire_owned() => match p {
                                        Ok(p) => p,
                                        Err(_) => return,
                                    }
                                };
                                if *worker_cancel_rx.borrow() {
                                    drop(permit);
                                    return;
                                }
                                let res = tokio::select! {
                                    biased;
                                    _ = worker_cancel_rx.wait_for(|&c| c) => {
                                        drop(permit);
                                        return;
                                    }
                                    r = run_funnel_for_node(&reg_ref, &nid, port, &node_opts, Some(&job_ref), None) => {
                                        r.map_err(|e| e.to_string())
                                    }
                                };
                                drop(permit);
                                let _ = tx_ref.send((nid, nname, nserver, res)).await;
                            }));
                        }
                        drop(d_tx);

                        let mut d_received = 0usize;
                        let mut candidate_direct_persist: Vec<(String, Option<f64>)> = Vec::new();
                        while d_received < d_spawned {
                            let item = tokio::select! {
                                biased;
                                _ = cancel_rx.wait_for(|&c| c) => {
                                    cancelled = true;
                                    break;
                                }
                                it = d_rx.recv() => it,
                            };
                            let Some((nid, nname, nserver, outcome)) = item else {
                                cancelled |= *cancel_rx.borrow();
                                break;
                            };
                            d_received += 1;
                            match outcome {
                                Ok(report) => {
                                    let direct_l0_ok = if !latency_probe_ids.is_empty() {
                                        report
                                            .records
                                            .iter()
                                            .any(|r| latency_probe_ids.contains(&r.probe_id) && r.ok)
                                    } else {
                                        report.snapshot.ok
                                            && report
                                                .snapshot
                                                .latency_ms
                                                .is_some_and(|v| v.is_finite() && v > 0.0)
                                    };
                                    let was_fast_skipped =
                                        fast_skipped_to_direct_names.remove(&nid).is_some();
                                    if direct_l0_ok || was_fast_skipped {
                                        let was_deferred =
                                            deferred_wrapped_failures.remove(&nid).is_some();
                                        if was_deferred || was_fast_skipped {
                                            completed_count += 1;
                                        }
                                        let direct_latency_ms = report.snapshot.latency_ms;
                                        chunk_final_results.insert(
                                            nid.clone(),
                                            (report.snapshot.clone(), report.records.clone()),
                                        );
                                        let snap = if let Ok(mut db) = state.storage.lock() {
                                            if !report.records.is_empty() {
                                                let _ =
                                                    db.insert_probe_results_batch(&report.records);
                                            }
                                            db.get_probe_snapshot(&nid, None)
                                                .ok()
                                                .flatten()
                                                .unwrap_or(report.snapshot)
                                        } else {
                                            report.snapshot
                                        };
                                        update_node_health_pool_after_isolated_probe(
                                            &state,
                                            &nid,
                                            &report.records,
                                            &latency_probe_ids,
                                            &snap,
                                        );
                                        snapshots.insert(nid.clone(), snap.clone());
                                        let _ = app.emit(
                                            EVENT_PROBE_PROGRESS,
                                            serde_json::json!({
                                                "node_id": nid,
                                                "node_name": nname,
                                                "completed": completed_count,
                                                "total": total_count,
                                                "cancelled": false,
                                                "done": false,
                                                "snapshot": snap,
                                                "error": null
                                            }),
                                        );
                                        if direct_l0_ok {
                                            candidate_direct_persist
                                                .push((nserver, direct_latency_ms));
                                        }
                                    }
                                }
                                Err(err) => {
                                    if fast_skipped_to_direct_names.remove(&nid).is_some() {
                                        completed_count += 1;
                                        errors.push(format!("{nname}: {err}"));
                                        let _ = app.emit(
                                            EVENT_PROBE_PROGRESS,
                                            serde_json::json!({
                                                "node_id": nid,
                                                "node_name": nname,
                                                "completed": completed_count,
                                                "total": total_count,
                                                "cancelled": false,
                                                "done": false,
                                                "snapshot": null,
                                                "error": err
                                            }),
                                        );
                                    }
                                }
                            }
                            if *cancel_rx.borrow() {
                                cancelled = true;
                                break;
                            }
                        }
                        if cancelled {
                            for h in &d_handles {
                                h.abort();
                            }
                            let _ = tokio::time::timeout(Duration::from_millis(150), async {
                                for h in d_handles {
                                    let _ = h.await;
                                }
                            })
                            .await;
                        } else {
                            for h in d_handles {
                                let _ = h.await;
                            }
                        }
                        let _ = direct_core.shutdown().await;

                        if !cancelled {
                            let ok_hosts_final: HashSet<String> = host_wrapped_ok_hosts
                                .lock()
                                .map(|g| g.clone())
                                .unwrap_or_default();
                            for (srv, lat) in candidate_direct_persist {
                                let norm = normalize_probe_server_host(&srv);
                                let host_confirmed_incompatible = !norm.is_empty()
                                    && !ok_hosts_final.contains(&norm)
                                    && confirmed_wrapped_fail_hosts.contains(&norm);
                                if host_confirmed_incompatible
                                    && should_persist_auto_direct_entry(
                                        chunk_relay_confirmed_alive,
                                        true,
                                        lat,
                                    )
                                {
                                    confirmed_direct_hosts.insert(norm);
                                    auto_direct_hosts.insert(srv);
                                }
                            }
                        }
                    }
                    Err(err) if err == "cancelled" => {
                        cancelled = true;
                    }
                    Err(err) => {
                        tracing::debug!("direct fallback contrast probe skipped: {err}");
                    }
                }
            }
        }

        // Flush any deferred wrapped-timeout failures or unresolved fast-skipped nodes ONLY when
        // the batch was NOT cancelled, so cancellation never poisons SQLite with premature wrapped
        // timeouts and every non-cancelled node is counted and reported to the UI exactly once.
        if !cancelled {
            for (nid, (nname, report)) in deferred_wrapped_failures.drain() {
                completed_count += 1;
                chunk_final_results
                    .insert(nid.clone(), (report.snapshot.clone(), report.records.clone()));
                let snap = if let Ok(mut db) = state.storage.lock() {
                    if !report.records.is_empty() {
                        let _ = db.insert_probe_results_batch(&report.records);
                    }
                    db.get_probe_snapshot(&nid, None)
                        .ok()
                        .flatten()
                        .unwrap_or(report.snapshot)
                } else {
                    report.snapshot
                };
                update_node_health_pool_after_isolated_probe(
                    &state,
                    &nid,
                    &report.records,
                    &latency_probe_ids,
                    &snap,
                );
                snapshots.insert(nid.clone(), snap.clone());
                let _ = app.emit(
                    EVENT_PROBE_PROGRESS,
                    serde_json::json!({
                        "node_id": nid,
                        "node_name": nname,
                        "completed": completed_count,
                        "total": total_count,
                        "cancelled": false,
                        "done": false,
                        "snapshot": snap,
                        "error": null
                    }),
                );
            }
            for (nid, nname) in fast_skipped_to_direct_names.drain() {
                completed_count += 1;
                let msg = "同入口挂中转已超时且直连复测未能启动".to_string();
                errors.push(format!("{nname}: {msg}"));
                let _ = app.emit(
                    EVENT_PROBE_PROGRESS,
                    serde_json::json!({
                        "node_id": nid,
                        "node_name": nname,
                        "completed": completed_count,
                        "total": total_count,
                        "cancelled": false,
                        "done": false,
                        "snapshot": null,
                        "error": msg
                    }),
                );
            }
        }

        // Record each node's final outcome for this chunk exactly once into `summary_acc`.
        for (snap, recs) in chunk_final_results.values() {
            summary_acc.record_node(snap, Some(recs.as_slice()), &latency_probe_ids);
        }

        if cancelled {
            break;
        }
    }

    // All ephemeral probe cores have been shut down; release `isolated_probe_lock` early so
    // background account-guard / watchdog checks are not blocked while post-probe reloads run.
    drop(_isolated_probe_guard);

    let mut marked_direct_rows = 0usize;
    if !auto_direct_hosts.is_empty() {
        let host_list: Vec<String> = auto_direct_hosts.into_iter().collect();
        marked_direct_rows = state
            .storage
            .lock()
            .ok()
            .map(|db| {
                let rows = db
                    .mark_nodes_entry_direct_by_server(&host_list)
                    .unwrap_or(0);
                // When the relay pool had only a single physical host (so alternate-relay probe
                // did not run), still record the failed primary relay physical host in
                // `host_relay_affinity.tested_relay_hosts` so future newly-added physical hosts
                // are immediately detected as eligible for affinity re-probing.
                if alternate_affinity_relays.is_empty()
                    && let Some(ref primary_hk) = initial_primary_relay_host
                {
                    let tested = [primary_hk.clone()];
                    for srv in &host_list {
                        let norm = normalize_affinity_host_key(srv);
                        if !norm.is_empty() && !confirmed_affinity_hosts.contains_key(&norm) {
                            let _ = merge_and_upsert_host_relay_affinity(
                                &db,
                                &norm,
                                &[],
                                &tested,
                                &all_known_relay_ids,
                            );
                        }
                    }
                }
                rows
            })
            .unwrap_or(0);
        if marked_direct_rows > 0 {
            state.log_app_event(
                "info",
                "国内提速",
                &format!(
                    "测速直连对照复测识别出 {} 个国内/低延迟直连入口主机（共更新 {} 个节点），已自动标记直连免中转",
                    host_list.len(),
                    marked_direct_rows
                ),
            );
        }
    }
    if any_new_affinity_matched || marked_direct_rows > 0 {
        emit_nodes_updated(&app);
        if state.snapshot_runtime().running || state.adapter.has_live_controller().await {
            let _ = trigger_reload_if_running_with_options(&app, &state, false, false).await;
        }
    }

    let summary = summary_acc.finish(total_count, completed_count, errors.len());
    let ok_count = snapshots.values().filter(|s| s.ok).count();

    let _ = app.emit(
        EVENT_PROBE_PROGRESS,
        serde_json::json!({
            "node_id": null,
            "node_name": null,
            "completed": completed_count,
            "total": total_count,
            "cancelled": cancelled,
            "done": true,
            "snapshot": null,
            "error": null,
            "ok_count": ok_count,
            "latency_ok_count": summary.latency_ok_count,
            "bandwidth_ok_count": summary.bandwidth_ok_count,
            "keepalive_ok_count": summary.keepalive_ok_count,
            "failed_count": summary.failed_count,
            "exec_error_count": summary.exec_error_count,
            "untested_count": summary.untested_count
        }),
    );

    // Bound historical `probe_results` growth and reclaim SQLite page cache in the background
    // after `done: true` is emitted so UI completion state is never delayed by old DB pruning.
    if completed_count > 0 {
        let storage_for_prune = Arc::clone(&state.storage);
        tauri::async_runtime::spawn(async move {
            let _ = tokio::task::spawn_blocking(move || {
                if let Ok(db) = storage_for_prune.lock() {
                    if let Err(err) = db.prune_old_probe_results(20) {
                        tracing::debug!("post-probe prune_old_probe_results skipped: {err}");
                    }
                    db.compact_memory();
                }
            })
            .await;
        });
    }

    // Keep sandbox probing strictly non-disruptive to live proxy traffic:
    // ONLY initialize a group's active node when the core is NOT running or the group has no
    // valid active node yet. Never silently switch away from the user's live active node just
    // because a sandbox benchmark finished.
    let latest_cfg = state.snapshot_config();
    if !snapshots.is_empty() && latest_cfg.route_mode == RouteTargetMode::Group {
        let core_running = state.snapshot_runtime().running;
        let compiled_group_ids = if core_running {
            let existing = state.snapshot_compiled_group_ids();
            if existing.is_some() {
                existing
            } else {
                refresh_node_proxy_name_map(&state);
                state.snapshot_compiled_group_ids()
            }
        } else {
            None
        };
        let topology = core_running.then(|| state.routing_snapshot().1);
        let target_group_ids: Vec<String> = state
            .storage
            .lock()
            .ok()
            .and_then(|db| {
                let groups = db.list_multi_groups().ok()?;
                let nodes = db.list_node_summaries().ok()?;
                let candidates = if let Some(topology) = topology.as_deref() {
                    select_reconcilable_active_group_ids_with_topology(
                        &latest_cfg, &groups, compiled_group_ids.as_ref(), Some(topology),
                    )
                } else {
                    select_reconcilable_active_group_ids(&latest_cfg, &groups, compiled_group_ids.as_ref())
                };
                let filtered: Vec<String> = candidates
                    .into_iter()
                    .filter(|gid| {
                        if !core_running {
                            return true;
                        }
                        groups
                            .iter()
                            .find(|g| &g.id == gid)
                            .and_then(|g| {
                                crate::commands::resolve_valid_group_active_node_summary(g, &nodes)
                            })
                            .is_none()
                    })
                    .collect();
                Some(filtered)
            })
            .unwrap_or_default();

        for gid in target_group_ids {
            let _ =
                reconcile_group_best_node_internal(&app, &state, &gid, core_running, core_running)
                    .await;
        }
    }

    let latest_cfg = state.snapshot_config();
    sync_tray_and_window_side_effects(&app, &state, &latest_cfg);

    let status_text = if cancelled { "已手动取消" } else { "已完成" };
    let summary_level = if summary.exec_error_count == 0 {
        "info"
    } else {
        "warning"
    };
    state.log_app_event(
        summary_level,
        "后台测速",
        &format!(
            "后台测速{status_text}：完成 {completed_count}/{total_count}，延迟可达 {}，双向带宽通过 {}，60秒保活通过 {}，未通过 {}，执行异常 {}，未测 {}",
            summary.latency_ok_count,
            summary.bandwidth_ok_count,
            summary.keepalive_ok_count,
            summary.failed_count,
            summary.exec_error_count,
            summary.untested_count,
        ),
    );

    Ok(serde_json::json!({
        "probed_count": snapshots.len(),
        "total_count": total_count,
        "cancelled": cancelled,
        "ok_count": ok_count,
        "latency_ok_count": summary.latency_ok_count,
        "bandwidth_ok_count": summary.bandwidth_ok_count,
        "keepalive_ok_count": summary.keepalive_ok_count,
        "failed_count": summary.failed_count,
        "exec_error_count": summary.exec_error_count,
        "untested_count": summary.untested_count,
        "snapshots": snapshots,
        "errors": errors,
        "core_available": true,
        "used_preaccel": used_preaccel,
        "preaccel_relay_name": preaccel_relay_name
    }))
}


#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(in crate::commands) struct IsolatedProbeBatchSummary {
    pub(in crate::commands) latency_ok_count: usize,
    pub(in crate::commands) bandwidth_ok_count: usize,
    pub(in crate::commands) keepalive_ok_count: usize,
    pub(in crate::commands) failed_count: usize,
    pub(in crate::commands) exec_error_count: usize,
    pub(in crate::commands) untested_count: usize,
}


/// Keep the runtime `node_health_pool` strictly isolated from sandbox probe failures while still
/// preventing stale cached watchdog entries from masking fresh manual probe outcomes:
/// - Latency ran and passed -> clear stale failure/cooldown penalties via `reset_node_health`
///   WITHOUT fabricating a background watchdog `FullHealthy` entry.
/// - Latency ran and failed -> clear any stale cached green health latency via `reset_node_health`
///   WITHOUT injecting a live watchdog `Failed` cooldown (cooldowns belong exclusively to the live
///   service watchdog so sandbox probing never pollutes active routing or floods the table with
///   confusing `Cooldown Xs` timers).
/// - No Latency probe ran (e.g. unlock-only or bandwidth-only run) -> leave existing health pool
///   untouched so healthy nodes are never wiped.
pub(in crate::commands) fn update_node_health_pool_after_isolated_probe(
    state: &AppState,
    node_id: &str,
    records: &[catcloud_core::models::ProbeResultRecord],
    latency_probe_ids: &HashSet<String>,
    _merged_snap: &ProbeSnapshot,
) {
    if latency_probe_ids.is_empty() {
        return;
    }
    let has_latency_record = records
        .iter()
        .any(|r| latency_probe_ids.contains(&r.probe_id));
    if !has_latency_record {
        return;
    }
    state.reset_node_health(node_id);
}


#[derive(Debug, Default)]
struct IsolatedProbeRunAccumulator {
    latency_ok_count: usize,
    bandwidth_ok_count: usize,
    keepalive_ok_count: usize,
    failed_count: usize,
}

impl IsolatedProbeRunAccumulator {
    fn record_node(
        &mut self,
        snap: &ProbeSnapshot,
        node_recs: Option<&[catcloud_core::models::ProbeResultRecord]>,
        latency_probe_ids: &HashSet<String>,
    ) {
        let latency_ok = if !latency_probe_ids.is_empty() {
            node_recs.is_some_and(|recs| {
                recs.iter()
                    .any(|r| latency_probe_ids.contains(&r.probe_id) && r.ok)
            })
        } else {
            snap.ok && snap.latency_ms.is_some_and(|v| v.is_finite() && v > 0.0)
        };
        if latency_ok {
            self.latency_ok_count += 1;
        }
        let up_ok = match node_recs {
            Some(recs)
                if recs
                    .iter()
                    .any(|r| r.up_mbps.is_some() || r.probe_id == "builtin_upload") =>
            {
                recs.iter()
                    .any(|r| r.ok && r.up_mbps.is_some_and(|v| v.is_finite() && v > 0.0))
            }
            _ => snap.up_mbps.is_some_and(|v| v.is_finite() && v > 0.0),
        };
        let down_ok = match node_recs {
            Some(recs)
                if recs
                    .iter()
                    .any(|r| r.down_mbps.is_some() || r.probe_id == "builtin_download") =>
            {
                recs.iter()
                    .any(|r| r.ok && r.down_mbps.is_some_and(|v| v.is_finite() && v > 0.0))
            }
            _ => snap.down_mbps.is_some_and(|v| v.is_finite() && v > 0.0),
        };
        if up_ok && down_ok {
            self.bandwidth_ok_count += 1;
        }
        if snap.keepalive_60s_ok == Some(true) {
            self.keepalive_ok_count += 1;
        }
        if !snap.ok && !latency_ok {
            self.failed_count += 1;
        }
    }

    fn finish(
        self,
        total_count: usize,
        completed_count: usize,
        exec_error_count: usize,
    ) -> IsolatedProbeBatchSummary {
        IsolatedProbeBatchSummary {
            latency_ok_count: self.latency_ok_count,
            bandwidth_ok_count: self.bandwidth_ok_count,
            keepalive_ok_count: self.keepalive_ok_count,
            failed_count: self.failed_count,
            exec_error_count,
            untested_count: total_count.saturating_sub(completed_count),
        }
    }
}

/// Split isolated batch probe results into distinct, non-conflated metrics:
/// latency reachability, bidirectional bandwidth pass, 60s keepalive pass, failed probes,
/// execution errors, and untested nodes.
#[cfg_attr(not(test), allow(dead_code))]
pub(in crate::commands) fn summarize_isolated_probe_run(
    total_count: usize,
    completed_count: usize,
    run_snapshots: &HashMap<String, ProbeSnapshot>,
    run_records_by_node: &HashMap<String, Vec<catcloud_core::models::ProbeResultRecord>>,
    latency_probe_ids: &HashSet<String>,
    exec_error_count: usize,
) -> IsolatedProbeBatchSummary {
    let mut acc = IsolatedProbeRunAccumulator::default();
    for (node_id, snap) in run_snapshots {
        acc.record_node(
            snap,
            run_records_by_node.get(node_id).map(Vec::as_slice),
            latency_probe_ids,
        );
    }
    acc.finish(total_count, completed_count, exec_error_count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use catcloud_core::models::ChainDialerTarget;

    fn make_probe_node(id: &str, server: &str) -> ProxyNode {
        ProxyNode {
            id: id.to_string(),
            sub_id: "sub-1".to_string(),
            name: id.to_string(),
            protocol: "anytls".to_string(),
            server: server.to_string(),
            port: 8443,
            enabled: true,
            preaccel_eligible: true,
            ..Default::default()
        }
    }

    #[test]
    fn chained_node_is_excluded_from_auto_direct_retry_and_direct_hosts_filter() {
        let normal = make_probe_node("n-direct", "198.51.100.10");
        assert!(is_node_eligible_for_auto_direct_retry(&normal, true));

        let mut chained = make_probe_node("n-chain", "203.0.113.20");
        chained.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: "n-direct".to_string(),
        });
        assert!(!is_node_eligible_for_auto_direct_retry(&chained, true));
        assert!(!is_node_eligible_for_auto_direct_retry(&chained, false));

        let filtered = filter_non_chain_direct_hosts(
            &[
                "198.51.100.10".to_string(),
                "203.0.113.20".to_string(),
            ],
            &[normal, chained],
        );
        assert_eq!(filtered, vec!["198.51.100.10".to_string()]);
    }

    #[test]
    fn resolve_effective_domestic_entry_node_walks_node_and_group_chains_and_scopes_bucket_ctx() {
        let mut hk_entry = make_probe_node("hk-entry", "198.51.100.1");
        hk_entry.entry_direct_verified = true;
        let hk_backup = make_probe_node("hk-backup", "198.51.100.2");

        let mut jp_mid = make_probe_node("jp-mid", "198.51.100.3");
        jp_mid.chain_dialer = Some(ChainDialerTarget::Group {
            group_id: "g-hk".to_string(),
        });

        let mut tw_landing = make_probe_node("tw-landing", "198.51.100.4");
        tw_landing.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: "jp-mid".to_string(),
        });

        let mut dangling = make_probe_node("us-dangling", "198.51.100.5");
        dangling.chain_dialer = Some(ChainDialerTarget::Node {
            node_id: "missing-relay".to_string(),
        });

        let hk_group = MultiGroup {
            id: "g-hk".to_string(),
            name: "香港前置组".to_string(),
            member_node_ids: vec!["hk-backup".to_string(), "hk-entry".to_string()],
            active_node_id: Some("hk-entry".to_string()),
            ..Default::default()
        };

        let all_nodes = vec![
            hk_entry.clone(),
            hk_backup.clone(),
            jp_mid.clone(),
            tw_landing.clone(),
            dangling.clone(),
        ];
        let all_groups = vec![hk_group];

        // 0-hop returns itself.
        assert_eq!(
            resolve_effective_domestic_entry_node(&hk_entry, &all_nodes, &all_groups).id,
            "hk-entry"
        );
        // 1-hop Group respects active_node_id.
        assert_eq!(
            resolve_effective_domestic_entry_node(&jp_mid, &all_nodes, &all_groups).id,
            "hk-entry"
        );
        // 2-hop Node -> Group resolves all the way to bottom-most domestic entry node.
        let resolved_2hop =
            resolve_effective_domestic_entry_node(&tw_landing, &all_nodes, &all_groups);
        assert_eq!(resolved_2hop.id, "hk-entry");
        assert!(resolved_2hop.chain_dialer.is_none());

        // Missing target stops safely without looping.
        let resolved_dangling =
            resolve_effective_domestic_entry_node(&dangling, &all_nodes, &all_groups);
        assert_eq!(resolved_dangling.id, "us-dangling");
        assert!(resolved_dangling.chain_dialer.is_some());

        // Bucket chain context applies affinity override strictly to `hk-entry` copy, never to
        // chained `tw-landing` or unrelated `hk-backup`.
        let base_ctx = IsolatedChainContext {
            extra_nodes: all_nodes,
            extra_groups: all_groups,
        };
        let mut override_ids = HashSet::new();
        override_ids.insert("hk-entry".to_string());
        override_ids.insert("tw-landing".to_string()); // defensively ignored because chained
        let bucket_ctx = build_affinity_bucket_chain_context(&base_ctx, &override_ids);

        let hk_copy = bucket_ctx
            .extra_nodes
            .iter()
            .find(|n| n.id == "hk-entry")
            .unwrap();
        assert_eq!(hk_copy.preaccel_override, Some(true));
        assert!(!hk_copy.entry_direct_verified);

        let tw_copy = bucket_ctx
            .extra_nodes
            .iter()
            .find(|n| n.id == "tw-landing")
            .unwrap();
        assert_eq!(tw_copy.preaccel_override, None);

        let backup_copy = bucket_ctx
            .extra_nodes
            .iter()
            .find(|n| n.id == "hk-backup")
            .unwrap();
        assert_eq!(backup_copy.preaccel_override, None);
    }

    #[test]
    fn legacy_raw_dialer_proxy_node_resolves_entry_and_is_excluded_from_direct_retry_and_hosts() {
        let mut hk_entry = make_probe_node("hk-entry", "198.51.100.1");
        hk_entry.name = "HK-Entry".to_string();
        hk_entry.entry_direct_verified = true;

        let mut direct_marked = make_probe_node("sg-direct", "198.51.100.2");
        direct_marked.name = "SG-Direct".to_string();
        direct_marked.raw_config = serde_json::json!({
            "name": "SG-Direct",
            "dialer-proxy": "DIRECT"
        });

        let mut jp_legacy_group = make_probe_node("jp-legacy-mid", "203.0.113.10");
        jp_legacy_group.name = "JP-Legacy-Mid".to_string();
        jp_legacy_group.raw_config = serde_json::json!({
            "name": "JP-Legacy-Mid",
            "dialer-proxy": "香港前置组"
        });

        let mut tw_legacy_2hop = make_probe_node("tw-legacy-land", "203.0.113.20");
        tw_legacy_2hop.name = "TW-Legacy-Land".to_string();
        tw_legacy_2hop.raw_config = serde_json::json!({
            "name": "TW-Legacy-Land",
            "dialer_proxy": "JP-Legacy-Mid"
        });

        let mut dangling_legacy = make_probe_node("us-legacy-dangling", "203.0.113.30");
        dangling_legacy.name = "US-Legacy-Dangling".to_string();
        dangling_legacy.raw_config = serde_json::json!({
            "name": "US-Legacy-Dangling",
            "dialer-proxy": "Missing-Upstream"
        });

        let hk_group = MultiGroup {
            id: "g-hk".to_string(),
            name: "香港前置组".to_string(),
            member_node_ids: vec!["hk-entry".to_string()],
            active_node_id: Some("hk-entry".to_string()),
            ..Default::default()
        };

        // 1. Legacy dialer-proxy / dialer_proxy nodes are excluded from auto-direct retry;
        //    explicit `DIRECT` remains eligible.
        assert!(is_node_eligible_for_auto_direct_retry(&direct_marked, true));
        assert!(!is_node_eligible_for_auto_direct_retry(&jp_legacy_group, true));
        assert!(!is_node_eligible_for_auto_direct_retry(&tw_legacy_2hop, false));
        assert!(!is_node_eligible_for_auto_direct_retry(&dangling_legacy, true));

        let all_nodes = vec![
            hk_entry.clone(),
            direct_marked.clone(),
            jp_legacy_group.clone(),
            tw_legacy_2hop.clone(),
            dangling_legacy.clone(),
        ];
        let all_groups = vec![hk_group];

        // 2. Direct-hosts filter excludes hosts backed solely by legacy chained nodes.
        let filtered = filter_non_chain_direct_hosts(
            &[
                "198.51.100.1".to_string(),
                "198.51.100.2".to_string(),
                "203.0.113.10".to_string(),
                "203.0.113.20".to_string(),
                "203.0.113.30".to_string(),
            ],
            &all_nodes,
        );
        assert_eq!(
            filtered,
            vec!["198.51.100.1".to_string(), "198.51.100.2".to_string()]
        );

        // 3. Entry resolution walks legacy group and 2-hop legacy chains down to `hk-entry`,
        //    and fails closed on unresolved legacy targets.
        let resolved_1hop =
            resolve_effective_domestic_entry_node(&jp_legacy_group, &all_nodes, &all_groups);
        assert_eq!(resolved_1hop.id, "hk-entry");
        assert!(!resolved_1hop.has_effective_chain_dialer());

        let resolved_2hop =
            resolve_effective_domestic_entry_node(&tw_legacy_2hop, &all_nodes, &all_groups);
        assert_eq!(resolved_2hop.id, "hk-entry");
        assert!(!resolved_2hop.has_effective_chain_dialer());

        let resolved_dangling =
            resolve_effective_domestic_entry_node(&dangling_legacy, &all_nodes, &all_groups);
        assert_eq!(resolved_dangling.id, "us-legacy-dangling");
        assert!(resolved_dangling.has_effective_chain_dialer());

        // 4. Bucket & direct-synced chain contexts NEVER mutate legacy chained nodes.
        let base_ctx = IsolatedChainContext {
            extra_nodes: all_nodes,
            extra_groups: all_groups,
        };
        let override_ids: HashSet<String> = ["hk-entry", "tw-legacy-land"]
            .into_iter()
            .map(str::to_string)
            .collect();
        let bucket_ctx = build_affinity_bucket_chain_context(&base_ctx, &override_ids);
        let hk_copy = bucket_ctx
            .extra_nodes
            .iter()
            .find(|n| n.id == "hk-entry")
            .unwrap();
        assert_eq!(hk_copy.preaccel_override, Some(true));
        assert!(!hk_copy.entry_direct_verified);
        let tw_copy = bucket_ctx
            .extra_nodes
            .iter()
            .find(|n| n.id == "tw-legacy-land")
            .unwrap();
        assert_eq!(tw_copy.preaccel_override, None);

        let direct_hosts: HashSet<String> = ["198.51.100.2", "203.0.113.20"]
            .into_iter()
            .map(str::to_string)
            .collect();
        let synced_ctx = build_direct_synced_chain_context(&base_ctx, &direct_hosts);
        let sg_synced = synced_ctx
            .extra_nodes
            .iter()
            .find(|n| n.id == "sg-direct")
            .unwrap();
        assert!(sg_synced.entry_direct_verified);
        let tw_synced = synced_ctx
            .extra_nodes
            .iter()
            .find(|n| n.id == "tw-legacy-land")
            .unwrap();
        assert!(!tw_synced.entry_direct_verified);
    }
}

