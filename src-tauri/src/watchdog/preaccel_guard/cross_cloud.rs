use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use catcloud_core::models::{AppConfig, PreAccelRelay, ProxyNode, is_ipv6_only_node};
use catcloud_core::preaccel::generator::{
    PREACCEL_AFFINITY_GROUP_PREFIX, PREACCEL_FALLBACK_GROUP, PREACCEL_LB_GROUP,
    PREACCEL_SELECT_GROUP, cmp_healthy_relays, is_relay_throughput_degraded,
};
use reqwest::Client;
use tokio::time::{Instant as Deadline, timeout_at};

use super::old_sessions::FrozenGlobal;
use crate::commands::{self, AppState};
use crate::watchdog::chain_probe::{
    PathObservation, ProbePath, compare_paths, compare_paths_detailed_with_preempt,
    live_control_failed,
};

use super::super::WATCHDOG_PROBE_PRIMARY_URL;
use super::{
    ControllerProxyGroupInfo, MAX_RELAYS_PROBED_PER_TICK, PREACCEL_GUARD_STORM_MIN_INTERVAL,
    PreAccelGuardSnapshot, PreAccelGuardState, PreAccelGuardTickOutcome, RelayDialAlert,
    build_compiled_relay_lookup, collect_relay_endpoints_with_dns, compare_backup_relay_samples,
    fetch_controller_proxy_group, is_control_proxy_entry, normalize_relay_endpoint,
    probe_relay_domestic_delay_ms, reference, relay_live_delay_tier,
};

pub(super) const BUDGET: Duration = Duration::from_millis(6500);
const ROUTE_RECHECK_RESERVE: Duration = Duration::from_millis(250);

#[derive(Clone, Copy)]
pub(super) struct Controller<'a> {
    pub client: &'a Client,
    pub host: &'a str,
    pub port: u16,
    pub secret: &'a str,
}

impl Controller<'_> {
    pub(super) async fn get(self, name: &str) -> Option<ControllerProxyGroupInfo> {
        fetch_controller_proxy_group(self.client, self.host, self.port, self.secret, name).await
    }

    pub(super) async fn uses_global(self, name: &str) -> bool {
        self.get(name)
            .await
            .and_then(|info| info.dialer_proxy)
            .as_deref()
            == Some(PREACCEL_SELECT_GROUP)
    }

    pub(super) async fn confirms_selection(self, target: &str) -> bool {
        self.get(PREACCEL_SELECT_GROUP)
            .await
            .and_then(|info| info.now)
            .as_deref()
            == Some(target)
    }

    pub(super) async fn confirms_route(self, target: &str, fallback_raw: Option<&str>) -> bool {
        if !self.confirms_selection(target).await {
            return false;
        }
        if target != PREACCEL_FALLBACK_GROUP {
            return true;
        }
        let observed = self
            .get(PREACCEL_FALLBACK_GROUP)
            .await
            .and_then(|info| info.now);
        fallback_matches(fallback_raw, observed.as_deref())
    }

    async fn confirms_reference(self, reference: &reference::Reference) -> bool {
        if !self.uses_global(&reference.compiled).await {
            return false;
        }
        for (group, expected) in &reference.group_selections {
            if self.get(group).await.and_then(|info| info.now).as_ref() != Some(expected) {
                return false;
            }
        }
        true
    }
}

#[derive(Clone, Copy)]
pub(super) struct Candidate<'a> {
    pub name: &'a str,
    pub relay: &'a PreAccelRelay,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct VerifiedBackup {
    pub name: String,
    pub overseas_rtt_ms: u64,
    pub also_failed: Vec<String>,
}

enum Comparison {
    ControlHealthy,
    Verified(VerifiedBackup),
}

enum VerifyOutcome {
    Busy,
    NotCloudFault,
    Decided(Comparison),
}

enum ForcedEvidence {
    RetryPending,
    NotCloudFault,
    Ready {
        selected: String,
        fallback: Option<String>,
        current: String,
        reference: reference::Reference,
        comparison: Comparison,
        frozen: FrozenGlobal,
        stale_at: Option<Instant>,
        from_stale_hint: bool,
        sampled_identities: HashMap<
            String,
            (String, catcloud_core::storage::PreAccelRelayDialIdentity),
        >,
    },
}

pub(super) fn should_enter(force_cross_cloud: bool, ordinary_due: bool) -> bool {
    force_cross_cloud || ordinary_due
}

fn retry_due(last_start: Option<&(String, Instant)>, current: &str, now: Instant) -> bool {
    last_start.is_none_or(|(relay, last)| {
        relay != current
            || now.saturating_duration_since(*last) >= PREACCEL_GUARD_STORM_MIN_INTERVAL
    })
}

pub(super) fn backup_allowed(state: &PreAccelGuardState, candidate: &str, now: Instant) -> bool {
    !state.is_relay_e2e_blackholed(candidate, now)
        && (state.is_cooldown_elapsed(now)
            || state.last_switch_was_restore
            || state.last_departed_relay.as_deref() != Some(candidate))
}

fn adjudicate(control: &PathObservation, alternatives: &[PathObservation]) -> Option<Comparison> {
    if !control.verified_route {
        return None;
    }
    if control.both_ok == Some(true) {
        return Some(Comparison::ControlHealthy);
    }
    if control.both_ok != Some(false) {
        return None;
    }
    let backup = alternatives.iter().find(|path| {
        path.verified_route && path.both_ok == Some(true) && path.delay_ms.is_some()
    })?;
    let also_failed = alternatives
        .iter()
        .filter(|path| path.verified_route && path.both_ok == Some(false))
        .map(|path| path.key.clone())
        .collect();
    Some(Comparison::Verified(VerifiedBackup {
        name: backup.key.clone(),
        overseas_rtt_ms: backup.delay_ms?,
        also_failed,
    }))
}

fn comparison_deadline(deadline: Deadline, now: Deadline) -> Option<Deadline> {
    let sample_by = deadline.checked_sub(ROUTE_RECHECK_RESERVE)?;
    (sample_by > now).then_some(sample_by)
}

fn comparison_paths(
    reference: &ProxyNode,
    control: Candidate<'_>,
    backups: &[Candidate<'_>],
) -> Vec<ProbePath> {
    let mut endpoints = HashSet::from([relay_endpoint(control.relay)]);
    let mut paths = vec![control];
    paths.extend(
        backups
            .iter()
            .copied()
            .filter(|alternative| {
                alternative.relay.id != control.relay.id
                    && (alternative.relay.supports_ipv6 || !is_ipv6_only_node(reference))
                    && endpoints.insert(relay_endpoint(alternative.relay))
            })
            .take(MAX_RELAYS_PROBED_PER_TICK - 1),
    );
    paths
        .into_iter()
        .map(|candidate| ProbePath {
            key: candidate.name.to_owned(),
            cloud: Some(candidate.relay.clone()),
            front: None,
            landing: reference.clone(),
        })
        .collect()
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum OrdinaryVerifyOutcome {
    /// Lock busy, routing changed mid-flight, or controller state drifted; do not advance
    /// routine E2E cooldown.
    Busy,
    /// Isolated verification ran (or budget elapsed / no backup exists) without proving a
    /// single-cloud blackhole; advance routine E2E cooldown to prevent 45s probe loops.
    Inconclusive,
    /// Control relay passed live quick check or isolated A/B verification.
    ControlHealthy,
    /// Confirmed single-cloud E2E blackhole with at least one verified healthy backup relay.
    Verified {
        backup: VerifiedBackup,
        reference_node_name: String,
        reference_entry_key: Option<String>,
    },
}

pub(super) fn should_skip_ordinary_quick_shortcut_with_suspect(
    active_endpoint_hit: bool,
    has_pending_storms: bool,
    active_throughput_degraded: bool,
    suspect_e2e_due: bool,
) -> bool {
    active_endpoint_hit || has_pending_storms || active_throughput_degraded || suspect_e2e_due
}

#[cfg(test)]
pub(super) fn should_skip_ordinary_quick_shortcut(
    active_endpoint_hit: bool,
    has_pending_storms: bool,
    active_throughput_degraded: bool,
) -> bool {
    should_skip_ordinary_quick_shortcut_with_suspect(
        active_endpoint_hit,
        has_pending_storms,
        active_throughput_degraded,
        false,
    )
}

pub(super) fn should_preempt_pool_maintenance_for_ordinary_verify(
    active_endpoint_hit: bool,
    has_pending_storms: bool,
) -> bool {
    active_endpoint_hit || has_pending_storms
}

#[allow(clippy::too_many_arguments)]
async fn verify(
    st: &AppState,
    guard: &mut PreAccelGuardState,
    reference: &ProxyNode,
    control: Candidate<'_>,
    backups: &[Candidate<'_>],
    deadline: Deadline,
    preempt_pool_maintenance: bool,
    require_backup: bool,
) -> VerifyOutcome {
    if require_backup && backups.is_empty() {
        return VerifyOutcome::NotCloudFault;
    }
    let Some(sample_by) = comparison_deadline(deadline, Deadline::now()) else {
        return VerifyOutcome::Busy;
    };
    if !retry_due(
        guard.last_cross_cloud_start.as_ref(),
        control.name,
        Instant::now(),
    ) || busy(st)
    {
        return VerifyOutcome::Busy;
    }
    let (_, topology) = st.routing_snapshot();
    if !topology.matches_probe_relay(control.name, control.relay) {
        return VerifyOutcome::NotCloudFault;
    }
    let backups: Vec<_> = backups
        .iter()
        .copied()
        .filter(|cloud| topology.matches_probe_relay(cloud.name, cloud.relay))
        .collect();
    if require_backup && backups.is_empty() {
        return VerifyOutcome::NotCloudFault;
    }
    let paths = comparison_paths(reference, control, &backups);
    if paths.is_empty() || (require_backup && paths.len() < 2) {
        return VerifyOutcome::NotCloudFault;
    }
    let (samples, lock_busy) =
        compare_paths_detailed_with_preempt(st, paths, sample_by, preempt_pool_maintenance).await;
    if lock_busy {
        return VerifyOutcome::Busy;
    }
    guard.last_cross_cloud_start = Some((control.name.to_owned(), Instant::now()));
    let Some((control, alternatives)) = samples.split_first() else {
        return VerifyOutcome::NotCloudFault;
    };
    match adjudicate(control, alternatives) {
        Some(comparison) => VerifyOutcome::Decided(comparison),
        None => VerifyOutcome::NotCloudFault,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn verify_ordinary(
    st: &AppState,
    cfg: &AppConfig,
    controller: Controller<'_>,
    guard: &mut PreAccelGuardState,
    selected: &str,
    fallback_active: Option<&str>,
    control: Candidate<'_>,
    backups: &[Candidate<'_>],
    active_endpoint_hit: bool,
    has_pending_storms: bool,
    active_throughput_degraded: bool,
    suspect_e2e_due: bool,
) -> OrdinaryVerifyOutcome {
    if backups.is_empty() {
        return OrdinaryVerifyOutcome::Inconclusive;
    }
    let deadline = Deadline::now() + BUDGET;
    let preempt_pool_maintenance = should_preempt_pool_maintenance_for_ordinary_verify(
        active_endpoint_hit,
        has_pending_storms,
    );
    timeout_at(deadline, async {
        let Some(reference) = reference::select(st, cfg, control.relay.supports_ipv6, false, None)
        else {
            return OrdinaryVerifyOutcome::Inconclusive;
        };
        if !controller.confirms_reference(&reference).await {
            return OrdinaryVerifyOutcome::Inconclusive;
        }
        // Skip the single-source 550ms shortcut whenever a live relay endpoint alert, session
        // storm, persisted throughput-degraded state, or `account_guard` widespread L1 timeout
        // suspect escalation is active on the current relay so a half-dead relay passing a quick
        // 204 cannot evade A/B verification for 6 minutes.
        if !should_skip_ordinary_quick_shortcut_with_suspect(
            active_endpoint_hit,
            has_pending_storms,
            active_throughput_degraded,
            suspect_e2e_due,
        ) && timeout_at(
            Deadline::now() + Duration::from_millis(650),
            probe_relay_domestic_delay_ms(
                controller.client,
                controller.host,
                controller.port,
                controller.secret,
                &reference.compiled,
                WATCHDOG_PROBE_PRIMARY_URL,
                550,
            ),
        )
        .await
        .ok()
        .flatten()
        .is_some()
        {
            return OrdinaryVerifyOutcome::ControlHealthy;
        }
        let comparison = match verify(
            st,
            guard,
            &reference.node,
            control,
            backups,
            deadline,
            preempt_pool_maintenance,
            true,
        )
        .await
        {
            VerifyOutcome::Busy => return OrdinaryVerifyOutcome::Busy,
            VerifyOutcome::NotCloudFault => return OrdinaryVerifyOutcome::Inconclusive,
            VerifyOutcome::Decided(comparison) => comparison,
        };
        if !controller.confirms_selection(selected).await
            || !controller.confirms_reference(&reference).await
        {
            return OrdinaryVerifyOutcome::Busy;
        }
        if selected == PREACCEL_FALLBACK_GROUP
            && (fallback_active.is_none()
                || controller
                    .get(PREACCEL_FALLBACK_GROUP)
                    .await
                    .and_then(|info| info.now)
                    .as_deref()
                    != fallback_active)
        {
            return OrdinaryVerifyOutcome::Busy;
        }
        match comparison {
            Comparison::ControlHealthy => OrdinaryVerifyOutcome::ControlHealthy,
            Comparison::Verified(backup) => OrdinaryVerifyOutcome::Verified {
                backup,
                reference_entry_key: reference
                    .is_active_route_entry
                    .then(|| commands::preaccel_exit_entry_host_key(&reference.node))
                    .flatten(),
                reference_node_name: reference.node.name,
            },
        }
    })
    .await
    .unwrap_or(OrdinaryVerifyOutcome::Inconclusive)
}

fn first_reachable(samples: &[PathObservation], require_binding: bool) -> Option<&str> {
    samples
        .iter()
        .find(|sample| {
            (!require_binding || sample.verified_route)
                && sample.both_ok == Some(true)
                && sample.delay_ms.is_some()
        })
        .map(|sample| sample.key.as_str())
}

fn fallback_matches(expected: Option<&str>, observed: Option<&str>) -> bool {
    expected.is_some_and(|name| !name.is_empty() && Some(name) == observed)
}

fn eligible_replacement(snapshot: &PreAccelGuardSnapshot, sample: &super::RelayLiveSample) -> bool {
    if snapshot.select_target.eq_ignore_ascii_case("DIRECT") {
        let faulty_fb_head = snapshot
            .fallback_group_now
            .as_deref()
            .filter(|fb_name| {
                snapshot
                    .samples
                    .iter()
                    .find(|item| item.proxy_name == *fb_name)
                    .is_some_and(|item| super::is_live_sample_faulty(item) || item.low_down_debouncing)
            });
        return super::is_sample_eligible_backup(
            sample,
            faulty_fb_head,
            None,
            Some(super::PREACCEL_GUARD_HEALTHY_BACKUP_MAX_MS),
            true,
        );
    }
    let current = snapshot
        .samples
        .iter()
        .find(|item| snapshot.effective_relay_name.as_ref() == Some(&item.proxy_name));
    let improve_quality = current.is_some_and(|active| {
        !active.e2e_blackhole
            && active.live_delay_ms.is_some_and(|delay| {
                delay >= super::PREACCEL_GUARD_HIGH_LATENCY_MS || active.throughput_degraded
            })
    });
    super::is_sample_eligible_backup(
        sample,
        snapshot.effective_relay_name.as_deref(),
        None,
        improve_quality.then_some(super::PREACCEL_GUARD_HEALTHY_BACKUP_MAX_MS),
        improve_quality,
    )
}

/// Select up to `max_slots` probe candidates from an already-sorted list (where uninhibited
/// candidates precede inhibited ones). When `sorted_candidates.len() > max_slots` AND both
/// uninhibited and inhibited candidates exist, reserve the final slot for the top inhibited
/// fallback candidate (strictly AFTER all uninhibited slots) so an inhibited relay that is the
/// ONLY end-to-end working recovery path out of `DIRECT` can never be starved behind 8+ broken
/// uninhibited relays for the entire 20–180m inhibition window.
fn select_bounded_destination_candidates<'a>(
    sorted_candidates: &'a [&'a super::RelayLiveSample],
    inhibited_return_relay_names: &HashSet<String>,
    max_slots: usize,
) -> Vec<&'a super::RelayLiveSample> {
    if max_slots == 0 || sorted_candidates.len() <= max_slots {
        return sorted_candidates.to_vec();
    }
    let first_inhibited_pos = sorted_candidates
        .iter()
        .position(|s| inhibited_return_relay_names.contains(&s.proxy_name));
    match first_inhibited_pos {
        Some(pos) if pos >= max_slots && max_slots >= 2 => {
            let mut picked: Vec<&super::RelayLiveSample> =
                sorted_candidates[..(max_slots - 1)].to_vec();
            picked.push(sorted_candidates[pos]);
            picked
        }
        _ => sorted_candidates[..max_slots].to_vec(),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn check_switch_destination(
    st: &AppState,
    cfg: &AppConfig,
    controller: Controller<'_>,
    snapshot: &PreAccelGuardSnapshot,
    fallback_order: &[String],
    fallback_raw: Option<&str>,
    preferred: &str,
    previous: &PreAccelGuardState,
    lookup: &HashMap<String, &PreAccelRelay>,
    inhibited_return_relay_names: &HashSet<String>,
) -> Option<String> {
    let deadline = Deadline::now() + BUDGET;
    timeout_at(deadline, async {
        let mut options = snapshot
            .samples
            .iter()
            .filter(|sample| {
                eligible_replacement(snapshot, sample)
                    && backup_allowed(previous, &sample.proxy_name, Instant::now())
            })
            .collect::<Vec<_>>();
        options.sort_by(|left, right| {
            // Two-tier candidate ordering: always prefer uninhibited relays for the active exit
            // ahead of relays currently under per-exit return inhibition, while keeping inhibited
            // relays as a last-resort fallback so DIRECT recovery never deadlocks.
            inhibited_return_relay_names
                .contains(&left.proxy_name)
                .cmp(&inhibited_return_relay_names.contains(&right.proxy_name))
                .then_with(|| {
                    super::sample_health_tier(left).cmp(&super::sample_health_tier(right))
                })
                .then_with(|| (left.proxy_name != preferred).cmp(&(right.proxy_name != preferred)))
                .then_with(|| {
                    compare_backup_relay_samples(
                        left,
                        right,
                        lookup,
                        fallback_order,
                        &snapshot.samples,
                    )
                })
        });
        let reference = reference::select(st, cfg, true, false, None)?;
        if !controller.confirms_reference(&reference).await {
            return None;
        }
        let (_, topology) = st.routing_snapshot();
        let probeable_options: Vec<&super::RelayLiveSample> = options
            .into_iter()
            .filter(|sample| {
                let Some(relay) = lookup.get(&sample.proxy_name).copied() else {
                    return false;
                };
                topology.matches_probe_relay(&sample.proxy_name, relay)
                    && (!is_ipv6_only_node(&reference.node) || relay.supports_ipv6)
            })
            .collect();
        let bounded = select_bounded_destination_candidates(
            &probeable_options,
            inhibited_return_relay_names,
            MAX_RELAYS_PROBED_PER_TICK,
        );
        let paths = bounded
            .into_iter()
            .filter_map(|sample| {
                let relay = lookup.get(&sample.proxy_name).copied()?;
                Some(ProbePath {
                    key: sample.proxy_name.clone(),
                    cloud: Some(relay.clone()),
                    front: None,
                    landing: reference.node.clone(),
                })
            })
            .collect();
        let samples = compare_paths(st, paths, deadline - ROUTE_RECHECK_RESERVE).await;
        let name = first_reachable(&samples, cfg.tun.enabled)?;
        if !controller
            .confirms_route(&snapshot.select_target, fallback_raw)
            .await
            || !controller.confirms_reference(&reference).await
        {
            return None;
        }
        Some(name.to_owned())
    })
    .await
    .ok()
    .flatten()
}

fn busy(st: &AppState) -> bool {
    st.shutting_down.load(Ordering::SeqCst)
        || st.probe_running.load(Ordering::SeqCst)
        || st.is_switching_active()
}

pub(super) fn forced_relay_delay_tier(relay: &PreAccelRelay) -> u8 {
    match relay.last_probe_ms {
        // Untested relays (`None`) stay neutral at tier 0 so newly added higher-priority relays
        // are never penalized behind lower-priority fallbacks; non-positive / non-finite probe
        // values (`Some(0.0)`, negative, `NaN`) explicitly mean dead/invalid and drop to tier 3.
        None => 0,
        Some(ms) if ms.is_finite() && ms > 0.0 => {
            relay_live_delay_tier(Some(ms.round().max(1.0) as u64))
        }
        Some(_) => relay_live_delay_tier(None),
    }
}

fn forced_candidate_health_tier(
    relay: &PreAccelRelay,
    debouncing_relay_ids: &HashSet<String>,
) -> u8 {
    if is_relay_throughput_degraded(relay) {
        2
    } else if debouncing_relay_ids.contains(&relay.id) {
        1
    } else {
        0
    }
}

pub(super) fn compare_forced_alternatives_with_debounce(
    left: &Candidate<'_>,
    right: &Candidate<'_>,
    debouncing_relay_ids: &HashSet<String>,
) -> std::cmp::Ordering {
    forced_candidate_health_tier(left.relay, debouncing_relay_ids)
        .cmp(&forced_candidate_health_tier(right.relay, debouncing_relay_ids))
        .then_with(|| forced_relay_delay_tier(left.relay).cmp(&forced_relay_delay_tier(right.relay)))
        .then_with(|| cmp_healthy_relays(left.relay, right.relay))
        .then_with(|| left.name.cmp(right.name))
}

#[cfg(test)]
pub(super) fn compare_forced_alternatives(left: &Candidate<'_>, right: &Candidate<'_>) -> std::cmp::Ordering {
    let empty = HashSet::new();
    compare_forced_alternatives_with_debounce(left, right, &empty)
}

fn relay_endpoint(relay: &PreAccelRelay) -> String {
    normalize_relay_endpoint(&relay.server, relay.port)
}

pub(super) async fn run_forced_tick(
    app: &tauri::AppHandle,
    st: &AppState,
    cfg: &AppConfig,
    controller: Controller<'_>,
    alerts: &HashMap<String, RelayDialAlert>,
    requested: Option<&super::super::chain_runtime::CrossCloudTarget>,
    guard: &mut PreAccelGuardState,
) -> PreAccelGuardTickOutcome {
    guard.cross_cloud_retry_pending = false;
    if busy(st) {
        guard.cross_cloud_retry_pending = true;
        return PreAccelGuardTickOutcome::Noop;
    }
    let deadline = Deadline::now() + BUDGET;
    let version = st.routing_snapshot().0;
    let update_action = |action| {
        if let Some(target) = requested {
            st.chain_runtime
                .record_action(&st.paths.runtime_dir, version, &target.node_id, action);
        }
    };
    let evidence = timeout_at(deadline, async {
        // Strictly snapshot debounce flags BEFORE locking SQLite (`R1 -> R2: DB`).
        let debouncing_relay_ids = st.snapshot_active_low_down_debounce_relay_ids();
        let relays_res = {
            let Ok(db) = st.storage.try_lock() else {
                return ForcedEvidence::RetryPending;
            };
            db.list_preaccel_relays(true)
        };
        let Ok(mut relays) = relays_res else {
            return ForcedEvidence::NotCloudFault;
        };
        relays.sort_by(|left, right| {
            left.priority
                .cmp(&right.priority)
                .then_with(|| left.id.cmp(&right.id))
        });
        let lookup = build_compiled_relay_lookup(&relays);
        // Prune expired and identity-mismatched cross-tick blackhole entries BEFORE filtering
        // emergency backup candidates so a relay hot-edited with new 7-column dial credentials is
        // immediately eligible even if fast_review runs prior to the next 45s routine tick.
        let current_dial_keys: HashMap<&str, String> = lookup
            .iter()
            .map(|(name, relay)| (name.as_str(), PreAccelGuardState::relay_dial_key(relay)))
            .collect();
        guard.prune_e2e_blackholes_with_identities(Instant::now(), &current_dial_keys);
        let Some(selector) = controller.get(PREACCEL_SELECT_GROUP).await else {
            return ForcedEvidence::RetryPending;
        };
        let Some(selected) = selector.now else {
            return ForcedEvidence::NotCloudFault;
        };
        let fallback = if selected == PREACCEL_FALLBACK_GROUP {
            let Some(fb) = controller.get(PREACCEL_FALLBACK_GROUP).await.and_then(|g| g.now) else {
                return ForcedEvidence::RetryPending;
            };
            Some(fb)
        } else {
            None
        };
        let current = match fallback.as_deref() {
            Some(PREACCEL_LB_GROUP) => {
                let Some(lb_group) = controller.get(PREACCEL_LB_GROUP).await else {
                    return ForcedEvidence::RetryPending;
                };
                let members = lb_group.all;
                // Prefer matching an explicit `requested.cloud_id` first so an unrelated relay
                // dial alert on another LB member never swallows the requested review.
                let matched_requested = requested.and_then(|req| {
                    members
                        .iter()
                        .find(|name| {
                            lookup
                                .get(name.as_str())
                                .is_some_and(|relay| relay.id == req.cloud_id)
                        })
                        .cloned()
                });
                match matched_requested {
                    Some(name) => name,
                    None => match pick_alerted_member(&members, &lookup, &relays, alerts).await {
                        Some(name) => name,
                        None => return ForcedEvidence::NotCloudFault,
                    },
                }
            }
            Some(current) => current.to_owned(),
            None => selected.clone(),
        };
        let Some(&relay) = lookup.get(&current) else {
            return ForcedEvidence::NotCloudFault;
        };
        let control = Candidate {
            name: &current,
            relay,
        };
        if requested.is_some_and(|request| request.cloud_id != control.relay.id) {
            return ForcedEvidence::NotCloudFault;
        }
        let mut matching_alert = None;
        if !alerts.is_empty() {
            let literal = relay_endpoint(control.relay);
            matching_alert = alerts.get(&literal);
            if matching_alert.is_none() {
                let (endpoints, _) =
                    collect_relay_endpoints_with_dns(std::slice::from_ref(control.relay)).await;
                matching_alert = endpoints.iter().find_map(|endpoint| alerts.get(endpoint));
            }
            if requested.is_none() && matching_alert.is_none() {
                return ForcedEvidence::NotCloudFault;
            }
        }
        let mut alternatives: Vec<_> = selector
            .all
            .iter()
            .filter_map(|name| {
                if is_control_proxy_entry(name)
                    || name == &current
                    || !backup_allowed(guard, name, Instant::now())
                {
                    return None;
                }
                Some(Candidate {
                    name,
                    relay: *lookup.get(name)?,
                })
            })
            .collect();
        alternatives.sort_by(|left, right| {
            compare_forced_alternatives_with_debounce(left, right, &debouncing_relay_ids)
        });
        let Some(reference) = reference::select(
            st,
            cfg,
            control.relay.supports_ipv6,
            true,
            requested.map(|request| request.node_id.as_str()),
        ) else {
            return ForcedEvidence::NotCloudFault;
        };
        if !controller.confirms_reference(&reference).await {
            return ForcedEvidence::NotCloudFault;
        }
        if !retry_due(
            guard.last_cross_cloud_start.as_ref(),
            &current,
            Instant::now(),
        ) {
            return ForcedEvidence::RetryPending;
        }
        let frozen = FrozenGlobal::capture(st, &current).await;
        let alert_io_report = matching_alert
            .filter(|alert| {
                alert.repeated_io
                    && alert.triggered_at.elapsed() <= super::super::WATCHDOG_RELAY_DIAL_ALERT_TTL
                    && fallback.as_deref() != Some(PREACCEL_LB_GROUP)
            })
            .map(|alert| alert.triggered_at);
        let hint_io_report = requested
            .and_then(|request| request.stale_suspected_at)
            .filter(|at| {
                at.elapsed() <= super::super::WATCHDOG_RELAY_DIAL_ALERT_TTL
                    && fallback.as_deref() != Some(PREACCEL_LB_GROUP)
            });
        let (io_report, from_stale_hint) = match (alert_io_report, hint_io_report) {
            (Some(at), hint) => (Some(at), hint.is_some()),
            (None, Some(at)) => (Some(at), true),
            (None, None) => (None, false),
        };
        let require_backup = io_report.is_none();
        if require_backup && alternatives.is_empty() {
            return ForcedEvidence::NotCloudFault;
        }
        let live_test = async {
            let reported = io_report?;
            let name = commands::percent_encode_path_segment(&reference.compiled);
            let url = format!(
                "http://{}:{}/proxies/{name}",
                controller.host, controller.port
            );
            live_control_failed(
                controller.client,
                &url,
                controller.secret,
                deadline - ROUTE_RECHECK_RESERVE,
            )
            .await
            .then_some(reported)
        };
        let mut sampled_identities: HashMap<
            String,
            (String, catcloud_core::storage::PreAccelRelayDialIdentity),
        > = HashMap::with_capacity(1 + alternatives.len());
        sampled_identities.insert(
            control.name.to_string(),
            (
                control.relay.id.clone(),
                catcloud_core::storage::PreAccelRelayDialIdentity::from_relay(control.relay),
            ),
        );
        for alt in &alternatives {
            sampled_identities.insert(
                alt.name.to_string(),
                (
                    alt.relay.id.clone(),
                    catcloud_core::storage::PreAccelRelayDialIdentity::from_relay(alt.relay),
                ),
            );
        }
        let (verify_outcome, stale_at) = tokio::join!(
            verify(
                st,
                guard,
                &reference.node,
                control,
                &alternatives,
                deadline,
                true,
                require_backup,
            ),
            live_test,
        );
        match verify_outcome {
            VerifyOutcome::Busy => ForcedEvidence::RetryPending,
            VerifyOutcome::NotCloudFault => ForcedEvidence::NotCloudFault,
            VerifyOutcome::Decided(comparison) => ForcedEvidence::Ready {
                selected,
                fallback,
                current,
                reference,
                comparison,
                frozen,
                stale_at,
                from_stale_hint,
                sampled_identities,
            },
        }
    })
    .await
    .unwrap_or(ForcedEvidence::RetryPending);
    if !st.is_routing_version(version) {
        return PreAccelGuardTickOutcome::Noop;
    }
    let ForcedEvidence::Ready {
        selected,
        fallback,
        current,
        reference,
        comparison,
        frozen,
        stale_at,
        from_stale_hint,
        sampled_identities,
    } = evidence
    else {
        match evidence {
            ForcedEvidence::RetryPending => {
                guard.cross_cloud_retry_pending = true;
            }
            ForcedEvidence::NotCloudFault => {
                update_action("cloud_not_blamed");
            }
            ForcedEvidence::Ready { .. } => unreachable!(),
        }
        return PreAccelGuardTickOutcome::Noop;
    };
    let Ok(config_guard) = st.config_transition_lock.try_lock() else {
        guard.cross_cloud_retry_pending = true;
        return PreAccelGuardTickOutcome::Noop;
    };
    let current_route = timeout_at(deadline, async {
        if busy(st) || !st.is_routing_version(version) {
            return false;
        }
        if !controller.confirms_selection(&selected).await
            || !controller.confirms_reference(&reference).await
        {
            return false;
        }
        if let Some(expected) = fallback.as_deref() {
            return controller
                .get(PREACCEL_FALLBACK_GROUP)
                .await
                .and_then(|info| info.now)
                .as_deref()
                == Some(expected);
        }
        true
    })
    .await
    .unwrap_or(false);
    if !st.is_routing_version(version) {
        return PreAccelGuardTickOutcome::Noop;
    }
    if !current_route || busy(st) {
        return PreAccelGuardTickOutcome::Noop;
    }

    let now = Instant::now();
    guard.last_e2e_verify_at = Some(now);
    let Comparison::Verified(verified) = comparison else {
        drop(config_guard);
        let Some(reported) = stale_at else {
            update_action("fresh_control_healthy");
            return PreAccelGuardTickOutcome::Noop;
        };
        let closed = frozen
            .drain_stale_for_peer(
                st,
                version,
                &current,
                &reference.node,
                reported,
                from_stale_hint,
            )
            .await;
        if closed == 0 {
            update_action("stale_inner_not_found");
            return PreAccelGuardTickOutcome::Noop;
        }
        update_action("stale_inner_closed");
        st.log_app_event(
            "warning",
            "国内提速",
            &format!("新建连接正常，现役线路双源失败，已关闭该出口对应的旧中转隧道 {closed} 条，等待复测"),
        );
        commands::emit_runtime_snapshot(app, st);
        return PreAccelGuardTickOutcome::MitigatedFaultyRelay;
    };
    let (identities_valid, current_dial_key, confirmed_also_failed) =
        if let Ok(db) = st.storage.lock() {
            let check_identity = |proxy_name: &str| -> Option<String> {
                let (id, expected) = sampled_identities.get(proxy_name)?;
                let cur = db.get_preaccel_relay(id).ok().flatten()?;
                if cur.enabled
                    && catcloud_core::storage::PreAccelRelayDialIdentity::from_relay(&cur)
                        == *expected
                {
                    Some(format!("{id}@{}", expected.fingerprint()))
                } else {
                    None
                }
            };
            let cur_key = check_identity(&current);
            let backup_key = check_identity(&verified.name);
            if cur_key.is_some() && backup_key.is_some() {
                let mut confirmed: Vec<(String, String)> = Vec::new();
                for name in &verified.also_failed {
                    if let Some(key) = check_identity(name) {
                        confirmed.push((name.clone(), key));
                    }
                }
                (true, cur_key, confirmed)
            } else {
                (false, None, Vec::new())
            }
        } else {
            (false, None, Vec::new())
        };
    if !identities_valid {
        drop(config_guard);
        return PreAccelGuardTickOutcome::Noop;
    }
    guard.mark_relay_e2e_blackhole(current.clone(), current_dial_key.clone(), now);
    let mut newly_blackholed: Vec<String> = Vec::with_capacity(1 + confirmed_also_failed.len());
    newly_blackholed.push(current.clone());
    for (name, key) in &confirmed_also_failed {
        guard.mark_relay_e2e_blackhole(name.clone(), Some(key.clone()), now);
        newly_blackholed.push(name.clone());
    }
    let forced_pending_inhibit = if reference.is_active_route_entry
        && let Some(entry_key) = commands::preaccel_exit_entry_host_key(&reference.node)
    {
        let mut dks: Vec<String> = Vec::with_capacity(1 + confirmed_also_failed.len());
        if let Some(ref cur_dk) = current_dial_key {
            dks.push(cur_dk.clone());
        }
        for (_, dk) in &confirmed_also_failed {
            if !dks.contains(dk) {
                dks.push(dk.clone());
            }
        }
        (!dks.is_empty()).then_some(super::super::chain_runtime::PendingSelectorInhibit {
            entry_key,
            relay_dial_keys: dks,
            recorded_at: now,
        })
    } else {
        None
    };
    let Ok(confirmed_inhibit) = super::select_guard_target_confirmed_with_inhibit(
        st,
        controller,
        &verified.name,
        forced_pending_inhibit,
    )
    .await
    else {
        // Keep the actual current relay recorded instead of clearing `active_relay` to `None`
        // when the controller switch fails, while still persisting the newly blackholed relays.
        // Note: if the write succeeded on the core but readback timed out, `forced_pending_inhibit`
        // remains attached to `unconfirmed_selection` and will be recorded idempotently once
        // `reconcile_selector` confirms `observed == verified.name`.
        st.chain_runtime.update_relay_selection(
            (selected != "DIRECT").then(|| current.clone()),
            selected == "DIRECT",
            false,
            &newly_blackholed,
            Duration::from_secs(180),
        );
        update_action("reconcile_cloud");
        return PreAccelGuardTickOutcome::FaultyRelayObserved;
    };
    let switch_confirmed_utc = chrono::Utc::now();

    guard.pinned_backup_by_guard = Some(verified.name.clone());
    guard.degraded_to_direct_by_guard = false;
    guard.last_switch_at = Some(Instant::now());
    guard.last_departed_relay = Some(current.clone());
    guard.last_switch_was_restore = false;
    guard.last_observed_actual_relay = Some(verified.name.clone());
    guard.consecutive_recovery_rounds = 0;
    guard.consecutive_high_latency_rounds = 0;
    st.record_preaccel_auto_switch_at();
    st.clear_preaccel_smooth_return_grace();
    let mut inhibit_suffix = String::new();
    if let Some(inhibit) = confirmed_inhibit {
        for (idx, dk) in inhibit.relay_dial_keys.iter().enumerate() {
            let (strikes, dur) = st.record_preaccel_exit_relay_inhibit(
                &inhibit.entry_key,
                dk,
                inhibit.recorded_at,
            );
            if idx == 0 {
                inhibit_suffix = format!(
                    "，对该出口抑制回切 {} 分钟（第 {} 次）",
                    dur.as_secs() / 60,
                    strikes
                );
            }
        }
    }
    let mut affected = HashSet::from([current.clone()]);
    let mut departed: Vec<&str> = vec![current.as_str()];
    if selected == "DIRECT" {
        affected.insert(
            catcloud_core::preaccel::generator::PREACCEL_DEGRADED_DIRECT_TOKEN.to_string(),
        );
        departed.push("DIRECT");
    }
    st.reset_relay_path_storms_with_departed_list(&affected, &departed);
    st.suppress_planned_closes();
    st.chain_runtime.update_relay_selection(
        Some(verified.name.clone()),
        false,
        true,
        &newly_blackholed,
        Duration::from_secs(180),
    );
    st.request_active_relay_throughput_audit(Some(verified.name.clone()), true);
    let switched_version = st.routing_snapshot().0;
    drop(config_guard);
    update_action("cloud_switched");
    // Refresh relay state & tray immediately so the user sees the new relay without waiting for
    // the post-switch drain follow-up pass.
    commands::emit_relays_updated(app);
    commands::refresh_tray(app, st);
    let closed = frozen
        .drain_after_switch(
            st,
            controller,
            switched_version,
            &current,
            &verified.name,
            switch_confirmed_utc,
        )
        .await;
    if closed > 0 {
        guard.drained_degraded_relays.insert(current.clone());
        guard.last_hold_drain_at = Some(Instant::now());
    }
    let drain_suffix = if closed > 0 {
        format!("，已断开旧中转残留连接 {closed} 条")
    } else {
        String::new()
    };
    st.log_app_event(
        "warning",
        "国内提速",
        &format!(
            "同一出口跨云双源复核：中转「{current}」失败，已切至实测可达的「{}」（海外探测 {} ms{drain_suffix}{inhibit_suffix}）",
            verified.name, verified.overseas_rtt_ms,
        ),
    );
    commands::emit_runtime_snapshot(app, st);
    PreAccelGuardTickOutcome::MitigatedFaultyRelay
}

async fn pick_alerted_member(
    members: &[String],
    lookup: &HashMap<String, &PreAccelRelay>,
    relays: &[PreAccelRelay],
    alerts: &HashMap<String, RelayDialAlert>,
) -> Option<String> {
    if alerts.is_empty() {
        return None;
    }
    let references: Vec<_> = members
        .iter()
        .filter_map(|name| lookup.get(name).map(|relay| (name, *relay)))
        .collect();
    let (_, endpoints) = collect_relay_endpoints_with_dns(relays).await;
    let mut matched = references.into_iter().filter(|(_, relay)| {
        endpoints
            .get(&relay.id)
            .is_some_and(|values| values.iter().any(|endpoint| alerts.contains_key(endpoint)))
    });
    let (name, _) = matched.next()?;
    matched.next().is_none().then(|| name.clone())
}

pub(super) fn global_drain_chain(chains: &[String]) -> bool {
    chains.iter().any(|chain| {
        matches!(
            chain.trim(),
            PREACCEL_SELECT_GROUP | PREACCEL_FALLBACK_GROUP | PREACCEL_LB_GROUP
        )
    }) && !chains
        .iter()
        .any(|chain| chain.trim().starts_with(PREACCEL_AFFINITY_GROUP_PREFIX))
}

#[cfg(test)]
mod tests {
    use super::super::{PreAccelGuardDecision, RelayLiveSample};
    use super::*;

    #[test]
    fn replacing_a_false_green_must_still_improve_the_current_quality() {
        let sample = |name: &str, delay, degraded| RelayLiveSample {
            proxy_name: name.into(),
            live_delay_ms: delay,
            throughput_degraded: degraded,
            low_down_debouncing: false,
            e2e_blackhole: false,
        };
        let mut snapshot = PreAccelGuardSnapshot {
            select_target: "A".into(),
            fallback_group_now: None,
            effective_relay_name: Some("A".into()),
            samples: vec![sample("A", Some(140), false), sample("B", Some(40), false)],
        };
        let slow = sample("C", Some(200), false);
        assert!(!eligible_replacement(&snapshot, &slow));
        assert!(!eligible_replacement(
            &snapshot,
            &sample("C", Some(20), true)
        ));
        assert!(eligible_replacement(
            &snapshot,
            &sample("C", Some(49), false)
        ));
        snapshot.samples[0] = sample("A", Some(19), true);
        assert!(!eligible_replacement(&snapshot, &slow));
        snapshot.samples[0].live_delay_ms = None;
        assert!(eligible_replacement(&snapshot, &slow));
    }

    #[test]
    fn fallback_readback_compares_original_lb_not_a_sampled_member() {
        assert!(fallback_matches(
            Some(PREACCEL_LB_GROUP),
            Some(PREACCEL_LB_GROUP)
        ));
        assert!(!fallback_matches(
            Some(PREACCEL_LB_GROUP),
            Some("worst-member")
        ));
        assert!(!fallback_matches(Some("relay-a"), Some("relay-b")));
        assert!(!fallback_matches(None, None));
    }

    fn observation(key: &str, verified_route: bool, both_ok: Option<bool>) -> PathObservation {
        PathObservation {
            key: key.into(),
            verified_route,
            both_ok,
            delay_ms: (both_ok == Some(true)).then_some(63),
        }
    }

    #[test]
    fn routine_failure_must_not_promote_an_unverified_fast_backup() {
        let samples = [
            observation("fast-but-failed", true, Some(false)),
            observation("unbound", false, Some(true)),
            observation("reachable", true, Some(true)),
        ];
        assert_eq!(first_reachable(&samples, true), Some("reachable"));
        assert_eq!(first_reachable(&samples[..2], true), None);
    }

    #[test]
    fn force_enters_without_an_ordinary_slot() {
        assert!(should_enter(true, false));
        assert!(should_enter(false, true));
        assert!(!should_enter(false, false));
    }

    #[test]
    fn false_green_backup_does_not_hide_the_next_verified_backup() {
        let Some(Comparison::Verified(verified)) = adjudicate(
            &observation("A", true, Some(false)),
            &[
                observation("B", true, Some(false)),
                observation("C", true, Some(true)),
                observation("D", true, None),
                observation("E", false, Some(false)),
            ],
        ) else {
            panic!("C must win the same-exit comparison");
        };
        assert_eq!(verified.name, "C");
        assert_eq!(verified.overseas_rtt_ms, 63);
        assert_eq!(verified.also_failed, vec!["B".to_owned()]);
    }

    #[test]
    fn missing_or_partially_green_control_is_not_failure() {
        let clean = [observation("C", true, Some(true))];
        assert!(adjudicate(&observation("A", true, None), &clean).is_none());
        assert!(adjudicate(&observation("A", false, Some(false)), &clean).is_none());
        assert!(matches!(
            adjudicate(&observation("A", true, Some(true)), &clean),
            Some(Comparison::ControlHealthy)
        ));
        assert!(
            adjudicate(
                &observation("A", true, Some(false)),
                &[
                    observation("B", true, Some(false)),
                    observation("C", false, Some(true)),
                ]
            )
            .is_none()
        );
    }

    #[test]
    fn concrete_clouds_need_neither_lb_nor_domestic_health_to_enter_the_comparison() {
        let relay = |id: &str, server: &str| PreAccelRelay {
            id: id.into(),
            server: server.into(),
            port: 443,
            ..PreAccelRelay::default()
        };
        let control = relay("A", "a.invalid");
        let backup = relay("B", "b.invalid");
        let clean = relay("C", "c.invalid");
        let alias = relay("alias", "A.invalid");
        let reference = ProxyNode {
            id: "same-exit".into(),
            ..ProxyNode::default()
        };
        let paths = comparison_paths(
            &reference,
            Candidate {
                name: "A",
                relay: &control,
            },
            &[
                Candidate {
                    name: "alias",
                    relay: &alias,
                },
                Candidate {
                    name: "B",
                    relay: &backup,
                },
                Candidate {
                    name: "C",
                    relay: &clean,
                },
            ],
        );
        assert_eq!(
            paths
                .iter()
                .map(|path| path.key.as_str())
                .collect::<Vec<_>>(),
            ["A", "B", "C"]
        );
        assert!(paths.iter().all(|path| path.cloud.is_some()
            && path.front.is_none()
            && path.landing.id == "same-exit"));
    }

    #[test]
    fn cold_start_and_measurement_share_one_deadline() {
        let start = Deadline::now();
        let deadline = start + BUDGET;
        let sample_by = deadline - ROUTE_RECHECK_RESERVE;
        assert_eq!(comparison_deadline(deadline, start), Some(sample_by));
        assert_eq!(
            comparison_deadline(deadline, start + Duration::from_secs(2)),
            Some(sample_by)
        );
        assert_eq!(comparison_deadline(deadline, sample_by), None);
        let now = Instant::now();
        let last = ("A".to_owned(), now);
        assert!(!retry_due(Some(&last), "A", now));
        assert!(retry_due(
            Some(&last),
            "A",
            now + PREACCEL_GUARD_STORM_MIN_INTERVAL
        ));
        assert!(retry_due(Some(&last), "B", now));
    }

    #[test]
    fn cooldown_keeps_the_departed_cloud_out_but_allows_an_independent_third_cloud() {
        let now = Instant::now();
        let guard = PreAccelGuardState {
            last_switch_at: Some(now),
            last_departed_relay: Some("B".into()),
            ..Default::default()
        };
        assert!(!backup_allowed(&guard, "B", now));
        assert!(backup_allowed(&guard, "C", now));
    }

    #[test]
    fn runtime_e2e_decision_uses_the_tested_backup_instead_of_the_fastest_domestic_rtt() {
        let sample = |name: &str, delay, e2e_blackhole| RelayLiveSample {
            proxy_name: name.into(),
            live_delay_ms: Some(delay),
            throughput_degraded: false,
            low_down_debouncing: false,
            e2e_blackhole,
        };
        let snapshot = PreAccelGuardSnapshot {
            select_target: "A".into(),
            effective_relay_name: Some("A".into()),
            fallback_group_now: None,
            samples: vec![
                sample("A", 16, true),
                sample("B", 18, false),
                sample("C", 55, false),
            ],
        };
        let mut guard = PreAccelGuardState::default();
        assert_eq!(
            guard.evaluate_with_e2e_backup(&snapshot, &[], &[], false, Instant::now(), None, true),
            PreAccelGuardDecision::Hold,
        );
        assert!(matches!(
            guard.evaluate_with_e2e_backup(
                &snapshot,
                &[],
                &[],
                false,
                Instant::now(),
                Some("C"),
                true
            ),
            PreAccelGuardDecision::SwitchToBackup { to_relay, .. } if to_relay == "C"
        ));
    }

    #[test]
    fn only_confirmed_global_paths_are_eligible_for_forced_drain() {
        let affinity = format!("{PREACCEL_AFFINITY_GROUP_PREFIX}other");
        assert!(global_drain_chain(&[
            "A".into(),
            PREACCEL_SELECT_GROUP.into()
        ]));
        assert!(!global_drain_chain(&["A".into(), affinity.clone()]));
        assert!(!global_drain_chain(&[
            "A".into(),
            PREACCEL_SELECT_GROUP.into(),
            affinity
        ]));
        assert!(!global_drain_chain(&["A".into(), "DIRECT".into()]));
    }

    #[test]
    fn cross_cloud_budget_preserves_full_isolated_probe_window_for_ordinary_and_forced_ticks() {
        use crate::watchdog::chain_probe::{
            FULL_WINDOW_MIN_REMAINING, PROBE_CLEANUP_RESERVE, has_full_sample_window,
        };
        use catcloud_core::probe::isolated_runner::{
            CHAIN_PROBE_CONTROLLER_QUERY_TIMEOUT, CHAIN_PROBE_INTERFACE_LOOKUP_BUDGET,
            CHAIN_PROBE_PINNED_START_BUDGET,
        };

        let realistic_cold_spawn = Duration::from_millis(1200);
        assert!(
            CHAIN_PROBE_PINNED_START_BUDGET
                >= realistic_cold_spawn + CHAIN_PROBE_CONTROLLER_QUERY_TIMEOUT
        );
        // Worst pre-verify overhead across both ordinary (650ms precheck) and forced (350ms
        // capture + DNS/controller lookups ~600ms) ticks.
        let pre_verify_overhead = Duration::from_millis(950);
        let remaining = BUDGET
            .checked_sub(
                ROUTE_RECHECK_RESERVE
                    + PROBE_CLEANUP_RESERVE
                    + pre_verify_overhead
                    + CHAIN_PROBE_INTERFACE_LOOKUP_BUDGET
                    + CHAIN_PROBE_CONTROLLER_QUERY_TIMEOUT
                    + realistic_cold_spawn,
            )
            .expect("cross_cloud::BUDGET must exceed pre-verify overhead + cold spawn + reserves");
        assert!(
            remaining >= FULL_WINDOW_MIN_REMAINING && has_full_sample_window(remaining),
            "remaining cross-cloud window {:?} must yield full sample_window (>= {:?})",
            remaining,
            FULL_WINDOW_MIN_REMAINING
        );
    }

    #[test]
    fn all_clouds_failed_adjudication_is_not_cloud_fault_and_never_retries_forever() {
        // When the overseas exit itself is dead, both the active cloud and every backup cloud
        // fail cleanly (Some(false)). `adjudicate` returns None so `verify` yields `NotCloudFault`
        // rather than `Busy`, releasing `cloud_review_pending` immediately instead of locking out
        // overseas failover.
        let control_dead = observation("A", true, Some(false));
        let backups_dead = [
            observation("B", true, Some(false)),
            observation("C", true, Some(false)),
        ];
        assert!(adjudicate(&control_dead, &backups_dead).is_none());
        assert!(adjudicate(&control_dead, &[]).is_none());
    }

    #[test]
    fn ordinary_verify_skips_shortcut_on_degraded_active_and_only_preempts_maintenance_on_alerts() {
        // Routine healthy active relay: allow 550ms quick shortcut, never preempt pool_maintenance.
        assert!(!should_skip_ordinary_quick_shortcut(false, false, false));
        assert!(!should_preempt_pool_maintenance_for_ordinary_verify(false, false));

        // Routine degraded active relay (no alert/storm): skip 550ms shortcut (avoid 59 KB/s false
        // green), yet STILL yield to an in-flight pool_maintenance relay recovery benchmark!
        assert!(should_skip_ordinary_quick_shortcut(false, false, true));
        assert!(!should_preempt_pool_maintenance_for_ordinary_verify(false, false));

        // Urgent endpoint alert or session storm: skip shortcut AND preempt pool_maintenance.
        assert!(should_skip_ordinary_quick_shortcut(true, false, false));
        assert!(should_preempt_pool_maintenance_for_ordinary_verify(true, false));
        assert!(should_skip_ordinary_quick_shortcut(false, true, false));
        assert!(should_preempt_pool_maintenance_for_ordinary_verify(false, true));

        // Suspect-E2E escalation from account_guard skips 550ms shortcut yet NEVER preempts
        // in-flight pool_maintenance recovery benchmarks.
        assert!(should_skip_ordinary_quick_shortcut_with_suspect(
            false, false, false, true
        ));
    }

    #[test]
    fn forced_alternative_ranking_demotes_zero_probe_ms_and_direct_recovery_rejects_faulty_fb_head()
    {
        // 1. P2 has `last_probe_ms = Some(0.0)` (failed probe) while P3 has `Some(18.0)` and
        //    untested P1 has `None`: P1 (tier 0) -> P3 (tier 0) -> P2 (tier 3), and NaN -> tier 3.
        let untested_p1 = PreAccelRelay {
            id: "r1".into(),
            name: "P1-Untested".into(),
            priority: 1,
            last_probe_ms: None,
            ..Default::default()
        };
        let zero_probe_p2 = PreAccelRelay {
            id: "r2".into(),
            name: "P2-ZeroMs".into(),
            priority: 2,
            last_probe_ms: Some(0.0),
            ..Default::default()
        };
        let healthy_p3 = PreAccelRelay {
            id: "r3".into(),
            name: "P3-Healthy".into(),
            priority: 3,
            last_probe_ms: Some(18.0),
            ..Default::default()
        };
        let nan_probe_p0 = PreAccelRelay {
            id: "r0".into(),
            name: "P0-NaN".into(),
            priority: 0,
            last_probe_ms: Some(f64::NAN),
            ..Default::default()
        };
        assert_eq!(forced_relay_delay_tier(&untested_p1), 0);
        assert_eq!(forced_relay_delay_tier(&healthy_p3), 0);
        assert_eq!(forced_relay_delay_tier(&zero_probe_p2), 3);
        assert_eq!(forced_relay_delay_tier(&nan_probe_p0), 3);

        let mut cands = [
            Candidate {
                name: "P2-ZeroMs",
                relay: &zero_probe_p2,
            },
            Candidate {
                name: "P0-NaN",
                relay: &nan_probe_p0,
            },
            Candidate {
                name: "P3-Healthy",
                relay: &healthy_p3,
            },
            Candidate {
                name: "P1-Untested",
                relay: &untested_p1,
            },
        ];
        cands.sort_by(compare_forced_alternatives);
        let ordered: Vec<&str> = cands.iter().map(|c| c.name).collect();
        assert_eq!(
            ordered,
            vec!["P1-Untested", "P3-Healthy", "P0-NaN", "P2-ZeroMs"]
        );

        // 2. Case 1 DIRECT recovery: when `fb_now` (P1) is faulty (150ms or throughput-degraded),
        //    `eligible_replacement` MUST reject P1 and degraded/slow candidates while allowing
        //    clean <60ms backups so `check_switch_destination` never pins onto the faulty head!
        let sample = |name: &str, delay, degraded| RelayLiveSample {
            proxy_name: name.into(),
            live_delay_ms: delay,
            throughput_degraded: degraded,
            low_down_debouncing: false,
            e2e_blackhole: false,
        };
        let direct_snap = PreAccelGuardSnapshot {
            select_target: "DIRECT".into(),
            effective_relay_name: None,
            fallback_group_now: Some("P1".into()),
            samples: vec![
                sample("P1", Some(150), false),
                sample("P2", Some(20), false),
                sample("P3", Some(25), true),
                sample("P4", Some(85), false),
            ],
        };
        assert!(!eligible_replacement(&direct_snap, &direct_snap.samples[0]));
        assert!(eligible_replacement(&direct_snap, &direct_snap.samples[1]));
        assert!(!eligible_replacement(&direct_snap, &direct_snap.samples[2]));
        assert!(!eligible_replacement(&direct_snap, &direct_snap.samples[3]));
    }

    #[test]
    fn forced_alternative_ranking_and_guard_demote_debouncing_backup_below_clean_backup() {
        let p2_debouncing = PreAccelRelay {
            id: "r2".into(),
            name: "P2-Debouncing".into(),
            priority: 2,
            last_probe_ms: Some(15.0),
            last_up_mbps: Some(25.0),
            last_down_mbps: Some(12.0),
            ..Default::default()
        };
        let p3_clean = PreAccelRelay {
            id: "r3".into(),
            name: "P3-Clean".into(),
            priority: 3,
            last_probe_ms: Some(38.0),
            last_up_mbps: Some(20.0),
            last_down_mbps: Some(10.0),
            ..Default::default()
        };
        let p4_degraded = PreAccelRelay {
            id: "r4".into(),
            name: "P4-Degraded".into(),
            priority: 4,
            last_probe_ms: Some(12.0),
            last_up_mbps: Some(20.0),
            last_down_mbps: Some(1.5),
            ..Default::default()
        };
        let debouncing = HashSet::from(["r2".to_string()]);
        let mut cands = [
            Candidate {
                name: "P4-Degraded",
                relay: &p4_degraded,
            },
            Candidate {
                name: "P2-Debouncing",
                relay: &p2_debouncing,
            },
            Candidate {
                name: "P3-Clean",
                relay: &p3_clean,
            },
        ];
        cands.sort_by(|l, r| compare_forced_alternatives_with_debounce(l, r, &debouncing));
        let ordered: Vec<&str> = cands.iter().map(|c| c.name).collect();
        assert_eq!(
            ordered,
            vec!["P3-Clean", "P2-Debouncing", "P4-Degraded"],
            "clean backup must strictly outrank debouncing relay (and debouncing outranks degraded)"
        );

        // Also verify `eligible_replacement` rejects a debouncing candidate on DIRECT recovery.
        let debouncing_sample = RelayLiveSample {
            proxy_name: "P2-Debouncing".into(),
            live_delay_ms: Some(15),
            throughput_degraded: false,
            low_down_debouncing: true,
            e2e_blackhole: false,
        };
        let clean_sample = RelayLiveSample {
            proxy_name: "P3-Clean".into(),
            live_delay_ms: Some(38),
            throughput_degraded: false,
            low_down_debouncing: false,
            e2e_blackhole: false,
        };
        let direct_snap = PreAccelGuardSnapshot {
            select_target: "DIRECT".into(),
            effective_relay_name: None,
            fallback_group_now: Some("P2-Debouncing".into()),
            samples: vec![debouncing_sample.clone(), clean_sample.clone()],
        };
        assert!(!eligible_replacement(&direct_snap, &debouncing_sample));
        assert!(eligible_replacement(&direct_snap, &clean_sample));
    }

    #[test]
    fn bounded_destination_candidates_reserve_last_slot_for_inhibited_fallback_without_preempting_uninhibited() {
        let make_sample = |name: &str, delay: u64| RelayLiveSample {
            proxy_name: name.into(),
            live_delay_ms: Some(delay),
            throughput_degraded: false,
            low_down_debouncing: false,
            e2e_blackhole: false,
        };
        let owned: Vec<RelayLiveSample> = (1..=8)
            .map(|i| make_sample(&format!("U{i}"), 20 + i))
            .chain([make_sample("S1", 10), make_sample("S2", 12)])
            .collect();
        let refs: Vec<&RelayLiveSample> = owned.iter().collect();
        let inhibited: HashSet<String> = ["S1".to_string(), "S2".to_string()].into_iter().collect();

        // With 8 uninhibited + 2 inhibited candidates and 8 slots: slots 0..7 are the top 7
        // uninhibited relays (so any working uninhibited relay wins first), while slot 7 reserves
        // top inhibited relay `S1` so DIRECT recovery can never starve behind 8 dead uninhibited ones.
        let picked = select_bounded_destination_candidates(&refs, &inhibited, 8);
        let names: Vec<&str> = picked.iter().map(|s| s.proxy_name.as_str()).collect();
        assert_eq!(names, vec!["U1", "U2", "U3", "U4", "U5", "U6", "U7", "S1"]);

        // When all candidates are inhibited, all 8 slots remain inhibited without blocking recovery.
        let all_inhibited: HashSet<String> = owned.iter().map(|s| s.proxy_name.clone()).collect();
        let picked_all = select_bounded_destination_candidates(&refs, &all_inhibited, 8);
        assert_eq!(picked_all.len(), 8);
        assert_eq!(picked_all[0].proxy_name, "U1");

        // When total candidates <= 8, preserve the full sorted list verbatim.
        let small = &refs[..5];
        let picked_small = select_bounded_destination_candidates(small, &inhibited, 8);
        assert_eq!(picked_small.len(), 5);
    }
}
