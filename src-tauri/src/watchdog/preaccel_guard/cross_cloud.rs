use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use catcloud_core::models::{AppConfig, PreAccelRelay, ProxyNode, is_ipv6_only_node};
use catcloud_core::preaccel::generator::{
    PREACCEL_AFFINITY_GROUP_PREFIX, PREACCEL_FALLBACK_GROUP, PREACCEL_LB_GROUP,
    PREACCEL_SELECT_GROUP, cmp_healthy_relays, is_preaccel_lb_group_name,
    is_relay_throughput_degraded, preaccel_lb_avoid_group_name,
};
use catcloud_core::preaccel::schema::normalize_relay_host_key;
use reqwest::Client;
use tokio::time::{Instant as Deadline, timeout_at};

use super::old_sessions::{FrozenGlobal, StaleDrainOutcome};
use crate::commands::{self, AppState};
use crate::watchdog::chain_probe::{
    LiveControlProbeOutcome, PathObservation, ProbePath, compare_paths,
    compare_paths_detailed_with_preempt, live_control_status,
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
pub(super) const CONFIRMED_BUDGET: Duration = Duration::from_millis(9500);
const CONFIRMED_RECHECK_DELAY: Duration = Duration::from_millis(600);
const CONFIRMED_RECHECK_MIN_REMAINING: Duration = Duration::from_millis(2200);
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

    pub(super) async fn uses_global_detailed(self, name: &str) -> Option<bool> {
        let info = self.get(name).await?;
        if !info.dialer_proxy_valid {
            return None;
        }
        Some(info.dialer_proxy.as_deref() == Some(PREACCEL_SELECT_GROUP))
    }

    pub(super) async fn confirms_selection(self, target: &str) -> bool {
        self.confirms_selection_detailed(target).await == Some(true)
    }

    pub(super) async fn confirms_selection_detailed(self, target: &str) -> Option<bool> {
        let info = self.get(PREACCEL_SELECT_GROUP).await?;
        let now = info.now.as_deref()?;
        Some(now == target)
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
        self.confirms_reference_detailed(reference).await == Some(true)
    }

    async fn confirms_reference_detailed(self, reference: &reference::Reference) -> Option<bool> {
        if !self.uses_global_detailed(&reference.compiled).await? {
            return Some(false);
        }
        for (group, expected) in &reference.group_selections {
            let info = self.get(group).await?;
            let now = info.now.as_ref()?;
            if now != expected {
                return Some(false);
            }
        }
        Some(true)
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
    Untested(&'static str),
    Incomplete(&'static str),
    /// Every planned path (`>= 2`, distinct relay endpoints) ran with `verified_route == true`
    /// and confirmed dual-origin failure (`both_ok == Some(false)`).
    AllComparedFailed {
        compared_count: usize,
        compared_backup_names: Vec<String>,
    },
    Decided {
        comparison: Comparison,
        has_independent_backup_coverage: bool,
    },
}

pub(super) enum WaveVerifyResult {
    Receipt(super::super::relay_wave_book::WaveReviewReceipt),
    RelayBlackhole {
        backup: VerifiedBackup,
        reference_node_name: String,
        reference_entry_key: Option<String>,
        receipt: super::super::relay_wave_book::WaveReviewReceipt,
    },
}

enum ForcedEvidence {
    RetryPending,
    NotCloudFault,
    /// Post-probe `VerifyOutcome::AllComparedFailed` for an explicit non-confirmed, non-stale
    /// pure repeat request: still undergoes the same post-probe `config_transition_lock` +
    /// controller selection/reference readback fence before emitting `RepeatReviewProof::AllComparedFailed`
    /// (and NEVER sets `verified_healthy_for_request` or `last_e2e_verify_at`).
    AllComparedFailedReady {
        selected: String,
        fallback: Option<String>,
        reference: reference::Reference,
        control_name: String,
        compared_backup_names: Vec<String>,
    },
    Ready {
        selected: String,
        fallback: Option<String>,
        current: String,
        reference: reference::Reference,
        comparison: Comparison,
        has_independent_backup_coverage: bool,
        frozen: FrozenGlobal,
        live_control_check: Option<(Instant, LiveControlProbeOutcome)>,
        from_stale_hint: bool,
        sampled_identities: HashMap<
            String,
            (
                String,
                catcloud_core::storage::PreAccelRelayDialIdentity,
                bool,
            ),
        >,
        /// Optional Leave-One-Out avoid LB sub-pool `(group_name, surviving_members)` eligible
        /// when `PREACCEL_LB_GROUP` has >= 3 clouds and all remaining N-1 clouds are clean.
        avoid_upgrade_candidate: Option<(String, Vec<String>)>,
    },
}

/// Pure gate deciding whether a forced `ControlHealthy` cross-cloud review has positive proof
/// strong enough to certify stale-mux clearance and replay a parked confirmed silent-drop hit.
/// Requires:
/// - explicit request + independent backup comparison that actually returned a decisive dual-origin
///   observation (`both_ok.is_some()`, whether healthy or failed);
/// - when `stale_check_required == true` (`requested.stale_suspected_at.is_some()`), a missing
///   live check (`None`, e.g. expired 60s hint or LB skip) NEVER certifies clearance;
/// - positive live/old-session proof (`HealthyOrNotDualFailed`, or `DualFailed` + `ConfirmedNone`).
#[cfg_attr(not(test), allow(dead_code))]
fn can_certify_forced_healthy_clearance(
    requested_present: bool,
    has_independent_backup_coverage: bool,
    stale_check_required: bool,
    live_outcome: Option<LiveControlProbeOutcome>,
    drain_outcome: Option<StaleDrainOutcome>,
) -> bool {
    can_certify_forced_healthy_clearance_with_origin(
        requested_present,
        has_independent_backup_coverage,
        stale_check_required,
        false,
        live_outcome,
        drain_outcome,
    )
}

/// Extended clearance gate that additionally refuses to certify healthy clearance when isolated
/// three-tier chain attribution already confirmed a non-stale domestic-cloud outage
/// (`confirmed_domestic_cloud == true`), preventing a single intermittent 204 flash-green from
/// falsely certifying the failing relay as healthy while still settling the reviewing slot.
fn can_certify_forced_healthy_clearance_with_origin(
    requested_present: bool,
    has_independent_backup_coverage: bool,
    stale_check_required: bool,
    confirmed_domestic_cloud: bool,
    live_outcome: Option<LiveControlProbeOutcome>,
    drain_outcome: Option<StaleDrainOutcome>,
) -> bool {
    if !requested_present || !has_independent_backup_coverage || confirmed_domestic_cloud {
        return false;
    }
    match live_outcome {
        None => !stale_check_required,
        Some(LiveControlProbeOutcome::HealthyOrNotDualFailed) => true,
        Some(LiveControlProbeOutcome::Missing) => false,
        Some(LiveControlProbeOutcome::DualFailed) => {
            matches!(drain_outcome, Some(StaleDrainOutcome::ConfirmedNone))
        }
    }
}

/// Pure decision helper determining whether a `confirmed_domestic_cloud` forced review that
/// flashed green on its initial A/B 204 pass has enough remaining budget within the same lease
/// to run one short confirmation continuation probe without re-entering the 10s `retry_due` gate.
fn should_run_confirmed_recheck_continuation(
    confirmed_domestic_cloud: bool,
    remaining_budget: Duration,
) -> bool {
    confirmed_domestic_cloud && remaining_budget >= CONFIRMED_RECHECK_MIN_REMAINING
}

pub(super) struct ForcedTickReport {
    pub outcome: PreAccelGuardTickOutcome,
    /// True ONLY when an explicit `requested` cross-cloud review completed an isolated A/B probe
    /// with independent backup coverage, confirmed `Comparison::ControlHealthy` AND post-probe
    /// live route/reference readback, and positively ruled out stale tunnels. Never set on
    /// `Untested`, `Incomplete`, lock contention, readback uncertainty, or control-only probes.
    pub verified_healthy_for_request: bool,
    /// Explicit proof for settling a pure `repeat_only_origin` request (`ControlHealthy` or
    /// post-readback-verified `AllComparedFailed`). Kept orthogonal to `verified_healthy_for_request`.
    pub repeat_review_proof: super::super::chain_runtime::RepeatReviewProof,
}

impl ForcedTickReport {
    fn from_outcome(outcome: PreAccelGuardTickOutcome) -> Self {
        Self {
            outcome,
            verified_healthy_for_request: false,
            repeat_review_proof: super::super::chain_runtime::RepeatReviewProof::None,
        }
    }
}

/// Verify that a concrete active domestic relay still matches the exact `:ri:live:...` carrier
/// identity embedded inside a `RelayWaveTicket`'s `route_fingerprint` using the structured parser
/// bounded by `:palb:` (preventing fallback drift, LB transitions, and `:`/`=` prefix collisions).
pub(super) fn wave_route_fingerprint_matches_relay(
    route_fingerprint: &str,
    relay: &PreAccelRelay,
    compiled_relay_name: &str,
) -> bool {
    let ep_fp = commands::preaccel_relay_endpoint_fingerprint(relay);
    super::super::policy::route_fingerprint_uses_concrete_relay(
        route_fingerprint,
        compiled_relay_name,
        Some((&relay.id, &ep_fp)),
    )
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
        && !state.is_relay_fault_quarantined(candidate, now)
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

fn classify_comparison_samples(
    planned_len: usize,
    require_backup: bool,
    samples: &[PathObservation],
) -> VerifyOutcome {
    let Some((control, alternatives)) = samples.split_first() else {
        return VerifyOutcome::Incomplete("empty_samples");
    };
    if let Some(comparison) = adjudicate(control, alternatives) {
        let has_independent_backup_coverage = planned_len >= 2
            && alternatives
                .iter()
                .any(|path| path.verified_route && path.both_ok.is_some());
        return VerifyOutcome::Decided {
            comparison,
            has_independent_backup_coverage,
        };
    }
    if !control.verified_route {
        return VerifyOutcome::Incomplete("control_route_unverified");
    }
    if control.both_ok != Some(false) {
        return VerifyOutcome::Incomplete("control_inconclusive");
    }
    if !require_backup || planned_len < 2 {
        return VerifyOutcome::Untested("no_independent_backup");
    }
    if samples.len() != planned_len {
        return VerifyOutcome::Incomplete("missing_planned_samples");
    }
    let all_verified_dual_failed = samples
        .iter()
        .all(|path| path.verified_route && path.both_ok == Some(false));
    if all_verified_dual_failed {
        VerifyOutcome::AllComparedFailed {
            compared_count: planned_len,
            compared_backup_names: alternatives.iter().map(|path| path.key.clone()).collect(),
        }
    } else {
        VerifyOutcome::Incomplete("partial_or_unverified_backup_samples")
    }
}

/// Cross-exit two-row corroboration gate protecting healthy domestic relays against collateral
/// misattribution when a single flapping exit (e.g. an intermittent upstream cluster) happens to
/// fail on `control` while passing on `backup` in one A/B pass.
///
/// - Any non-`Verified` primary outcome (`ControlHealthy`, `AllComparedFailed`, `Incomplete`,
///   `Untested`, `Busy`) passes through untouched with zero extra cost.
/// - When the primary row provisionally blames `control` (`Verified`), the witness row MUST:
///   1. Confirm `control` also `verified_route && both_ok == Some(false)` (if witness sees
///      `control` `both_ok == Some(true)`, the single-cloud blackhole claim is disproved!);
///   2. Agree on at least ONE common winning backup passing `verified_route && both_ok == Some(true)`
///      on BOTH rows, with `also_failed` intersected across both rows.
fn corroborate_sample_rows(
    planned_len: usize,
    require_backup: bool,
    primary_samples: &[PathObservation],
    witness_samples: &[PathObservation],
) -> VerifyOutcome {
    let primary_outcome = classify_comparison_samples(planned_len, require_backup, primary_samples);
    if !matches!(
        primary_outcome,
        VerifyOutcome::Decided {
            comparison: Comparison::Verified(_),
            ..
        }
    ) {
        return primary_outcome;
    }
    let Some((_, primary_alts)) = primary_samples.split_first() else {
        return VerifyOutcome::Incomplete("empty_samples");
    };
    let Some((witness_control, witness_alts)) = witness_samples.split_first() else {
        return VerifyOutcome::Incomplete("witness_empty_samples");
    };
    if witness_control.verified_route && witness_control.both_ok == Some(true) {
        return VerifyOutcome::Incomplete("witness_control_healthy_disproved_relay_fault");
    }
    if !witness_control.verified_route || witness_control.both_ok != Some(false) {
        return VerifyOutcome::Incomplete("witness_control_inconclusive");
    }
    let witness_by_key: HashMap<&str, &PathObservation> = witness_alts
        .iter()
        .map(|obs| (obs.key.as_str(), obs))
        .collect();
    let common_winner = primary_alts.iter().find_map(|p_obs| {
        if !(p_obs.verified_route && p_obs.both_ok == Some(true)) {
            return None;
        }
        let p_ms = p_obs.delay_ms?;
        let w_obs = witness_by_key.get(p_obs.key.as_str())?;
        if !(w_obs.verified_route && w_obs.both_ok == Some(true)) {
            return None;
        }
        let w_ms = w_obs.delay_ms?;
        Some((p_obs.key.clone(), p_ms.max(w_ms)))
    });
    let Some((winner_name, overseas_rtt_ms)) = common_winner else {
        let witness_all_failed = witness_samples.len() == planned_len
            && witness_samples
                .iter()
                .all(|obs| obs.verified_route && obs.both_ok == Some(false));
        return if witness_all_failed {
            VerifyOutcome::Incomplete("witness_all_compared_failed")
        } else {
            VerifyOutcome::Incomplete("witness_no_common_healthy_backup")
        };
    };
    let also_failed = primary_alts
        .iter()
        .filter(|p_obs| {
            p_obs.verified_route
                && p_obs.both_ok == Some(false)
                && witness_by_key
                    .get(p_obs.key.as_str())
                    .is_some_and(|w_obs| w_obs.verified_route && w_obs.both_ok == Some(false))
        })
        .map(|p_obs| p_obs.key.clone())
        .collect();
    VerifyOutcome::Decided {
        comparison: Comparison::Verified(VerifiedBackup {
            name: winner_name,
            overseas_rtt_ms,
            also_failed,
        }),
        has_independent_backup_coverage: true,
    }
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
    verify_with_retry_gate(
        st,
        guard,
        reference,
        control,
        backups,
        deadline,
        preempt_pool_maintenance,
        require_backup,
        false,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn verify_with_retry_gate(
    st: &AppState,
    guard: &mut PreAccelGuardState,
    reference: &ProxyNode,
    control: Candidate<'_>,
    backups: &[Candidate<'_>],
    deadline: Deadline,
    preempt_pool_maintenance: bool,
    require_backup: bool,
    bypass_retry_gate: bool,
) -> VerifyOutcome {
    if require_backup && backups.is_empty() {
        return VerifyOutcome::Untested("no_backup_relay");
    }
    let Some(sample_by) = comparison_deadline(deadline, Deadline::now()) else {
        return VerifyOutcome::Busy;
    };
    if (!bypass_retry_gate
        && !retry_due(
            guard.last_cross_cloud_start.as_ref(),
            control.name,
            Instant::now(),
        ))
        || busy(st)
    {
        return VerifyOutcome::Busy;
    }
    let (_, topology) = st.routing_snapshot();
    if !topology.matches_probe_relay(control.name, control.relay) {
        return VerifyOutcome::Untested("control_binding_mismatch");
    }
    let backups: Vec<_> = backups
        .iter()
        .copied()
        .filter(|cloud| topology.matches_probe_relay(cloud.name, cloud.relay))
        .collect();
    if require_backup && backups.is_empty() {
        return VerifyOutcome::Untested("no_matching_backup_binding");
    }
    let paths = comparison_paths(reference, control, &backups);
    let planned_len = paths.len();
    if planned_len == 0 || (require_backup && planned_len < 2) {
        return VerifyOutcome::Untested("insufficient_distinct_endpoints");
    }
    let (samples, lock_busy) =
        compare_paths_detailed_with_preempt(st, paths, sample_by, preempt_pool_maintenance).await;
    if lock_busy {
        return VerifyOutcome::Busy;
    }
    guard.last_cross_cloud_start = Some((control.name.to_owned(), Instant::now()));
    let primary_outcome = classify_comparison_samples(planned_len, require_backup, &samples);
    if !matches!(
        primary_outcome,
        VerifyOutcome::Decided {
            comparison: Comparison::Verified(_),
            ..
        }
    ) {
        return primary_outcome;
    }

    // Primary row provisionally blamed `control` for a single-cloud E2E blackhole: require
    // corroboration on a distinct physical-entry independent witness exit (or a debounced 2nd pass
    // on single-entry small pools) before writing `0.0/0.0` + pinning + 20m return inhibition.
    let Some(witness_sample_by) = comparison_deadline(deadline, Deadline::now()) else {
        return VerifyOutcome::Incomplete("witness_budget_exhausted");
    };
    let all_support_ipv6 =
        control.relay.supports_ipv6 && backups.iter().all(|b| b.relay.supports_ipv6);
    let witness_cursor = guard.relay_witness_cursor;
    guard.relay_witness_cursor = guard.relay_witness_cursor.wrapping_add(1);
    match reference::select_independent_witness_checked(st, reference, all_support_ipv6, witness_cursor)
    {
        Err(reference::WaveReferenceError::SnapshotUnavailable) => {
            return VerifyOutcome::Busy;
        }
        Ok(reference::IndependentWitnessChoice::PrimaryIneligible) => {
            return VerifyOutcome::Incomplete("witness_primary_ineligible");
        }
        Ok(reference::IndependentWitnessChoice::Picked(witness_ref)) => {
            let witness_paths = comparison_paths(&witness_ref.node, control, &backups);
            if witness_paths.len() < planned_len {
                return VerifyOutcome::Incomplete("witness_insufficient_paths");
            }
            let (witness_samples, witness_busy) = compare_paths_detailed_with_preempt(
                st,
                witness_paths,
                witness_sample_by,
                preempt_pool_maintenance,
            )
            .await;
            if witness_busy {
                return VerifyOutcome::Busy;
            }
            let corroborated =
                corroborate_sample_rows(planned_len, require_backup, &samples, &witness_samples);
            if matches!(
                corroborated,
                VerifyOutcome::Incomplete("witness_control_healthy_disproved_relay_fault")
            ) {
                st.log_app_event(
                    "info",
                    "国内提速",
                    &format!(
                        "国内中转单边黑洞初判经跨入口独立见证出口「{}」复核未获支持（现役中转「{}」经独立出口双源通畅），独立复核未支持中转故障，原因未定（参考出口「{}」），保持现役中转不误切",
                        witness_ref.node.name, control.name, reference.name
                    ),
                );
            }
            return corroborated;
        }
        Ok(reference::IndependentWitnessChoice::NoIndependentEligible) => {}
    }

    // Small single-entry pool fallback: run one debounced 2nd A/B pass on the same exit so
    // transient single-exit jitter cannot trip a 20m domestic relay blackhole.
    let remaining = deadline.saturating_duration_since(Deadline::now());
    if remaining < CONFIRMED_RECHECK_MIN_REMAINING {
        return VerifyOutcome::Incomplete("single_entry_recheck_budget_exhausted");
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let Some(recheck_sample_by) = comparison_deadline(deadline, Deadline::now()) else {
        return VerifyOutcome::Incomplete("single_entry_recheck_budget_exhausted");
    };
    let recheck_paths = comparison_paths(reference, control, &backups);
    let (recheck_samples, recheck_busy) = compare_paths_detailed_with_preempt(
        st,
        recheck_paths,
        recheck_sample_by,
        preempt_pool_maintenance,
    )
    .await;
    if recheck_busy {
        return VerifyOutcome::Busy;
    }
    corroborate_sample_rows(planned_len, require_backup, &samples, &recheck_samples)
}

/// Strictly bound cross-cloud A/B verification for a single-flight `RelayWaveTicket`.
///
/// Enforces:
/// - Strict `(group_id, node_id)` active direct `GlobalPreAccel` target selection (`select_for_wave`);
/// - Pre- and post-probe live controller confirmation (`confirms_route` + `confirms_reference`)
///   and exact `TopologyVersion` equality;
/// - No 550ms single-source quick shortcut and no pool-maintenance preemption;
/// - Explicit domestic single-hop positive proof + no recent `DIRECT` outage before certifying
///   `ControlHealthy` or `AllComparedFailed`.
#[allow(clippy::too_many_arguments)]
pub(super) async fn verify_wave_ticket(
    st: &AppState,
    cfg: &AppConfig,
    controller: Controller<'_>,
    guard: &mut PreAccelGuardState,
    ticket: &super::super::relay_wave_book::RelayWaveTicket,
    selected: &str,
    fallback_active: Option<&str>,
    control: Candidate<'_>,
    backups: &[Candidate<'_>],
    control_domestic_ok: bool,
    healthy_domestic_backup_names: &HashSet<String>,
) -> WaveVerifyResult {
    use super::super::relay_wave_book::{WaveReviewObservation, WaveReviewReceipt};

    let make_receipt = |observation: WaveReviewObservation| {
        WaveVerifyResult::Receipt(WaveReviewReceipt {
            ticket_seq: ticket.ticket_seq,
            at: Instant::now(),
            observation,
        })
    };
    if !st.is_routing_version(ticket.key.routing_version) {
        return make_receipt(WaveReviewObservation::Busy {
            probe_started: false,
        });
    }
    if !wave_route_fingerprint_matches_relay(
        &ticket.key.route_fingerprint,
        control.relay,
        control.name,
    ) {
        return make_receipt(WaveReviewObservation::Untested {
            reason: "relay_carrier_drifted",
        });
    }
    if backups.is_empty() {
        return make_receipt(WaveReviewObservation::Untested {
            reason: "no_backup_relay",
        });
    }
    let deadline = Deadline::now() + CONFIRMED_BUDGET;
    timeout_at(deadline, async {
        let wave_ref = match reference::select_for_wave(
            st,
            cfg,
            &ticket.key.group_id,
            &ticket.key.node_id,
            control.relay.supports_ipv6,
        ) {
            Ok(Some(wave_ref)) => wave_ref,
            Ok(None) => {
                return make_receipt(WaveReviewObservation::Untested {
                    reason: "reference_mismatch_or_ineligible",
                });
            }
            Err(reference::WaveReferenceError::SnapshotUnavailable) => {
                return make_receipt(WaveReviewObservation::Busy {
                    probe_started: false,
                });
            }
        };
        if !controller.confirms_route(selected, fallback_active).await
            || !controller.confirms_reference(&wave_ref.reference).await
            || !st.is_routing_version(ticket.key.routing_version)
        {
            return make_receipt(WaveReviewObservation::Busy {
                probe_started: false,
            });
        }
        let outcome = verify(
            st,
            guard,
            &wave_ref.reference.node,
            control,
            backups,
            deadline,
            false,
            true,
        )
        .await;
        if !st.is_routing_version(ticket.key.routing_version)
            || !controller.confirms_route(selected, fallback_active).await
            || !controller.confirms_reference(&wave_ref.reference).await
        {
            let started = !matches!(outcome, VerifyOutcome::Busy | VerifyOutcome::Untested(_));
            return make_receipt(WaveReviewObservation::Busy {
                probe_started: started,
            });
        }
        let has_direct_outage = st.has_local_network_suppression();
        match outcome {
            VerifyOutcome::Busy => make_receipt(WaveReviewObservation::Busy {
                probe_started: false,
            }),
            VerifyOutcome::Untested(reason) => {
                make_receipt(WaveReviewObservation::Untested { reason })
            }
            VerifyOutcome::Incomplete(reason) => {
                make_receipt(WaveReviewObservation::Incomplete { reason })
            }
            VerifyOutcome::Decided {
                comparison: Comparison::Verified(backup),
                ..
            } => {
                WaveVerifyResult::RelayBlackhole {
                    backup,
                    reference_node_name: wave_ref.reference.node.name.clone(),
                    reference_entry_key: commands::preaccel_exit_entry_host_key(
                        &wave_ref.reference.node,
                    ),
                    receipt: WaveReviewReceipt {
                        ticket_seq: ticket.ticket_seq,
                        at: Instant::now(),
                        observation: WaveReviewObservation::RelayFault {
                            active_relay_name: control.name.to_string(),
                        },
                    },
                }
            }
            VerifyOutcome::Decided {
                comparison: Comparison::ControlHealthy,
                ..
            } => {
                if !control_domestic_ok || has_direct_outage {
                    return make_receipt(WaveReviewObservation::Incomplete {
                        reason: "domestic_hop_or_direct_unhealthy",
                    });
                }
                make_receipt(WaveReviewObservation::ControlHealthy {
                    active_relay_name: control.name.to_string(),
                    reference_group_id: wave_ref.group_id,
                    reference_node_id: wave_ref.node_id,
                })
            }
            VerifyOutcome::AllComparedFailed {
                compared_count,
                compared_backup_names,
            } => {
                let any_backup_domestic_ok = !compared_backup_names.is_empty()
                    && compared_backup_names
                        .iter()
                        .any(|name| healthy_domestic_backup_names.contains(name));
                if !control_domestic_ok || !any_backup_domestic_ok || has_direct_outage {
                    return make_receipt(WaveReviewObservation::Incomplete {
                        reason: "domestic_hop_positive_proof_missing",
                    });
                }
                make_receipt(WaveReviewObservation::AllComparedFailed {
                    active_relay_name: control.name.to_string(),
                    reference_group_id: wave_ref.group_id,
                    reference_node_id: wave_ref.node_id,
                    compared_count,
                })
            }
        }
    })
    .await
    .unwrap_or_else(|_| {
        make_receipt(WaveReviewObservation::Incomplete {
            reason: "verify_budget_elapsed",
        })
    })
}

/// Outcome of concurrent end-to-end verification across EVERY active member inside a
/// multi-cloud `load-balance` pool (`⚖️ 预加速多云均衡` or a leave-one-out avoid subpool).
///
/// Prevents a silent E2E blackhole on a lower-RTT domestic cloud (e.g. HZ 39ms domestic 204
/// green yet 100% overseas blackhole) from escaping detection when `pick_worst_lb_member_name`
/// would otherwise only probe a higher-RTT healthy sibling (e.g. SH 42ms).
pub(super) enum LbVerifyOutcome {
    Busy,
    Inconclusive,
    AllHealthy,
    PartialBlackhole {
        /// LB members confirmed as E2E blackholes (`verified_route && both_ok == Some(false)`),
        /// corroborated on a distinct physical-entry witness (or debounced 2nd pass).
        failed_members: Vec<String>,
        /// Best E2E-verified healthy member name (fallback target when N=2 or avoid subpool absent).
        healthy_best_name: String,
        /// All LB members positively confirmed healthy across BOTH primary and witness E2E passes
        /// (sorted by lowest RTT first), used to ensure an avoid subpool never contains an unverified
        /// or already-quarantined member.
        healthy_members: Vec<String>,
        reference_node_name: String,
        reference_entry_key: Option<String>,
    },
}

/// Concurrently verify EVERY active physical-host member in an LB pool through the same overseas
/// reference exit (and corroborate any single/partial-cloud E2E blackhole via an independent
/// physical-entry witness exit before returning `PartialBlackhole`).
#[allow(clippy::too_many_arguments)]
pub(super) async fn verify_lb_members_e2e(
    st: &AppState,
    cfg: &AppConfig,
    controller: Controller<'_>,
    guard: &mut PreAccelGuardState,
    selected: &str,
    fallback_active: Option<&str>,
    lb_candidates: &[Candidate<'_>],
    expected_pool_len: usize,
    preempt_pool_maintenance: bool,
) -> LbVerifyOutcome {
    if lb_candidates.len() < 2 {
        return LbVerifyOutcome::Inconclusive;
    }
    let deadline = Deadline::now() + CONFIRMED_BUDGET;
    let all_support_ipv6 = lb_candidates.iter().all(|c| c.relay.supports_ipv6);
    timeout_at(deadline, async {
        let Some(reference) = reference::select(st, cfg, all_support_ipv6, false, None) else {
            return LbVerifyOutcome::Inconclusive;
        };
        if !controller.confirms_reference(&reference).await {
            return LbVerifyOutcome::Inconclusive;
        }
        let build_paths = |node: &ProxyNode| -> Vec<ProbePath> {
            let mut seen_eps: HashSet<String> = HashSet::new();
            lb_candidates
                .iter()
                .filter(|c| seen_eps.insert(relay_endpoint(c.relay)))
                .filter(|c| !is_ipv6_only_node(node) || c.relay.supports_ipv6)
                .map(|c| ProbePath {
                    key: c.name.to_owned(),
                    cloud: Some(c.relay.clone()),
                    front: None,
                    landing: node.clone(),
                })
                .collect()
        };
        let paths = build_paths(&reference.node);
        if paths.len() < 2 {
            return LbVerifyOutcome::Inconclusive;
        }
        let planned_len = paths.len();
        let Some(sample_by) = comparison_deadline(deadline, Deadline::now()) else {
            return LbVerifyOutcome::Inconclusive;
        };
        let (samples, lock_busy) =
            compare_paths_detailed_with_preempt(st, paths, sample_by, preempt_pool_maintenance)
                .await;
        if lock_busy {
            return LbVerifyOutcome::Busy;
        }
        let all_verified =
            samples.len() == planned_len && samples.iter().all(|s| s.verified_route);
        if !all_verified {
            return LbVerifyOutcome::Inconclusive;
        }
        let primary_failed: Vec<String> = samples
            .iter()
            .filter(|s| s.both_ok == Some(false))
            .map(|s| s.key.clone())
            .collect();
        let primary_healthy: Vec<(String, u64)> = samples
            .iter()
            .filter(|s| s.both_ok == Some(true))
            .map(|s| (s.key.clone(), s.delay_ms.unwrap_or(1)))
            .collect();
        if primary_failed.is_empty() && primary_healthy.len() == planned_len {
            if planned_len < expected_pool_len {
                return LbVerifyOutcome::Inconclusive;
            }
            if !controller.confirms_selection(selected).await
                || !controller.confirms_reference(&reference).await
            {
                return LbVerifyOutcome::Busy;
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
                return LbVerifyOutcome::Busy;
            }
            return LbVerifyOutcome::AllHealthy;
        }
        if primary_failed.is_empty() || primary_healthy.is_empty() {
            return LbVerifyOutcome::Inconclusive;
        }

        // Corroborate partial LB blackhole on a distinct physical-entry witness (or debounced 2nd pass)
        // so single-exit jitter can NEVER eject a healthy domestic cloud from the multi-cloud LB pool.
        let Some(witness_by) = comparison_deadline(deadline, Deadline::now()) else {
            return LbVerifyOutcome::Inconclusive;
        };
        let witness_cursor = guard.relay_witness_cursor;
        guard.relay_witness_cursor = guard.relay_witness_cursor.wrapping_add(1);
        let second_samples = match reference::select_independent_witness_checked(
            st,
            &reference.node,
            all_support_ipv6,
            witness_cursor,
        ) {
            Err(reference::WaveReferenceError::SnapshotUnavailable) => {
                return LbVerifyOutcome::Busy;
            }
            Ok(reference::IndependentWitnessChoice::PrimaryIneligible) => {
                return LbVerifyOutcome::Inconclusive;
            }
            Ok(reference::IndependentWitnessChoice::Picked(witness_ref)) => {
                let wpaths = build_paths(&witness_ref.node);
                if wpaths.len() < planned_len {
                    return LbVerifyOutcome::Inconclusive;
                }
                let (ws, wbusy) = compare_paths_detailed_with_preempt(
                    st,
                    wpaths,
                    witness_by,
                    preempt_pool_maintenance,
                )
                .await;
                if wbusy {
                    return LbVerifyOutcome::Busy;
                }
                ws
            }
            Ok(reference::IndependentWitnessChoice::NoIndependentEligible) => {
                let remaining = deadline.saturating_duration_since(Deadline::now());
                if remaining < CONFIRMED_RECHECK_MIN_REMAINING {
                    return LbVerifyOutcome::Inconclusive;
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
                let Some(recheck_by) = comparison_deadline(deadline, Deadline::now()) else {
                    return LbVerifyOutcome::Inconclusive;
                };
                let rpaths = build_paths(&reference.node);
                let (rs, rbusy) = compare_paths_detailed_with_preempt(
                    st,
                    rpaths,
                    recheck_by,
                    preempt_pool_maintenance,
                )
                .await;
                if rbusy {
                    return LbVerifyOutcome::Busy;
                }
                rs
            }
        };

        if second_samples.len() != planned_len || !second_samples.iter().all(|s| s.verified_route) {
            return LbVerifyOutcome::Inconclusive;
        }
        let confirmed_failed: Vec<String> = primary_failed
            .into_iter()
            .filter(|name| {
                second_samples
                    .iter()
                    .any(|s| s.key == *name && s.both_ok == Some(false))
            })
            .collect();
        let mut confirmed_healthy: Vec<(String, u64)> = primary_healthy
            .into_iter()
            .filter_map(|(name, rtt1)| {
                let rtt2 = second_samples
                    .iter()
                    .find(|s| s.key == name && s.both_ok == Some(true))
                    .map(|s| s.delay_ms.unwrap_or(rtt1))?;
                Some((name, rtt1.min(rtt2)))
            })
            .collect();
        if confirmed_failed.is_empty() || confirmed_healthy.is_empty() {
            return LbVerifyOutcome::Inconclusive;
        }
        if !controller.confirms_selection(selected).await
            || !controller.confirms_reference(&reference).await
        {
            return LbVerifyOutcome::Busy;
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
            return LbVerifyOutcome::Busy;
        }
        confirmed_healthy.sort_by_key(|(_, rtt)| *rtt);
        let healthy_members: Vec<String> = confirmed_healthy
            .iter()
            .map(|(name, _)| name.clone())
            .collect();
        let healthy_best_name = healthy_members[0].clone();
        LbVerifyOutcome::PartialBlackhole {
            failed_members: confirmed_failed,
            healthy_best_name,
            healthy_members,
            reference_entry_key: reference
                .is_active_route_entry
                .then(|| commands::preaccel_exit_entry_host_key(&reference.node))
                .flatten(),
            reference_node_name: reference.node.name,
        }
    })
    .await
    .unwrap_or(LbVerifyOutcome::Inconclusive)
}

/// Run one bounded, isolated dual-origin E2E probe on a previously quarantined domestic relay
/// whose 10–15 minute quarantine window has elapsed, paired with the currently active healthy
/// domestic cloud (`active_control`) on the SAME overseas exit so transient overseas exit hiccups
/// never falsely extend quarantine on a healthy domestic cloud.
pub(super) async fn verify_quarantined_relay_e2e_recovery(
    st: &AppState,
    cfg: &AppConfig,
    candidate: Candidate<'_>,
    active_control: Option<Candidate<'_>>,
) -> Option<bool> {
    let deadline = Deadline::now() + BUDGET;
    timeout_at(deadline, async {
        let both_ipv6 = candidate.relay.supports_ipv6
            && active_control.is_none_or(|c| c.relay.supports_ipv6);
        let reference = reference::select(st, cfg, both_ipv6, false, None)?;
        if is_ipv6_only_node(&reference.node) && !candidate.relay.supports_ipv6 {
            return None;
        }
        let mut paths = vec![ProbePath {
            key: candidate.name.to_owned(),
            cloud: Some(candidate.relay.clone()),
            front: None,
            landing: reference.node.clone(),
        }];
        if let Some(ctrl) = active_control
            && normalize_relay_endpoint(&ctrl.relay.server, ctrl.relay.port)
                != normalize_relay_endpoint(&candidate.relay.server, candidate.relay.port)
        {
            paths.push(ProbePath {
                key: ctrl.name.to_owned(),
                cloud: Some(ctrl.relay.clone()),
                front: None,
                landing: reference.node.clone(),
            });
        }
        let sample_by = comparison_deadline(deadline, Deadline::now())?;
        let (samples, lock_busy) =
            compare_paths_detailed_with_preempt(st, paths, sample_by, false).await;
        if lock_busy {
            return None;
        }
        let obs = samples.first()?;
        if !obs.verified_route {
            return None;
        }
        if obs.both_ok == Some(false) {
            // Only blame & extend quarantine when an independent active control relay concurrently
            // succeeded on the SAME overseas exit (proving the exit itself is alive).
            let control_alive = samples
                .get(1)
                .is_some_and(|c| c.verified_route && c.both_ok == Some(true));
            return control_alive.then_some(false);
        }
        obs.both_ok
    })
    .await
    .ok()
    .flatten()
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
    let deadline = Deadline::now() + CONFIRMED_BUDGET;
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
            VerifyOutcome::Untested(_)
            | VerifyOutcome::Incomplete(_)
            | VerifyOutcome::AllComparedFailed { .. } => {
                return OrdinaryVerifyOutcome::Inconclusive;
            }
            VerifyOutcome::Decided { comparison, .. } => comparison,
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
        // Never pre-exclude reachable >=60ms / degraded rescue candidates based solely on domestic
        // samples: strict `<60ms` clean relays are strictly prioritized first in
        // `check_switch_destination` (after real topology/IPv6 compatibility filtering), while
        // rescue relays remain available in the same probe budget if strict relays fail IPv6 or E2E!
        return super::is_sample_eligible_backup(sample, faulty_fb_head, None, None, false);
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
/// strict `<60ms` clean relays precede uninhibited rescue relays, which precede inhibited relays).
///
/// Guarantees bounded fairness within fixed `max_slots` without ever degrading strict priority:
/// - In `DIRECT` recovery (`is_direct_recovery == true`) when `sorted_candidates.len() > max_slots`:
///   reserves 1 tail slot for the highest-priority uninhibited rescue candidate (if any exists
///   beyond the strict prefix) AND 1 final tail slot for the top inhibited fallback candidate (if
///   any exists and `max_slots >= 3`), while rotating overflow buckets by `rotation_cursor` across
///   consecutive failed DIRECT-recovery ticks so every reachable relay in large pools gets E2E
///   verification within bounded ticks!
/// - Outside `DIRECT` recovery: preserves the existing final-slot reservation for the top
///   inhibited fallback candidate.
fn select_bounded_destination_candidates_with_rescue<'a>(
    sorted_candidates: &'a [&'a super::RelayLiveSample],
    inhibited_return_relay_names: &HashSet<String>,
    max_slots: usize,
    is_direct_recovery: bool,
    rotation_cursor: usize,
) -> Vec<&'a super::RelayLiveSample> {
    if max_slots == 0 || sorted_candidates.len() <= max_slots {
        return sorted_candidates.to_vec();
    }
    if !is_direct_recovery {
        let first_inhibited_pos = sorted_candidates
            .iter()
            .position(|s| inhibited_return_relay_names.contains(&s.proxy_name));
        return match first_inhibited_pos {
            Some(pos) if pos >= max_slots && max_slots >= 2 => {
                let mut picked: Vec<&super::RelayLiveSample> =
                    sorted_candidates[..(max_slots - 1)].to_vec();
                picked.push(sorted_candidates[pos]);
                picked
            }
            _ => sorted_candidates[..max_slots].to_vec(),
        };
    }

    let is_rescue = |s: &super::RelayLiveSample| -> bool {
        super::sample_health_tier(s) > 0
            || s.live_delay_ms
                .is_none_or(|ms| ms >= super::PREACCEL_GUARD_HEALTHY_BACKUP_MAX_MS)
    };
    let mut strict_uninhibited: Vec<&super::RelayLiveSample> = Vec::new();
    let mut rescue_uninhibited: Vec<&super::RelayLiveSample> = Vec::new();
    let mut inhibited: Vec<&super::RelayLiveSample> = Vec::new();
    for &cand in sorted_candidates {
        if inhibited_return_relay_names.contains(&cand.proxy_name) {
            inhibited.push(cand);
        } else if is_rescue(cand) {
            rescue_uninhibited.push(cand);
        } else {
            strict_uninhibited.push(cand);
        }
    }
    let pick_rotated = |bucket: &[&'a super::RelayLiveSample], count: usize| -> Vec<&'a super::RelayLiveSample> {
        if count == 0 || bucket.is_empty() {
            return Vec::new();
        }
        let n = bucket.len();
        let take = count.min(n);
        let start = if n > take { rotation_cursor % n } else { 0 };
        (0..take).map(|i| bucket[(start + i) % n]).collect()
    };

    let reserve_inhibited = usize::from(!inhibited.is_empty() && max_slots >= 2);
    let reserve_rescue = usize::from(
        !rescue_uninhibited.is_empty() && max_slots >= (2 + reserve_inhibited),
    );
    let strict_cap = max_slots.saturating_sub(reserve_rescue + reserve_inhibited);
    let mut picked_strict = pick_rotated(&strict_uninhibited, strict_cap);
    let remaining_after_strict = max_slots.saturating_sub(picked_strict.len());
    let rescue_cap = remaining_after_strict.saturating_sub(reserve_inhibited);
    let mut picked_rescue = pick_rotated(&rescue_uninhibited, rescue_cap);
    let remaining_after_rescue = max_slots.saturating_sub(picked_strict.len() + picked_rescue.len());
    let mut picked_inhibited = pick_rotated(&inhibited, remaining_after_rescue);

    // If strict had fewer than `strict_cap` and rescue/inhibited still left spare capacity, fill
    // any remaining slots from whichever unpicked elements remain (preserving tier ordering).
    let mut picked = Vec::with_capacity(max_slots);
    picked.append(&mut picked_strict);
    picked.append(&mut picked_rescue);
    picked.append(&mut picked_inhibited);
    picked
}

#[cfg(test)]
fn select_bounded_destination_candidates<'a>(
    sorted_candidates: &'a [&'a super::RelayLiveSample],
    inhibited_return_relay_names: &HashSet<String>,
    max_slots: usize,
) -> Vec<&'a super::RelayLiveSample> {
    select_bounded_destination_candidates_with_rescue(
        sorted_candidates,
        inhibited_return_relay_names,
        max_slots,
        false,
        0,
    )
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
        let check_now = Instant::now();
        let is_direct_recovery = snapshot.select_target.eq_ignore_ascii_case("DIRECT")
            || fallback_raw.is_some_and(|n| n.eq_ignore_ascii_case("DIRECT"));
        let active_is_hard_faulty = snapshot.effective_relay_name.as_deref().is_some_and(|name| {
            snapshot
                .samples
                .iter()
                .find(|s| s.proxy_name == name)
                .is_none_or(|s| {
                    s.live_delay_ms.is_none()
                        || s.e2e_blackhole
                        || previous.is_relay_e2e_blackholed(&s.proxy_name, check_now)
                })
        });
        let mut options = snapshot
            .samples
            .iter()
            .filter(|sample| {
                eligible_replacement(snapshot, sample)
                    && backup_allowed(previous, &sample.proxy_name, check_now)
            })
            .collect::<Vec<_>>();
        if options.is_empty()
            && (is_direct_recovery || active_is_hard_faulty)
            && (previous.is_cooldown_elapsed(check_now) || previous.last_switch_was_restore)
        {
            // Last-resort E2E rescue verification: when every non-blackholed candidate is absent
            // while the active relay is hard-failed/blackholed (or recovering from DIRECT) and the
            // 120s anti-ping-pong cooldown has elapsed, allow domestically-reachable quarantined
            // relays to undergo live dual-source E2E verification before committing any switch.
            options = snapshot
                .samples
                .iter()
                .filter(|sample| {
                    super::is_sample_eligible_backup_with_blackhole_rescue(
                        sample,
                        snapshot.effective_relay_name.as_deref(),
                        None,
                        None,
                        false,
                        true,
                    )
                })
                .collect::<Vec<_>>();
        }
        options.sort_by(|left, right| {
            // Two-tier candidate ordering: always prefer uninhibited relays for the active exit
            // ahead of relays currently under per-exit return inhibition, then clean health tier,
            // then strict `< 60ms` domestic delay tier before slower rescue relays, while keeping
            // rescue relays in the candidate list so DIRECT escape never deadlocks when strict
            // candidates fail IPv6 compatibility or E2E verification.
            let left_slow = left
                .live_delay_ms
                .is_none_or(|ms| ms >= super::PREACCEL_GUARD_HEALTHY_BACKUP_MAX_MS);
            let right_slow = right
                .live_delay_ms
                .is_none_or(|ms| ms >= super::PREACCEL_GUARD_HEALTHY_BACKUP_MAX_MS);
            inhibited_return_relay_names
                .contains(&left.proxy_name)
                .cmp(&inhibited_return_relay_names.contains(&right.proxy_name))
                .then_with(|| {
                    super::sample_health_tier(left).cmp(&super::sample_health_tier(right))
                })
                .then_with(|| left_slow.cmp(&right_slow))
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
        let bounded = select_bounded_destination_candidates_with_rescue(
            &probeable_options,
            inhibited_return_relay_names,
            MAX_RELAYS_PROBED_PER_TICK,
            is_direct_recovery,
            previous.direct_recovery_e2e_cursor,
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

#[cfg(test)]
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
pub(super) fn compare_forced_alternatives_with_debounce_and_inhibit(
    left: &Candidate<'_>,
    right: &Candidate<'_>,
    debouncing_relay_ids: &HashSet<String>,
    inhibited_return_relay_names: &HashSet<String>,
) -> std::cmp::Ordering {
    compare_forced_alternatives_with_host_diversity(
        left,
        right,
        debouncing_relay_ids,
        inhibited_return_relay_names,
        None,
    )
}

/// Rank forced failover backup candidates with cross-physical-host diversity:
/// when `departed_host_key` is provided (e.g. departing a failing Hangzhou host), healthy
/// non-inhibited relays on a DIFFERENT physical host (e.g. Shanghai) strictly precede same-host
/// secondary protocols so single-city / single-host outages cut directly across clouds.
pub(super) fn compare_forced_alternatives_with_host_diversity(
    left: &Candidate<'_>,
    right: &Candidate<'_>,
    debouncing_relay_ids: &HashSet<String>,
    inhibited_return_relay_names: &HashSet<String>,
    departed_host_key: Option<&str>,
) -> std::cmp::Ordering {
    let left_same_host = departed_host_key
        .filter(|k| !k.is_empty())
        .is_some_and(|k| normalize_relay_host_key(&left.relay.server) == k);
    let right_same_host = departed_host_key
        .filter(|k| !k.is_empty())
        .is_some_and(|k| normalize_relay_host_key(&right.relay.server) == k);
    inhibited_return_relay_names
        .contains(left.name)
        .cmp(&inhibited_return_relay_names.contains(right.name))
        .then_with(|| {
            forced_candidate_health_tier(left.relay, debouncing_relay_ids)
                .cmp(&forced_candidate_health_tier(right.relay, debouncing_relay_ids))
        })
        .then_with(|| forced_relay_delay_tier(left.relay).cmp(&forced_relay_delay_tier(right.relay)))
        .then_with(|| left_same_host.cmp(&right_same_host))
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
) -> ForcedTickReport {
    guard.cross_cloud_retry_pending = false;
    if busy(st) {
        guard.cross_cloud_retry_pending = true;
        return ForcedTickReport::from_outcome(PreAccelGuardTickOutcome::Noop);
    }
    let confirmed_domestic_cloud = requested
        .is_some_and(|req| req.confirmed_domestic_cloud && req.stale_suspected_at.is_none());
    let budget = CONFIRMED_BUDGET;
    let deadline = Deadline::now() + budget;
    let version = st.routing_snapshot().0;
    let update_action = |action| {
        if let Some(target) = requested {
            if !target.attribution_ids.is_empty() {
                for aid in &target.attribution_ids {
                    st.chain_runtime
                        .record_action_by_id(&st.paths.runtime_dir, aid, action);
                }
            } else {
                st.chain_runtime.record_action(
                    &st.paths.runtime_dir,
                    version,
                    &target.node_id,
                    action,
                );
            }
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
            return ForcedEvidence::RetryPending;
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
        let current_throughput_versions: HashMap<String, u64> = lookup
            .values()
            .map(|relay| {
                (
                    relay.id.clone(),
                    st.snapshot_relay_health_row_version(&relay.id).0,
                )
            })
            .collect();
        let prune_now = Instant::now();
        guard.prune_e2e_blackholes_with_recovery(
            prune_now,
            &current_dial_keys,
            &lookup,
            &current_throughput_versions,
            &debouncing_relay_ids,
        );
        guard.prune_fault_quarantines_with_recovery(
            prune_now,
            &current_dial_keys,
            &lookup,
            &current_throughput_versions,
            &debouncing_relay_ids,
        );
        let Some(selector) = controller.get(PREACCEL_SELECT_GROUP).await else {
            return ForcedEvidence::RetryPending;
        };
        if !super::group_members_semantically_consistent(&selector) {
            return ForcedEvidence::RetryPending;
        }
        let Some(selected) = selector.now else {
            return ForcedEvidence::RetryPending;
        };
        let fallback = if selected == PREACCEL_FALLBACK_GROUP {
            let Some(fb) = controller.get(PREACCEL_FALLBACK_GROUP).await.and_then(|g| g.now) else {
                return ForcedEvidence::RetryPending;
            };
            Some(fb)
        } else {
            None
        };
        let active_lb_group_name = fallback
            .as_deref()
            .filter(|name| is_preaccel_lb_group_name(name))
            .or_else(|| is_preaccel_lb_group_name(&selected).then_some(selected.as_str()));
        let active_is_lb_forced = active_lb_group_name.is_some();
        let mut active_lb_pool_members_forced: Vec<String> = Vec::new();
        let current = if let Some(lb_name) = active_lb_group_name {
            let Some(lb_group) = controller.get(lb_name).await else {
                return ForcedEvidence::RetryPending;
            };
            if !super::group_members_semantically_consistent(&lb_group) {
                return ForcedEvidence::RetryPending;
            }
            let members = lb_group.all;
            active_lb_pool_members_forced = members
                .iter()
                .filter(|m| !is_control_proxy_entry(m))
                .cloned()
                .collect();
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
        } else {
            match fallback.as_deref() {
                Some(current) => current.to_owned(),
                None => selected.clone(),
            }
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
        let forced_now = Instant::now();
        let mut inhibited_return_relay_names = super::resolve_inhibited_return_relay_names(
            st,
            version,
            &lookup,
            forced_now,
            false,
        );
        for q_name in guard.fault_quarantined_relays.keys() {
            if guard.is_relay_fault_quarantined(q_name, forced_now) {
                inhibited_return_relay_names.insert(q_name.clone());
            }
        }
        let mut alternatives: Vec<_> = selector
            .all
            .iter()
            .filter_map(|name| {
                if is_control_proxy_entry(name)
                    || name == &current
                    || !backup_allowed(guard, name, forced_now)
                {
                    return None;
                }
                Some(Candidate {
                    name,
                    relay: *lookup.get(name)?,
                })
            })
            .collect();
        if alternatives.is_empty()
            && (guard.is_cooldown_elapsed(forced_now) || guard.last_switch_was_restore)
        {
            alternatives = selector
                .all
                .iter()
                .filter_map(|name| {
                    if is_control_proxy_entry(name) || name == &current {
                        return None;
                    }
                    Some(Candidate {
                        name,
                        relay: *lookup.get(name)?,
                    })
                })
                .collect();
        }
        let departed_host_key = normalize_relay_host_key(&control.relay.server);
        alternatives.sort_by(|left, right| {
            compare_forced_alternatives_with_host_diversity(
                left,
                right,
                &debouncing_relay_ids,
                &inhibited_return_relay_names,
                (!departed_host_key.is_empty()).then_some(departed_host_key.as_str()),
            )
        });
        let reference = match reference::select_with_error(
            st,
            cfg,
            control.relay.supports_ipv6,
            true,
            requested.map(|request| request.node_id.as_str()),
        ) {
            Ok(Some(reference)) => reference,
            Ok(None) => return ForcedEvidence::NotCloudFault,
            Err(reference::WaveReferenceError::SnapshotUnavailable) => {
                return ForcedEvidence::RetryPending;
            }
        };
        match controller.confirms_reference_detailed(&reference).await {
            Some(true) => {}
            Some(false) => return ForcedEvidence::NotCloudFault,
            None => return ForcedEvidence::RetryPending,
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
                    && !active_is_lb_forced
            })
            .map(|alert| alert.triggered_at);
        let hint_io_report = requested
            .and_then(|request| request.stale_suspected_at)
            .filter(|at| {
                at.elapsed() <= super::super::WATCHDOG_RELAY_DIAL_ALERT_TTL
                    && !active_is_lb_forced
            });
        // When an explicit per-exit stale hint is present alongside an older repeated-I/O alert,
        // NEVER narrow the stale exclusion cutoff to the older alert timestamp: use `max(alert,
        // hint)` so any connection opened between the older alert and the current hint stays
        // covered as a pre-existing tunnel for THIS request!
        let (io_report, from_stale_hint) = match (alert_io_report, hint_io_report) {
            (Some(alert_at), Some(hint_at)) => (Some(alert_at.max(hint_at)), true),
            (Some(alert_at), None) => (Some(alert_at), false),
            (None, Some(hint_at)) => (Some(hint_at), true),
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
            let outcome = live_control_status(
                controller.client,
                &url,
                controller.secret,
                deadline - ROUTE_RECHECK_RESERVE,
            )
            .await;
            Some((reported, outcome))
        };
        let mut sampled_identities: HashMap<
            String,
            (
                String,
                catcloud_core::storage::PreAccelRelayDialIdentity,
                bool,
            ),
        > = HashMap::with_capacity(1 + alternatives.len());
        sampled_identities.insert(
            control.name.to_string(),
            (
                control.relay.id.clone(),
                catcloud_core::storage::PreAccelRelayDialIdentity::from_relay(control.relay),
                catcloud_core::preaccel::generator::is_relay_throughput_collapsed(control.relay),
            ),
        );
        for alt in &alternatives {
            sampled_identities.insert(
                alt.name.to_string(),
                (
                    alt.relay.id.clone(),
                    catcloud_core::storage::PreAccelRelayDialIdentity::from_relay(alt.relay),
                    catcloud_core::preaccel::generator::is_relay_throughput_collapsed(alt.relay),
                ),
            );
        }
        let (mut verify_outcome, live_control_check) = tokio::join!(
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
        // When isolated three-tier attribution already confirmed a domestic-cloud outage yet the
        // first 204 A/B pass briefly flashed green under intermittent packet loss, run ONE short
        // same-lease continuation confirmation (bypassing the 10s `retry_due` gate under the same
        // absolute `deadline`) so an intermittent blackhole is caught immediately instead of
        // waiting minutes for the next cycle.
        if matches!(
            verify_outcome,
            VerifyOutcome::Decided {
                comparison: Comparison::ControlHealthy,
                ..
            }
        ) && should_run_confirmed_recheck_continuation(
            confirmed_domestic_cloud,
            deadline.saturating_duration_since(Deadline::now()),
        ) && st.is_routing_version(version)
            && !busy(st)
        {
            tokio::time::sleep(CONFIRMED_RECHECK_DELAY).await;
            if st.is_routing_version(version) && !busy(st) {
                let recheck = verify_with_retry_gate(
                    st,
                    guard,
                    &reference.node,
                    control,
                    &alternatives,
                    deadline,
                    true,
                    require_backup,
                    true,
                )
                .await;
                if matches!(
                    recheck,
                    VerifyOutcome::Decided {
                        comparison: Comparison::Verified(_),
                        ..
                    }
                ) {
                    verify_outcome = recheck;
                }
            }
        }
        let avoid_upgrade_candidate: Option<(String, Vec<String>)> =
            if active_lb_group_name == Some(PREACCEL_LB_GROUP)
                && active_lb_pool_members_forced.len() >= 3
                && active_lb_pool_members_forced.iter().any(|m| m == &current)
            {
                let avoid_name = preaccel_lb_avoid_group_name(&current);
                let remaining: Vec<String> = active_lb_pool_members_forced
                    .iter()
                    .filter(|m| m.as_str() != current.as_str())
                    .cloned()
                    .collect();
                let all_clean = remaining.len() >= 2
                    && selector.all.iter().any(|m| m == &avoid_name)
                    && remaining.iter().all(|m| {
                        backup_allowed(guard, m, forced_now)
                            && !inhibited_return_relay_names.contains(m.as_str())
                            && lookup.get(m.as_str()).is_some_and(|r| {
                                !debouncing_relay_ids.contains(&r.id)
                                    && !is_relay_throughput_degraded(r)
                            })
                    });
                all_clean.then_some((avoid_name, remaining))
            } else {
                None
            };
        match verify_outcome {
            VerifyOutcome::Busy => ForcedEvidence::RetryPending,
            VerifyOutcome::Untested(_) | VerifyOutcome::Incomplete(_) => {
                ForcedEvidence::NotCloudFault
            }
            VerifyOutcome::AllComparedFailed {
                compared_backup_names,
                ..
            } => {
                let eligible_for_repeat_proof = requested.is_some_and(|req| {
                    req.repeat_only_origin
                        && req.stale_suspected_at.is_none()
                        && !req.confirmed_domestic_cloud
                        && reference.is_active_route_entry
                        && reference.node.id == req.node_id
                });
                if eligible_for_repeat_proof && !confirmed_domestic_cloud && !compared_backup_names.is_empty() {
                    ForcedEvidence::AllComparedFailedReady {
                        selected,
                        fallback,
                        reference,
                        control_name: current,
                        compared_backup_names,
                    }
                } else {
                    ForcedEvidence::NotCloudFault
                }
            }
            VerifyOutcome::Decided {
                comparison,
                has_independent_backup_coverage,
            } => ForcedEvidence::Ready {
                selected,
                fallback,
                current,
                reference,
                comparison,
                has_independent_backup_coverage,
                frozen,
                live_control_check,
                from_stale_hint,
                sampled_identities,
                avoid_upgrade_candidate,
            },
        }
    })
    .await
    .unwrap_or(ForcedEvidence::RetryPending);
    if !st.is_routing_version(version) {
        return ForcedTickReport::from_outcome(PreAccelGuardTickOutcome::Noop);
    }
    let ForcedEvidence::Ready {
        selected,
        fallback,
        current,
        reference,
        comparison,
        has_independent_backup_coverage,
        frozen,
        live_control_check,
        from_stale_hint,
        sampled_identities,
        avoid_upgrade_candidate,
    } = evidence
    else {
        match evidence {
            ForcedEvidence::RetryPending => {
                guard.cross_cloud_retry_pending = true;
            }
            ForcedEvidence::NotCloudFault => {
                update_action("cloud_not_blamed");
                if confirmed_domestic_cloud {
                    // Never let an older periodic E2E timestamp mask follow-up checks after an
                    // inconclusive/incomplete re-check of a confirmed domestic-cloud outage.
                    guard.last_e2e_verify_at = None;
                    st.request_active_relay_throughput_audit(None, false);
                }
            }
            ForcedEvidence::AllComparedFailedReady {
                selected,
                fallback,
                reference,
                control_name,
                compared_backup_names,
            } => {
                // Positive domestic single-hop proof before certifying `AllComparedFailed` so a
                // transient host/ISP drop can never be misclassified as an exit-side failure.
                let probe_url = cfg.preaccel.probe_url.trim();
                let domestic_url = if probe_url.is_empty() {
                    catcloud_core::preaccel::DEFAULT_DOMESTIC_204_FALLBACK
                } else {
                    probe_url
                };
                let domestic_positive = timeout_at(deadline, async {
                    if st.has_local_network_suppression() {
                        return false;
                    }
                    let control_ok = matches!(
                        super::probe_relay_domestic_outcome(
                            controller.client,
                            controller.host,
                            controller.port,
                            controller.secret,
                            &control_name,
                            domestic_url,
                            1500,
                        )
                        .await,
                        super::DomesticProbeOutcome::Healthy(_)
                    );
                    if !control_ok {
                        return false;
                    }
                    for bname in &compared_backup_names {
                        if matches!(
                            super::probe_relay_domestic_outcome(
                                controller.client,
                                controller.host,
                                controller.port,
                                controller.secret,
                                bname,
                                domestic_url,
                                1500,
                            )
                            .await,
                            super::DomesticProbeOutcome::Healthy(_)
                        ) {
                            return true;
                        }
                    }
                    false
                })
                .await
                .unwrap_or(false);
                if !domestic_positive {
                    update_action("cloud_not_blamed");
                    return ForcedTickReport::from_outcome(PreAccelGuardTickOutcome::Noop);
                }
                let Ok(_config_guard) = st.config_transition_lock.try_lock() else {
                    guard.cross_cloud_retry_pending = true;
                    return ForcedTickReport::from_outcome(PreAccelGuardTickOutcome::Noop);
                };
                let current_route: Option<bool> = timeout_at(deadline, async {
                    if !st.is_routing_version(version)
                        || st.shutting_down.load(Ordering::SeqCst)
                        || st.has_local_network_suppression()
                    {
                        return Some(false);
                    }
                    if busy(st) {
                        return None;
                    }
                    match controller.confirms_selection_detailed(&selected).await {
                        Some(true) => {}
                        other => return other,
                    }
                    match controller.confirms_reference_detailed(&reference).await {
                        Some(true) => {}
                        other => return other,
                    }
                    if let Some(expected) = fallback.as_deref() {
                        let info = controller.get(PREACCEL_FALLBACK_GROUP).await?;
                        let now = info.now.as_deref()?;
                        return Some(now == expected);
                    }
                    Some(true)
                })
                .await
                .ok()
                .flatten();
                if !st.is_routing_version(version)
                    || st.shutting_down.load(Ordering::SeqCst)
                    || st.has_local_network_suppression()
                {
                    return ForcedTickReport::from_outcome(PreAccelGuardTickOutcome::Noop);
                }
                match current_route {
                    Some(true) if !busy(st) => {
                        update_action("cloud_not_blamed");
                        return ForcedTickReport {
                            outcome: PreAccelGuardTickOutcome::Noop,
                            verified_healthy_for_request: false,
                            repeat_review_proof:
                                super::super::chain_runtime::RepeatReviewProof::AllComparedFailed,
                        };
                    }
                    None | Some(true) => {
                        guard.cross_cloud_retry_pending = true;
                        return ForcedTickReport::from_outcome(PreAccelGuardTickOutcome::Noop);
                    }
                    Some(false) => {
                        update_action("cloud_not_blamed");
                        return ForcedTickReport::from_outcome(PreAccelGuardTickOutcome::Noop);
                    }
                }
            }
            ForcedEvidence::Ready { .. } => unreachable!(),
        }
        return ForcedTickReport::from_outcome(PreAccelGuardTickOutcome::Noop);
    };
    let Ok(config_guard) = st.config_transition_lock.try_lock() else {
        guard.cross_cloud_retry_pending = true;
        return ForcedTickReport::from_outcome(PreAccelGuardTickOutcome::Noop);
    };
    // Distinguish confirmed route drift (`Some(false)`) from transient controller timeout/read
    // error or transient `busy(st)` (probe/switch lock, non-shutdown) (`None` -> retry within
    // bounded 15s window instead of dropping a verified hit).
    let current_route: Option<bool> = timeout_at(deadline, async {
        if !st.is_routing_version(version) || st.shutting_down.load(Ordering::SeqCst) {
            return Some(false);
        }
        if busy(st) {
            return None;
        }
        match controller.confirms_selection_detailed(&selected).await {
            Some(true) => {}
            other => return other,
        }
        match controller.confirms_reference_detailed(&reference).await {
            Some(true) => {}
            other => return other,
        }
        if let Some(expected) = fallback.as_deref() {
            let info = controller.get(PREACCEL_FALLBACK_GROUP).await?;
            let now = info.now.as_deref()?;
            return Some(now == expected);
        }
        Some(true)
    })
    .await
    .ok()
    .flatten();
    if !st.is_routing_version(version) || st.shutting_down.load(Ordering::SeqCst) {
        return ForcedTickReport::from_outcome(PreAccelGuardTickOutcome::Noop);
    }
    match current_route {
        Some(true) if !busy(st) => {}
        None | Some(true) => {
            guard.cross_cloud_retry_pending = true;
            return ForcedTickReport::from_outcome(PreAccelGuardTickOutcome::Noop);
        }
        Some(false) => {
            return ForcedTickReport::from_outcome(PreAccelGuardTickOutcome::Noop);
        }
    }

    let now = Instant::now();
    let stale_check_required = requested.is_some_and(|req| req.stale_suspected_at.is_some());
    let Comparison::Verified(verified) = comparison else {
        drop(config_guard);
        if confirmed_domestic_cloud {
            // An isolated three-tier attribution already proved this domestic cloud failed while
            // an alternate cloud succeeded. A brief 204 flash-green under intermittent packet loss
            // must NEVER stamp 4-minute healthy E2E immunity (and must clear any pre-existing
            // periodic timestamp that would otherwise mask the next 45s follow-up tick), while
            // queuing a budgeted active-relay throughput audit.
            guard.last_e2e_verify_at = None;
            st.request_active_relay_throughput_audit(Some(current.clone()), false);
            st.log_app_event(
                "info",
                "国内提速",
                &format!(
                    "已实锤跨云黑洞的现役中转「{current}」短时复测 204 闪绿，不写入 E2E 冷却免疫，已触发定向吞吐复核并交由下轮常规巡检持续追踪"
                ),
            );
        } else {
            guard.last_e2e_verify_at = Some(now);
        }
        match live_control_check {
            None => {
                update_action("fresh_control_healthy");
                let verified_healthy = can_certify_forced_healthy_clearance_with_origin(
                    requested.is_some(),
                    has_independent_backup_coverage,
                    stale_check_required,
                    confirmed_domestic_cloud,
                    None,
                    None,
                );
                return ForcedTickReport {
                    outcome: PreAccelGuardTickOutcome::Noop,
                    verified_healthy_for_request: verified_healthy,
                    repeat_review_proof: if verified_healthy {
                        super::super::chain_runtime::RepeatReviewProof::ControlHealthy
                    } else {
                        super::super::chain_runtime::RepeatReviewProof::None
                    },
                };
            }
            Some((_, LiveControlProbeOutcome::HealthyOrNotDualFailed)) => {
                update_action("fresh_control_healthy");
                let verified_healthy = can_certify_forced_healthy_clearance_with_origin(
                    requested.is_some(),
                    has_independent_backup_coverage,
                    stale_check_required,
                    confirmed_domestic_cloud,
                    Some(LiveControlProbeOutcome::HealthyOrNotDualFailed),
                    None,
                );
                return ForcedTickReport {
                    outcome: PreAccelGuardTickOutcome::Noop,
                    verified_healthy_for_request: verified_healthy,
                    repeat_review_proof: if verified_healthy {
                        super::super::chain_runtime::RepeatReviewProof::ControlHealthy
                    } else {
                        super::super::chain_runtime::RepeatReviewProof::None
                    },
                };
            }
            Some((_, LiveControlProbeOutcome::Missing)) => {
                guard.cross_cloud_retry_pending = true;
                return ForcedTickReport::from_outcome(PreAccelGuardTickOutcome::Noop);
            }
            Some((reported, LiveControlProbeOutcome::DualFailed)) => {
                // Keep relay-wide grace intact for other healthy streams on `current`; pass
                // verified-stale-peer override narrowly into `old_sessions` so ONLY this exact
                // DualFailed peer tunnel can close under the routing-version barrier fence.
                let drain_outcome = frozen
                    .drain_stale_for_peer_detailed(
                        st,
                        version,
                        &current,
                        &reference.node,
                        reported,
                        from_stale_hint,
                    )
                    .await;
                match drain_outcome {
                    StaleDrainOutcome::ConfirmedNone => {
                        update_action("stale_inner_not_found");
                        let verified_healthy = can_certify_forced_healthy_clearance_with_origin(
                            requested.is_some(),
                            has_independent_backup_coverage,
                            stale_check_required,
                            confirmed_domestic_cloud,
                            Some(LiveControlProbeOutcome::DualFailed),
                            Some(StaleDrainOutcome::ConfirmedNone),
                        );
                        return ForcedTickReport {
                            outcome: PreAccelGuardTickOutcome::Noop,
                            verified_healthy_for_request: verified_healthy,
                            repeat_review_proof: if verified_healthy {
                                super::super::chain_runtime::RepeatReviewProof::ControlHealthy
                            } else {
                                super::super::chain_runtime::RepeatReviewProof::None
                            },
                        };
                    }
                    StaleDrainOutcome::GraceDeferred => {
                        update_action("stale_inner_grace_deferred");
                        // Arm the bounded, non-busy-loop `DeferredCrossCloudSlot` retry budget so
                        // parked hits awaiting this target are re-checked after short backoff or
                        // cleanly settled when the 15s deferral window expires.
                        guard.cross_cloud_retry_pending = true;
                        return ForcedTickReport::from_outcome(PreAccelGuardTickOutcome::Noop);
                    }
                    StaleDrainOutcome::UnavailableOrIncomplete => {
                        guard.cross_cloud_retry_pending = true;
                        return ForcedTickReport::from_outcome(PreAccelGuardTickOutcome::Noop);
                    }
                    StaleDrainOutcome::PartialClosed { closed } => {
                        update_action("stale_inner_partial_closed");
                        st.log_app_event(
                            "warning",
                            "国内提速",
                            &format!("新建连接正常，现役线路双源失败，已关闭部分旧中转隧道 {closed} 条，仍有未结清会话待继续复扫"),
                        );
                        commands::emit_runtime_snapshot(app, st);
                        guard.cross_cloud_retry_pending = true;
                        return ForcedTickReport::from_outcome(PreAccelGuardTickOutcome::Noop);
                    }
                    StaleDrainOutcome::Closed(closed) => {
                        update_action("stale_inner_closed");
                        st.log_app_event(
                            "warning",
                            "国内提速",
                            &format!("新建连接正常，现役线路双源失败，已关闭该出口对应的旧中转隧道 {closed} 条，等待复测"),
                        );
                        commands::emit_runtime_snapshot(app, st);
                        return ForcedTickReport::from_outcome(
                            PreAccelGuardTickOutcome::MitigatedFaultyRelay,
                        );
                    }
                }
            }
        }
    };
    guard.last_e2e_verify_at = Some(now);
    enum IdentityCheck {
        Valid {
            current_dial_key: Option<String>,
            confirmed_also_failed: Vec<(String, String)>,
        },
        Drifted,
        Unavailable,
    }
    let identity_check = match st.storage.try_lock() {
        Err(_) => IdentityCheck::Unavailable,
        Ok(db) => {
            enum SingleIdCheck {
                Match(String),
                Drifted,
                Unavailable,
            }
            let check_identity = |proxy_name: &str, require_not_collapsed: bool| -> SingleIdCheck {
                let Some((id, expected, sampled_was_collapsed)) = sampled_identities.get(proxy_name)
                else {
                    return SingleIdCheck::Drifted;
                };
                match db.get_preaccel_relay(id) {
                    Err(_) => SingleIdCheck::Unavailable,
                    Ok(None) => SingleIdCheck::Drifted,
                    Ok(Some(cur)) => {
                        if cur.enabled
                            && catcloud_core::storage::PreAccelRelayDialIdentity::from_relay(&cur)
                                == *expected
                            && (!require_not_collapsed
                                || *sampled_was_collapsed
                                || !catcloud_core::preaccel::generator::is_relay_throughput_collapsed(&cur))
                        {
                            SingleIdCheck::Match(format!("{id}@{}", expected.fingerprint()))
                        } else {
                            SingleIdCheck::Drifted
                        }
                    }
                }
            };
            match (
                check_identity(&current, false),
                check_identity(&verified.name, true),
            ) {
                (SingleIdCheck::Unavailable, _) | (_, SingleIdCheck::Unavailable) => {
                    IdentityCheck::Unavailable
                }
                (SingleIdCheck::Match(cur_key), SingleIdCheck::Match(_)) => {
                    let mut confirmed: Vec<(String, String)> = Vec::new();
                    for name in &verified.also_failed {
                        if let SingleIdCheck::Match(key) = check_identity(name, false) {
                            confirmed.push((name.clone(), key));
                        }
                    }
                    IdentityCheck::Valid {
                        current_dial_key: Some(cur_key),
                        confirmed_also_failed: confirmed,
                    }
                }
                _ => IdentityCheck::Drifted,
            }
        }
    };
    let (current_dial_key, confirmed_also_failed) = match identity_check {
        IdentityCheck::Valid {
            current_dial_key,
            confirmed_also_failed,
        } => (current_dial_key, confirmed_also_failed),
        IdentityCheck::Unavailable => {
            drop(config_guard);
            guard.cross_cloud_retry_pending = true;
            return ForcedTickReport::from_outcome(PreAccelGuardTickOutcome::Noop);
        }
        IdentityCheck::Drifted => {
            drop(config_guard);
            return ForcedTickReport::from_outcome(PreAccelGuardTickOutcome::Noop);
        }
    };
    if let Some((cur_id, _, _)) = sampled_identities.get(&current) {
        // Advance throughput row version immediately so any in-flight background speed probe
        // started BEFORE this blackhole confirmation is rejected by optimistic concurrency and
        // can never falsely release the new blackhole quarantine.
        st.bump_relay_health_row_version(cur_id, true, false);
        guard.mark_relay_e2e_blackhole_with_throughput_version(
            current.clone(),
            current_dial_key.clone(),
            st.snapshot_relay_health_row_version(cur_id).0,
            now,
        );
    } else {
        guard.mark_relay_e2e_blackhole(current.clone(), current_dial_key.clone(), now);
    }
    let mut newly_blackholed: Vec<String> = Vec::with_capacity(1 + confirmed_also_failed.len());
    newly_blackholed.push(current.clone());
    for (name, key) in &confirmed_also_failed {
        if let Some((fid, _, _)) = sampled_identities.get(name) {
            st.bump_relay_health_row_version(fid, true, false);
            guard.mark_relay_e2e_blackhole_with_throughput_version(
                name.clone(),
                Some(key.clone()),
                st.snapshot_relay_health_row_version(fid).0,
                now,
            );
        } else {
            guard.mark_relay_e2e_blackhole(name.clone(), Some(key.clone()), now);
        }
        newly_blackholed.push(name.clone());
    }
    // When running on 3+ cloud `PREACCEL_LB_GROUP` and NO sibling cloud also failed during this
    // cross-cloud verification, upgrade the switch target from single-cloud `verified.name` to
    // the precompiled Leave-One-Out avoid sub-pool (`⚖️ 预加速避让 · <current>`) so the fast
    // real-time review path keeps all N-1 remaining clouds balanced instead of collapsing to 1 cloud.
    let (effective_target, avoid_surviving_members): (String, Vec<String>) =
        if confirmed_also_failed.is_empty()
            && verified.also_failed.is_empty()
            && let Some((avoid_name, surviving)) = avoid_upgrade_candidate
            && surviving.iter().any(|m| m == &verified.name)
        {
            (avoid_name, surviving)
        } else {
            (verified.name.clone(), Vec::new())
        };
    let target_is_avoid_lb = is_preaccel_lb_group_name(&effective_target);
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
            attempt_id: 0,
            expected_target: effective_target.clone(),
            departed_relay_name: current.clone(),
            entry_key,
            relay_dial_keys: dks,
            recorded_at: now,
        })
    } else {
        None
    };
    if st.has_pending_preaccel_guard_clear_pin_after(guard.ownership_seq) {
        drop(config_guard);
        return ForcedTickReport::from_outcome(PreAccelGuardTickOutcome::Noop);
    }
    let mut forced_pending_quarantines: Vec<super::super::chain_runtime::PendingSelectorQuarantine> =
        Vec::with_capacity(1 + confirmed_also_failed.len());
    let cur_tver = sampled_identities
        .get(&current)
        .map(|(cid, _, _)| st.snapshot_relay_health_row_version(cid).0);
    forced_pending_quarantines.push(super::super::chain_runtime::PendingSelectorQuarantine {
        attempt_id: 0,
        expected_target: effective_target.clone(),
        relay_name: current.clone(),
        dial_key: current_dial_key.clone(),
        throughput_version: cur_tver,
        recorded_at: now,
    });
    for (fname, fdk) in &confirmed_also_failed {
        let ftver = sampled_identities
            .get(fname)
            .map(|(fid, _, _)| st.snapshot_relay_health_row_version(fid).0);
        forced_pending_quarantines.push(super::super::chain_runtime::PendingSelectorQuarantine {
            attempt_id: 0,
            expected_target: effective_target.clone(),
            relay_name: fname.clone(),
            dial_key: Some(fdk.clone()),
            throughput_version: ftver,
            recorded_at: now,
        });
    }
    let Ok((confirmed_inhibits, confirmed_quarantines)) =
        super::select_guard_target_confirmed_with_inhibit_and_quarantines(
            st,
            controller,
            &effective_target,
            forced_pending_inhibit,
            forced_pending_quarantines,
            guard.ownership_seq,
        )
        .await
    else {
        // Keep the actual current relay recorded instead of clearing `active_relay` to `None`
        // when the controller switch fails, while still persisting the newly blackholed relays.
        // Note: if the write succeeded on the core but readback timed out, `forced_pending_inhibit`
        // remains attached to `unconfirmed_selection` and will be recorded idempotently once
        // `reconcile_selector` confirms `observed == effective_target`.
        st.chain_runtime.update_relay_selection(
            (selected != "DIRECT").then(|| current.clone()),
            selected == "DIRECT",
            false,
            &newly_blackholed,
            Duration::from_secs(180),
        );
        update_action("reconcile_cloud");
        return ForcedTickReport::from_outcome(PreAccelGuardTickOutcome::FaultyRelayObserved);
    };
    let switch_confirmed_utc = chrono::Utc::now();
    let switch_observed_at = Instant::now();

    let verified_target_dk = sampled_identities
        .get(&verified.name)
        .map(|(id, ident, _)| format!("{id}@{}", ident.fingerprint()));
    guard.clear_relay_e2e_blackhole_if_matches(&verified.name, verified_target_dk.as_deref());
    let forced_active_carriers: HashSet<&str> = if target_is_avoid_lb && !avoid_surviving_members.is_empty() {
        avoid_surviving_members.iter().map(String::as_str).collect()
    } else {
        HashSet::from([verified.name.as_str()])
    };
    guard.commit_pending_fault_quarantines(
        &confirmed_quarantines,
        &effective_target,
        &forced_active_carriers,
        switch_observed_at,
    );
    guard.pinned_backup_by_guard = Some(effective_target.clone());
    guard.degraded_to_direct_by_guard = false;
    guard.last_switch_at = Some(switch_observed_at);
    guard.last_departed_relay = Some(current.clone());
    guard.last_switch_was_restore = false;
    if target_is_avoid_lb && !avoid_surviving_members.is_empty() {
        guard.last_observed_actual_relay = avoid_surviving_members.first().cloned();
        guard.last_observed_active_carriers = avoid_surviving_members.iter().cloned().collect();
    } else {
        guard.last_observed_actual_relay = Some(verified.name.clone());
        guard.last_observed_active_carriers = [verified.name.clone()].into_iter().collect();
    }
    guard.direct_recovery_domestic_cursor = 0;
    guard.direct_recovery_e2e_cursor = 0;
    guard.ownership_seq = st.next_preaccel_guard_ownership_seq();
    guard.ownership_session_id = version.core_session_id;
    guard.consecutive_recovery_rounds = 0;
    guard.consecutive_high_latency_rounds = 0;
    st.record_preaccel_auto_switch_at();
    // Retire stale confirmed grace ONLY on the active landing carrier(s) up front; departed `current`
    // retires AFTER `frozen.drain_after_switch` completes under the same routing version.
    let landing_carriers: &[String] = if target_is_avoid_lb && !avoid_surviving_members.is_empty() {
        &avoid_surviving_members
    } else {
        std::slice::from_ref(&verified.name)
    };
    st.remove_confirmed_preaccel_graces_for_relays_in_session_before(
        version.core_session_id,
        landing_carriers,
        switch_observed_at,
    );
    let committed_inhibits = super::commit_pending_selector_inhibitions(
        st,
        &confirmed_inhibits,
        &effective_target,
        &forced_active_carriers,
        switch_observed_at,
    );
    let inhibit_suffix = super::format_committed_inhibit_clauses(&committed_inhibits, "，");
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
    if target_is_avoid_lb {
        st.chain_runtime.sync_non_relay_selection(false);
    } else {
        st.chain_runtime.update_relay_selection(
            Some(verified.name.clone()),
            false,
            true,
            &newly_blackholed,
            Duration::from_secs(180),
        );
    }
    st.request_active_relay_throughput_audit(Some(verified.name.clone()), true);
    let switched_version = st.routing_snapshot().0;
    let switched_tseq = st.routing_transition_seq_if_current(switched_version);
    drop(config_guard);
    update_action("cloud_switched");
    // Refresh relay state & tray immediately so the user sees the new relay without waiting for
    // the post-switch drain follow-up pass.
    commands::emit_relays_updated(app);
    commands::refresh_tray(app, st);
    let drain_res = if let Some(tseq) = switched_tseq {
        frozen
            .drain_after_switch(
                st,
                controller,
                switched_version,
                Some(tseq),
                &current,
                &effective_target,
                switch_confirmed_utc,
            )
            .await
    } else {
        super::old_sessions::PostSwitchDrainResult {
            closed: 0,
            aborted: true,
        }
    };
    let closed = drain_res.closed;
    if !drain_res.aborted
        && switched_tseq
            .is_some_and(|tseq| st.is_routing_version_with_transition_seq(switched_version, tseq))
    {
        st.remove_confirmed_preaccel_graces_for_relays_in_session_before(
            switched_version.core_session_id,
            std::slice::from_ref(&current),
            switch_observed_at,
        );
    }
    if closed > 0 && !drain_res.aborted {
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
            "同一出口跨云双源复核：中转「{current}」失败，已切至实测可达的「{effective_target}」（海外探测 {} ms{drain_suffix}{inhibit_suffix}）",
            verified.overseas_rtt_ms,
        ),
    );
    commands::emit_runtime_snapshot(app, st);
    ForcedTickReport::from_outcome(PreAccelGuardTickOutcome::MitigatedFaultyRelay)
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
        let trimmed = chain.trim();
        matches!(trimmed, PREACCEL_SELECT_GROUP | PREACCEL_FALLBACK_GROUP)
            || is_preaccel_lb_group_name(trimmed)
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
            throughput_collapsed: degraded,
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
            throughput_collapsed: false,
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
        //    `eligible_replacement` MUST reject faulty `fb_now` (P1) and dead/blackhole relays,
        //    while allowing BOTH strict `<60ms` clean backups (P2) AND reachable rescue backups
        //    (P3/P4) so `check_switch_destination` can try strict first (after topology/IPv6
        //    filtering) and seamlessly fall back to rescue candidates within the same probe budget!
        let sample = |name: &str, delay, degraded, blackhole| RelayLiveSample {
            proxy_name: name.into(),
            live_delay_ms: delay,
            throughput_degraded: degraded,
            throughput_collapsed: degraded,
            low_down_debouncing: false,
            e2e_blackhole: blackhole,
        };
        let direct_snap = PreAccelGuardSnapshot {
            select_target: "DIRECT".into(),
            effective_relay_name: None,
            fallback_group_now: Some("P1".into()),
            samples: vec![
                sample("P1", Some(150), false, false),
                sample("P2", Some(20), false, false),
                sample("P3", Some(25), true, false),
                sample("P4", Some(85), false, false),
                sample("P5", Some(20), false, true),
                sample("P6", None, false, false),
            ],
        };
        assert!(!eligible_replacement(&direct_snap, &direct_snap.samples[0]));
        assert!(eligible_replacement(&direct_snap, &direct_snap.samples[1]));
        assert!(eligible_replacement(&direct_snap, &direct_snap.samples[2]));
        assert!(eligible_replacement(&direct_snap, &direct_snap.samples[3]));
        assert!(!eligible_replacement(&direct_snap, &direct_snap.samples[4]));
        assert!(!eligible_replacement(&direct_snap, &direct_snap.samples[5]));

        // R8 regression (P1-3): DIRECT recovery bounded selection guarantees a rescue slot AND
        // an inhibited fallback slot within fixed `max_slots = 8` while strictly preserving
        // strict -> rescue -> inhibited priority order and rotating across ticks via cursor!
        let mut big_pool: Vec<RelayLiveSample> = (1..=10)
            .map(|i| sample(&format!("S{i}"), Some(20), false, false))
            .collect();
        big_pool.push(sample("R1", Some(95), false, false));
        big_pool.push(sample("R2", Some(30), true, false));
        big_pool.push(sample("I1", Some(15), false, false));
        let refs: Vec<&RelayLiveSample> = big_pool.iter().collect();
        let inhibited = HashSet::from(["I1".to_string()]);
        let round1: Vec<&str> = select_bounded_destination_candidates_with_rescue(
            &refs, &inhibited, 8, true, 0,
        )
        .into_iter()
        .map(|s| s.proxy_name.as_str())
        .collect();
        assert_eq!(round1, vec!["S1", "S2", "S3", "S4", "S5", "S6", "R1", "I1"]);
        let round2: Vec<&str> = select_bounded_destination_candidates_with_rescue(
            &refs, &inhibited, 8, true, 1,
        )
        .into_iter()
        .map(|s| s.proxy_name.as_str())
        .collect();
        assert_eq!(round2, vec!["S2", "S3", "S4", "S5", "S6", "S7", "R2", "I1"]);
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
            throughput_collapsed: false,
            low_down_debouncing: true,
            e2e_blackhole: false,
        };
        let clean_sample = RelayLiveSample {
            proxy_name: "P3-Clean".into(),
            live_delay_ms: Some(38),
            throughput_degraded: false,
            throughput_collapsed: false,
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
            throughput_collapsed: false,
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

    #[test]
    fn classify_comparison_samples_separates_all_failed_from_incomplete_untested_and_decided() {
        let obs = |key: &str, verified_route: bool, both_ok: Option<bool>, delay_ms: Option<u64>| {
            PathObservation {
                key: key.to_string(),
                verified_route,
                both_ok,
                delay_ms,
            }
        };

        // 1. All planned paths (>=2) verified_route & both_ok==Some(false) -> AllComparedFailed.
        assert!(matches!(
            classify_comparison_samples(
                2,
                true,
                &[
                    obs("Ali-HZ", true, Some(false), None),
                    obs("Tencent-SH", true, Some(false), None),
                ]
            ),
            VerifyOutcome::AllComparedFailed {
                compared_count: 2,
                ref compared_backup_names,
            } if compared_backup_names.as_slice() == ["Tencent-SH"]
        ));

        // 2. Missing a planned sample -> Incomplete (never AllComparedFailed!).
        assert!(matches!(
            classify_comparison_samples(2, true, &[obs("Ali-HZ", true, Some(false), None)]),
            VerifyOutcome::Incomplete("missing_planned_samples")
        ));

        // 3. Backup had unverified route or single-origin inconclusive (both_ok: None) -> Incomplete.
        assert!(matches!(
            classify_comparison_samples(
                2,
                true,
                &[
                    obs("Ali-HZ", true, Some(false), None),
                    obs("Tencent-SH", false, Some(false), None),
                ]
            ),
            VerifyOutcome::Incomplete("partial_or_unverified_backup_samples")
        ));
        assert!(matches!(
            classify_comparison_samples(
                2,
                true,
                &[
                    obs("Ali-HZ", true, Some(false), None),
                    obs("Tencent-SH", true, None, None),
                ]
            ),
            VerifyOutcome::Incomplete("partial_or_unverified_backup_samples")
        ));

        // 4. Control failed while backup succeeded -> Decided(Verified), proving domestic fault.
        assert!(matches!(
            classify_comparison_samples(
                2,
                true,
                &[
                    obs("Ali-HZ", true, Some(false), None),
                    obs("Tencent-SH", true, Some(true), Some(42)),
                ]
            ),
            VerifyOutcome::Decided {
                comparison: Comparison::Verified(VerifiedBackup { ref name, .. }),
                has_independent_backup_coverage: true,
            } if name == "Tencent-SH"
        ));

        // 5. Control verified dual-origin healthy -> Decided(ControlHealthy) with backup coverage.
        assert!(matches!(
            classify_comparison_samples(
                2,
                true,
                &[
                    obs("Ali-HZ", true, Some(true), Some(55)),
                    obs("Tencent-SH", true, Some(true), Some(48)),
                ]
            ),
            VerifyOutcome::Decided {
                comparison: Comparison::ControlHealthy,
                has_independent_backup_coverage: true,
            }
        ));
        // Control healthy with backup that had NO decisive result (`both_ok: None`) MUST NOT count
        // as backup coverage; backup with explicit dual-failure (`Some(false)`) IS valid coverage!
        assert!(matches!(
            classify_comparison_samples(
                2,
                true,
                &[
                    obs("Ali-HZ", true, Some(true), Some(55)),
                    obs("Tencent-SH", true, None, None),
                ]
            ),
            VerifyOutcome::Decided {
                comparison: Comparison::ControlHealthy,
                has_independent_backup_coverage: false,
            }
        ));
        assert!(matches!(
            classify_comparison_samples(
                2,
                true,
                &[
                    obs("Ali-HZ", true, Some(true), Some(55)),
                    obs("Tencent-SH", true, Some(false), None),
                ]
            ),
            VerifyOutcome::Decided {
                comparison: Comparison::ControlHealthy,
                has_independent_backup_coverage: true,
            }
        ));
        // Control-only probe (no independent backup) MUST mark backup coverage false.
        assert!(matches!(
            classify_comparison_samples(1, false, &[obs("Ali-HZ", true, Some(true), Some(55))]),
            VerifyOutcome::Decided {
                comparison: Comparison::ControlHealthy,
                has_independent_backup_coverage: false,
            }
        ));

        // 6. Single path without backup -> Untested.
        assert!(matches!(
            classify_comparison_samples(1, true, &[obs("Ali-HZ", true, Some(false), None)]),
            VerifyOutcome::Untested("no_independent_backup")
        ));

        // 7. Strict carrier-identity matching blocks relay drift, LB, and `:`/`=` prefix collisions.
        let mut relay_hz = PreAccelRelay::default();
        relay_hz.id = "r-hz".into();
        relay_hz.server = "relay-hz.example.com".into();
        relay_hz.port = 443;
        let ep_fp = commands::preaccel_relay_endpoint_fingerprint(&relay_hz);
        let fp_hz = format!("sess:1:pa:global:ri:live:r-hz@{ep_fp}=Ali-HZ:443:palb:0:cflb:0:cf:");
        assert!(wave_route_fingerprint_matches_relay(
            &fp_hz,
            &relay_hz,
            "Ali-HZ:443"
        ));
        assert!(
            !wave_route_fingerprint_matches_relay(&fp_hz, &relay_hz, "Ali-HZ"),
            "prefix before embedded colon must NOT match"
        );
        assert!(!wave_route_fingerprint_matches_relay(
            &fp_hz,
            &relay_hz,
            "Tencent-SH-443"
        ));
        let mut relay_sh = relay_hz.clone();
        relay_sh.id = "r-sh".into();
        assert!(!wave_route_fingerprint_matches_relay(
            &fp_hz,
            &relay_sh,
            "Ali-HZ:443"
        ));
        assert!(!wave_route_fingerprint_matches_relay(
            "sess:1:pa:global:ri:non_single:LB:palb:1:cflb:0:cf:",
            &relay_hz,
            "Ali-HZ:443"
        ));

        // 8. Forced healthy clearance 4-quadrant gate (R3 P1-1 + R4 P1-2 regression).
        assert!(
            can_certify_forced_healthy_clearance(
                true,
                true,
                true,
                Some(LiveControlProbeOutcome::DualFailed),
                Some(StaleDrainOutcome::ConfirmedNone),
            ),
            "confirmed 0 stale tunnels + independent backup coverage may certify clearance"
        );
        assert!(
            !can_certify_forced_healthy_clearance(
                true,
                true,
                true,
                None,
                None,
            ),
            "stale-required request with skipped/expired/LB live check (`None`) must NEVER certify"
        );
        assert!(
            can_certify_forced_healthy_clearance(
                true,
                true,
                false,
                None,
                None,
            ),
            "non-stale request with independent backup coverage may pass normal clearance"
        );
        assert!(
            !can_certify_forced_healthy_clearance(
                true,
                true,
                true,
                Some(LiveControlProbeOutcome::DualFailed),
                Some(StaleDrainOutcome::UnavailableOrIncomplete),
            ),
            "unavailable/incomplete old-session inspection must NEVER certify clearance"
        );
        assert!(
            !can_certify_forced_healthy_clearance(
                true,
                true,
                true,
                Some(LiveControlProbeOutcome::DualFailed),
                Some(StaleDrainOutcome::PartialClosed { closed: 1 }),
            ),
            "partial stale tunnel close must NOT certify exit clearance"
        );
        assert!(
            !can_certify_forced_healthy_clearance(
                true,
                true,
                true,
                Some(LiveControlProbeOutcome::DualFailed),
                Some(StaleDrainOutcome::Closed(2)),
            ),
            "closed stale tunnels mitigate the relay and must NOT certify exit clearance"
        );
        assert!(
            !can_certify_forced_healthy_clearance(
                true,
                false,
                true,
                Some(LiveControlProbeOutcome::DualFailed),
                Some(StaleDrainOutcome::ConfirmedNone),
            ),
            "control-only probe without independent backup must NEVER certify cross-cloud clearance"
        );
        assert!(
            !can_certify_forced_healthy_clearance(
                true,
                true,
                true,
                Some(LiveControlProbeOutcome::Missing),
                None,
            ),
            "missing live-control probe receipt must NEVER certify clearance"
        );
    }

    #[test]
    fn direct_escape_eligible_replacement_relaxes_when_no_sub60ms_clean_relay_exists() {
        let warm_sample = super::super::RelayLiveSample {
            proxy_name: "Ali-SH".into(),
            live_delay_ms: Some(75),
            throughput_degraded: true,
            throughput_collapsed: false,
            e2e_blackhole: false,
            low_down_debouncing: false,
        };
        let snap_no_strict = PreAccelGuardSnapshot {
            select_target: "DIRECT".into(),
            fallback_group_now: None,
            effective_relay_name: None,
            samples: vec![warm_sample.clone()],
        };
        assert!(
            eligible_replacement(&snap_no_strict, &warm_sample),
            "when escaping DIRECT with zero <60ms clean relays, reachable non-blackhole relay must be eligible"
        );

        let fast_clean = super::super::RelayLiveSample {
            proxy_name: "Ali-HZ".into(),
            live_delay_ms: Some(32),
            throughput_degraded: false,
            throughput_collapsed: false,
            e2e_blackhole: false,
            low_down_debouncing: false,
        };
        let snap_with_strict = PreAccelGuardSnapshot {
            select_target: "DIRECT".into(),
            fallback_group_now: None,
            effective_relay_name: None,
            samples: vec![warm_sample.clone(), fast_clean.clone()],
        };
        assert!(eligible_replacement(&snap_with_strict, &fast_clean));
        assert!(
            eligible_replacement(&snap_with_strict, &warm_sample),
            "DIRECT escape keeps reachable rescue relays eligible so strict-candidate IPv6/E2E failure never deadlocks"
        );
    }

    #[test]
    fn forced_alternative_ranking_prefers_uninhibited_over_globally_inhibited_and_keeps_two_relay_escape() {
        let p1_inhibited = PreAccelRelay {
            id: "r1".into(),
            name: "P1-GlobalInhibited".into(),
            server: "p1.example.invalid".into(),
            port: 443,
            priority: 1,
            last_probe_ms: Some(14.0),
            last_up_mbps: Some(30.0),
            last_down_mbps: Some(20.0),
            ..Default::default()
        };
        let p2_faulty = PreAccelRelay {
            id: "r2".into(),
            name: "P2-ActiveFaulty".into(),
            server: "p2.example.invalid".into(),
            port: 443,
            priority: 2,
            last_probe_ms: Some(20.0),
            ..Default::default()
        };
        let p3_clean = PreAccelRelay {
            id: "r3".into(),
            name: "P3-CleanBackup".into(),
            server: "p3.example.invalid".into(),
            port: 443,
            priority: 3,
            last_probe_ms: Some(36.0),
            last_up_mbps: Some(25.0),
            last_down_mbps: Some(15.0),
            ..Default::default()
        };
        let inhibited = HashSet::from(["P1-GlobalInhibited".to_string()]);
        let empty_debouncing = HashSet::new();

        // 1. 3-relay pool (P1 globally inhibited, P2 active faulty, P3 uninhibited healthy):
        //    forced alternative ranking places P3 strictly ahead of higher-priority P1.
        let mut alternatives_three = [
            Candidate {
                name: "P1-GlobalInhibited",
                relay: &p1_inhibited,
            },
            Candidate {
                name: "P3-CleanBackup",
                relay: &p3_clean,
            },
        ];
        alternatives_three.sort_by(|l, r| {
            compare_forced_alternatives_with_debounce_and_inhibit(
                l,
                r,
                &empty_debouncing,
                &inhibited,
            )
        });
        let ordered_three: Vec<&str> = alternatives_three.iter().map(|c| c.name).collect();
        assert_eq!(
            ordered_three,
            vec!["P3-CleanBackup", "P1-GlobalInhibited"],
            "forced cross-cloud ranking must prefer uninhibited P3 ahead of globally inhibited P1"
        );

        // Even if P3 is debouncing while P1 is inhibited, inhibition stays the highest priority key.
        let p3_debouncing = HashSet::from(["r3".to_string()]);
        let mut alternatives_deb = [
            Candidate {
                name: "P1-GlobalInhibited",
                relay: &p1_inhibited,
            },
            Candidate {
                name: "P3-CleanBackup",
                relay: &p3_clean,
            },
        ];
        alternatives_deb.sort_by(|l, r| {
            compare_forced_alternatives_with_debounce_and_inhibit(
                l,
                r,
                &p3_debouncing,
                &inhibited,
            )
        });
        assert_eq!(alternatives_deb[0].name, "P3-CleanBackup");

        // `comparison_paths` preserves the ranked order so `adjudicate` picks P3 before P1.
        let reference = ProxyNode {
            id: "exit-node".into(),
            ..ProxyNode::default()
        };
        let paths_three = comparison_paths(
            &reference,
            Candidate {
                name: "P2-ActiveFaulty",
                relay: &p2_faulty,
            },
            &alternatives_three,
        );
        let keys_three: Vec<&str> = paths_three.iter().map(|p| p.key.as_str()).collect();
        assert_eq!(
            keys_three,
            vec!["P2-ActiveFaulty", "P3-CleanBackup", "P1-GlobalInhibited"]
        );

        // 2. 2-relay pool (P1 globally inhibited, P2 active faulty): P1 stays in `alternatives`
        //    and `comparison_paths` so forced failover retains an escape path without deadlocking.
        let mut alternatives_two = [Candidate {
            name: "P1-GlobalInhibited",
            relay: &p1_inhibited,
        }];
        alternatives_two.sort_by(|l, r| {
            compare_forced_alternatives_with_debounce_and_inhibit(
                l,
                r,
                &empty_debouncing,
                &inhibited,
            )
        });
        let paths_two = comparison_paths(
            &reference,
            Candidate {
                name: "P2-ActiveFaulty",
                relay: &p2_faulty,
            },
            &alternatives_two,
        );
        let keys_two: Vec<&str> = paths_two.iter().map(|p| p.key.as_str()).collect();
        assert_eq!(keys_two, vec!["P2-ActiveFaulty", "P1-GlobalInhibited"]);
    }

    #[test]
    fn v0326_confirmed_domestic_cloud_recheck_and_clearance_guards() {
        assert!(CONFIRMED_BUDGET > BUDGET);
        assert!(should_run_confirmed_recheck_continuation(
            true,
            CONFIRMED_RECHECK_MIN_REMAINING
        ));
        assert!(!should_run_confirmed_recheck_continuation(
            true,
            CONFIRMED_RECHECK_MIN_REMAINING - Duration::from_millis(1)
        ));
        assert!(!should_run_confirmed_recheck_continuation(
            false,
            Duration::from_secs(10)
        ));

        // Confirmed domestic-cloud outage must NEVER certify healthy clearance on a flash-green 204.
        assert!(!can_certify_forced_healthy_clearance_with_origin(
            true,
            true,
            false,
            true,
            None,
            None
        ));
        assert!(!can_certify_forced_healthy_clearance_with_origin(
            true,
            true,
            false,
            true,
            Some(LiveControlProbeOutcome::HealthyOrNotDualFailed),
            None
        ));
        // Ordinary non-confirmed shared request retains existing clearance behavior.
        assert!(can_certify_forced_healthy_clearance_with_origin(
            true,
            true,
            false,
            false,
            None,
            None
        ));

        // CrossCloudTarget preserves `confirmed_domestic_cloud` across coalescing & requeue.
        let runtime = super::super::super::chain_runtime::ChainRuntime::default();
        let ver = crate::commands::TopologyVersion {
            core_session_id: 7,
            topology_gen: 3,
            route_selection_gen: 2,
        };
        assert!(runtime.observe_cloud_incident(ver, "cloud-a", "exit-1", true, false, None));
        let req = runtime
            .take_cross_cloud_request(ver)
            .expect("confirmed domestic cloud request must enqueue");
        assert!(req.confirmed_domestic_cloud);
        assert!(req.stale_suspected_at.is_none());

        // Coalescing a weaker shared hit onto the same in-flight confirmed review preserves the flag.
        let _ = runtime.observe_cloud_incident(ver, "cloud-a", "exit-2", false, false, None);
        let refreshed = runtime
            .refresh_reviewing_target(ver, &req)
            .expect("reviewing slot must stay live");
        assert!(refreshed.confirmed_domestic_cloud);
    }

    #[test]
    fn cross_exit_corroboration_disproves_single_flapping_exit_and_confirms_true_relay_blackhole() {
        let obs = |key: &str, both_ok: Option<bool>, delay_ms: Option<u64>| PathObservation {
            key: key.to_string(),
            verified_route: true,
            both_ok,
            delay_ms,
        };

        // 1. Real 10:10:04 scenario: flapping exit `03[A]` fails on SH-443 and passes on HZ-443,
        //    but independent witness exit `TW-06` proves SH-443 is healthy -> MUST disprove!
        let primary_flapping = vec![
            obs("SH-443", Some(false), None),
            obs("HZ-443", Some(true), Some(150)),
        ];
        let witness_sh_healthy = vec![
            obs("SH-443", Some(true), Some(110)),
            obs("HZ-443", Some(true), Some(120)),
        ];
        assert!(matches!(
            corroborate_sample_rows(2, true, &primary_flapping, &witness_sh_healthy),
            VerifyOutcome::Incomplete("witness_control_healthy_disproved_relay_fault")
        ));

        // 2. True single-cloud blackhole: BOTH primary & witness fail on SH-443 and agree on
        //    common healthy backup HZ-443 -> MUST confirm Verified(HZ-443), intersecting `also_failed`!
        let primary_3 = vec![
            obs("SH-443", Some(false), None),
            obs("TX-SH", Some(false), None),
            obs("HZ-443", Some(true), Some(140)),
        ];
        let witness_3_confirm = vec![
            obs("SH-443", Some(false), None),
            obs("TX-SH", Some(true), Some(180)),
            obs("HZ-443", Some(true), Some(165)),
        ];
        match corroborate_sample_rows(3, true, &primary_3, &witness_3_confirm) {
            VerifyOutcome::Decided {
                comparison: Comparison::Verified(backup),
                has_independent_backup_coverage,
            } => {
                assert!(has_independent_backup_coverage);
                assert_eq!(backup.name, "HZ-443");
                assert_eq!(backup.overseas_rtt_ms, 165);
                assert!(
                    backup.also_failed.is_empty(),
                    "TX-SH passed on witness so it must NOT stay in intersected also_failed"
                );
            }
            other => panic!("expected confirmed Verified(HZ-443), got {:?}", matches!(other, VerifyOutcome::Busy)),
        }

        // 3. Disjoint winners (primary wins on B1, witness wins only on B2) -> fail-closed Incomplete!
        let primary_b1 = vec![
            obs("SH-443", Some(false), None),
            obs("B1", Some(true), Some(120)),
            obs("B2", Some(false), None),
        ];
        let witness_b2 = vec![
            obs("SH-443", Some(false), None),
            obs("B1", Some(false), None),
            obs("B2", Some(true), Some(130)),
        ];
        assert!(matches!(
            corroborate_sample_rows(3, true, &primary_b1, &witness_b2),
            VerifyOutcome::Incomplete("witness_no_common_healthy_backup")
        ));

        // 4. Witness itself all failed -> fail-closed Incomplete (neither blames relay nor mislabels)!
        let witness_all_dead = vec![
            obs("SH-443", Some(false), None),
            obs("HZ-443", Some(false), None),
        ];
        assert!(matches!(
            corroborate_sample_rows(2, true, &primary_flapping, &witness_all_dead),
            VerifyOutcome::Incomplete("witness_all_compared_failed")
        ));
    }
}
