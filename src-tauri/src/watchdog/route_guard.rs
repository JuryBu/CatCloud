use std::sync::atomic::Ordering;
use std::time::Duration;

use catcloud_core::core_adapter::config_compiler::{
    CompiledDialerBinding, CompiledRoutingTopology,
};
use catcloud_core::core_adapter::mihomo::ChainRelayTeardownScope;
use catcloud_core::models::MultiGroup;

use super::chain_attribution::{
    AttributionOriginKind, ChainAttributionAction as Action, ChainAttributionOutcome as Outcome,
    ChainAttributionSummary, ChainCloudScope, SegmentStatus, assess_live_with_origin,
    assess_with_origin, verify_observed_group_selections,
};
use super::policy::{DualProbeHealth, dual_health_to_runtime};
use crate::commands::{self, AppState, TopologyVersion};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Gate {
    Accountable,
    ConfirmedLanding,
    RecoverOnly,
    Hold,
    Stale,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ActiveRouteEvaluation {
    pub gate: Gate,
    /// True only when live attribution verified that the active node traverses a single healthy
    /// upstream path (non-load-balanced rechecked cloud and/or healthy single-select chain front
    /// with healthy local network) and is not an unconfirmed shared-cloud TotalFailure.
    pub upstream_verified_single_path: bool,
    /// Upstream proxy-group `(group_name, live_now)` selections locked at `assess_live` readback,
    /// re-verified against the live controller before positive-control charging.
    pub observed_upstream_selections: Vec<(String, String)>,
    /// True when the evaluated active route traverses a domestic cloud (including 3-hop
    /// `ChainNode -> Cloud`), requiring non-empty upstream group anchors during readback.
    pub upstream_has_cloud: bool,
    /// True when a `Hold`/`Stale` gate represents a confirmed upstream/local incident or route
    /// change that should reset accumulated 15-minute exit storm strikes. False on benign
    /// transient self-heals or timeout holds so unrelated routine ticks do not wipe strikes.
    pub clear_storm_strikes_on_hold: bool,
    /// True strictly when a front-group switch ended in `CHAIN_SELECTION_PENDING` (whose guard
    /// bumped `route_selection_gen` by +1 before readback timed out): tells the runner not to
    /// wipe accumulated strikes solely because of that single pending selection bump.
    pub preserve_strikes_on_pending_front_switch: bool,
    /// True when a confirmed silent-drop hit was held solely for an unconfirmed pending cross-cloud
    /// review (e.g. `TransientSelfHealed + TotalFailure` stale-mux check): the runner parks the
    /// original hit without modifying its TTL or wiping strikes, then replays it if the review
    /// clears as verified healthy (or discards & clears if the domestic relay actually faults/switches).
    pub park_silent_drop_on_pending_cloud_review: bool,
    /// True when a confirmed silent-drop hit was held solely because a DIFFERENT review is pending
    /// on the same domestic cloud (without this target owning a dedicated review, e.g. non-stale
    /// coalesced hold or full queue): runner defers the confirmed hit within its original TTL,
    /// while NEVER re-queuing drifted/non-confirmed hits or unrelated non-cloud Holds.
    pub defer_silent_drop_on_unowned_cloud_review: bool,
    /// Exact domestic cloud id awaited when `park_silent_drop_on_pending_cloud_review == true`
    /// (or when `awaiting_cloud_review_for_l1 == true`), ensuring parked hits are partitioned by
    /// `(cloud_id, node_id)` and never replayed by another cloud's review completion.
    pub pending_cloud_id: Option<String>,
    /// Non-`None` when this tick bypassed re-entering a repeated single-exit cross-cloud review via
    /// a short-lived `RepeatReviewProof` ticket. Instructs `runner` to enforce strict recovery-only
    /// candidate gates (dual-204 FullHealthy + live Clean, zero penalty, zero REJECT, pre-commit
    /// re-check of cloud/local guards).
    pub repeat_review_proof: super::chain_runtime::RepeatReviewProof,
    /// True when this tick was held solely due to a pending non-confirmed cross-cloud review
    /// (NOT confirmed `DomesticCloud` or `LocalNetwork`), allowing the runner to park an active
    /// L1 stall alert in a bounded per-group slot instead of silently losing it.
    pub awaiting_cloud_review_for_l1: bool,
    /// Exact attribution record ID recorded by `apply_evidence` (if any), allowing callers to
    /// update the precise record on post-switch or HoldTransient completion without fuzzy lookup.
    pub attribution_id: Option<String>,
}

impl Gate {
    pub(super) fn may_charge(self) -> bool {
        matches!(self, Self::Accountable | Self::ConfirmedLanding)
    }

    pub(super) fn may_recover(self) -> bool {
        self.may_charge() || self == Self::RecoverOnly
    }
}

fn decide(outcome: Outcome, allowed: bool) -> Gate {
    match outcome {
        Outcome::Landing if allowed => Gate::ConfirmedLanding,
        Outcome::Landing | Outcome::FrontHop | Outcome::FrontToLanding | Outcome::Inconclusive => {
            Gate::RecoverOnly
        }
        Outcome::DomesticCloud | Outcome::LocalNetwork | Outcome::TransientSelfHealed => Gate::Hold,
    }
}

/// Single source of truth confirming that every upstream segment traversed by `summary.node_id`
/// (local network, optional rechecked non-LB single domestic cloud, and optional healthy
/// single-select chain front hop) was positively observed healthy without pending cloud review.
pub(super) fn upstream_healthy_for_single_path(
    summary: &ChainAttributionSummary,
    topology: &CompiledRoutingTopology,
    pending: bool,
) -> bool {
    if pending
        || matches!(
            summary.outcome,
            Outcome::DomesticCloud
                | Outcome::LocalNetwork
                | Outcome::FrontHop
                | Outcome::FrontToLanding
        )
    {
        return false;
    }
    if summary.local_network.status != SegmentStatus::Healthy {
        return false;
    }
    if summary.cloud_id.is_some() {
        if !summary.cloud_selection_rechecked
            || summary.domestic_cloud.status != SegmentStatus::Healthy
        {
            return false;
        }
    } else if summary.cloud_scope.is_some() {
        // Degraded DIRECT cloud fallback or unresolved cloud target is NOT a verified healthy cloud.
        return false;
    }
    if summary.from_relay_id.is_some() || summary.relay_group_id.is_some() {
        if summary.from_relay_id.is_none()
            || summary.front_path.status != SegmentStatus::Healthy
        {
            return false;
        }
        if let Some(front_group_id) = summary.relay_group_id.as_deref() {
            if !topology.select_group_ids.contains(front_group_id) {
                return false;
            }
        }
    }
    true
}

pub(super) fn upstream_verified_single_path(
    summary: &ChainAttributionSummary,
    topology: &CompiledRoutingTopology,
    live: Option<DualProbeHealth>,
    pending: bool,
) -> bool {
    if !upstream_healthy_for_single_path(summary, topology, pending) {
        return false;
    }
    // Unconfirmed shared-cloud TotalFailure (`Outcome::Inconclusive`) on a first exit must wait
    // for cross-cloud verification rather than immediately blessing positive-control charging.
    if summary.outcome == Outcome::Inconclusive
        && summary.cloud_id.is_some()
        && matches!(live, Some(DualProbeHealth::TotalFailure))
    {
        return false;
    }
    true
}

/// Positive-control binding guard: strictly requires `candidate_binding == active_binding` so
/// `assess_live`'s single-path proof for `active_node` can NEVER be lent across different
/// upstream bindings (e.g. a mixed LoadBalance global cloud, another affinity cloud, or another
/// unverified chain front in the same business group).
pub(super) fn same_upstream_binding_eligible(
    candidate_binding: &CompiledDialerBinding,
    active_binding: Option<&CompiledDialerBinding>,
    upstream_verified_single_path: bool,
) -> bool {
    if !upstream_verified_single_path || active_binding != Some(candidate_binding) {
        return false;
    }
    matches!(
        candidate_binding,
        CompiledDialerBinding::GlobalPreAccel
            | CompiledDialerBinding::AffinityPreAccel(_)
            | CompiledDialerBinding::ChainNode { .. }
            | CompiledDialerBinding::ChainGroup {
                is_select_group: true,
                ..
            }
    )
}

pub(super) async fn verify_observed_upstream_selections(
    state: &AppState,
    active_binding: Option<&CompiledDialerBinding>,
    upstream_has_cloud: bool,
    expected: &[(String, String)],
) -> bool {
    let requires_group_anchor = upstream_has_cloud
        || matches!(
            active_binding,
            Some(
                CompiledDialerBinding::GlobalPreAccel
                    | CompiledDialerBinding::AffinityPreAccel(_)
                    | CompiledDialerBinding::ChainGroup { .. }
            )
        );
    if requires_group_anchor && expected.is_empty() {
        return false;
    }
    verify_observed_group_selections(state, expected).await
}

#[cfg(test)]
pub(super) fn evidence_gate(
    summary: &ChainAttributionSummary,
    live: Option<DualProbeHealth>,
    pending: bool,
) -> Gate {
    if pending {
        return Gate::Hold;
    }
    let decision = decide(summary.outcome, summary.blame_allowed);
    if decision == Gate::RecoverOnly
        && summary.suggested_action == Action::KeepCurrent
        && !matches!(live, Some(DualProbeHealth::TotalFailure))
    {
        return Gate::Hold;
    }
    decision
}

fn has_switchable_front_group(
    summary: &ChainAttributionSummary,
    topology: &CompiledRoutingTopology,
) -> bool {
    summary.relay_group_id.as_deref().is_some_and(|gid| {
        topology.select_group_ids.contains(gid)
            && topology
                .group_members
                .get(gid)
                .is_some_and(|members| members.len() >= 2)
    })
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn evidence_gate_with_signals(
    summary: &ChainAttributionSummary,
    topology: &CompiledRoutingTopology,
    live: Option<DualProbeHealth>,
    pending: bool,
    storm: bool,
    l1_stall: bool,
    stale_cloud_already_cleared: bool,
) -> Gate {
    evidence_gate_with_silent_drop_signals(
        summary,
        topology,
        live,
        pending,
        storm,
        l1_stall,
        stale_cloud_already_cleared,
        false,
        false,
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn evidence_gate_with_silent_drop_signals(
    summary: &ChainAttributionSummary,
    topology: &CompiledRoutingTopology,
    live: Option<DualProbeHealth>,
    pending: bool,
    storm: bool,
    l1_stall: bool,
    stale_cloud_already_cleared: bool,
    confirmed_silent_drop: bool,
    chain_front_deadlock_escaped: bool,
) -> Gate {
    evidence_gate_with_all_signals(
        summary,
        topology,
        live,
        pending,
        storm,
        l1_stall,
        stale_cloud_already_cleared,
        confirmed_silent_drop,
        chain_front_deadlock_escaped,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn evidence_gate_with_all_signals(
    summary: &ChainAttributionSummary,
    topology: &CompiledRoutingTopology,
    live: Option<DualProbeHealth>,
    pending: bool,
    storm: bool,
    l1_stall: bool,
    stale_cloud_already_cleared: bool,
    confirmed_silent_drop: bool,
    chain_front_deadlock_escaped: bool,
    chronic_drip: bool,
) -> Gate {
    if pending {
        return Gate::Hold;
    }
    let decision = decide(summary.outcome, summary.blame_allowed);
    let upstream_ok = upstream_healthy_for_single_path(summary, topology, pending);
    let has_live_probe = live.is_some();
    let is_total_failure = matches!(live, Some(DualProbeHealth::TotalFailure));
    let front_unswitchable_or_escaped =
        !has_switchable_front_group(summary, topology) || chain_front_deadlock_escaped;
    match summary.outcome {
        Outcome::TransientSelfHealed => {
            if !has_live_probe {
                return Gate::Hold;
            }
            if !upstream_ok {
                // Fixed single-node chain front (or an already-escalated 2nd-wave switchable front
                // deadlock) where isolated full-path 204 passed yet standalone front probe flickered
                // incomplete/unhealthy: when local network and domestic cloud (if any, including
                // degraded-to-DIRECT cloud scope) are proven healthy AND live traffic hit a
                // confirmed 2-wave silent drop, allow `RecoverOnly` without blaming the landing node.
                let cloud_verified_or_absent = (summary.cloud_id.is_none()
                    && summary.cloud_scope.is_none())
                    || (summary.cloud_id.is_some()
                        && summary.cloud_selection_rechecked
                        && summary.domestic_cloud.status == SegmentStatus::Healthy);
                let has_front_segment =
                    summary.from_relay_id.is_some() || summary.relay_group_id.is_some();
                if !is_total_failure
                    && confirmed_silent_drop
                    && has_front_segment
                    && front_unswitchable_or_escaped
                    && summary.local_network.status == SegmentStatus::Healthy
                    && cloud_verified_or_absent
                {
                    return Gate::RecoverOnly;
                }
                return Gate::Hold;
            }
            // Isolated single-stream 204 succeeded while all verified upstreams are healthy,
            // yet live traffic is hitting:
            // - concurrency session storms (non-TotalFailure, or TotalFailure after cloud stale
            //   review already cleared / on affinity clouds that do not run global cross-cloud),
            // - sustained single-origin live degradation (`Degraded`), or
            // - multi-round L1 TLS blackholes where 204 stays green (`!TotalFailure`).
            let allow_non_total_storm = storm && !is_total_failure;
            let allow_cleared_or_affinity_total_storm = storm
                && is_total_failure
                && (summary.affinity_group_name.is_some() || stale_cloud_already_cleared);
            let allow_degraded = matches!(live, Some(DualProbeHealth::Degraded { .. }));
            let allow_l1 = l1_stall && !is_total_failure;
            let allow_chronic_drip = chronic_drip && !is_total_failure;
            if allow_non_total_storm
                || allow_cleared_or_affinity_total_storm
                || allow_degraded
                || allow_l1
                || allow_chronic_drip
            {
                return Gate::RecoverOnly;
            }
            Gate::Hold
        }
        Outcome::Inconclusive
            if decision == Gate::RecoverOnly
                && summary.suggested_action == Action::KeepCurrent
                && !is_total_failure =>
        {
            if has_live_probe
                && upstream_ok
                && (matches!(live, Some(DualProbeHealth::Degraded { .. }))
                    || storm
                    || l1_stall
                    || chronic_drip)
            {
                return Gate::RecoverOnly;
            }
            // Topologies that `chain_attribution/routes.rs` structurally cannot decompose hop-by-hop
            // (non-select LB chain groups, multi-hop nested chains, or LB domestic clouds) set
            // `summary.uncomposable_topology = true` and freshly probe `local_network` via DIRECT.
            // Timeouts, controller snapshot failures, DB lock misses, and mid-probe drift keep
            // `uncomposable_topology = false` and stay strictly on `Gate::Hold`.
            if has_live_probe
                && confirmed_silent_drop
                && summary.uncomposable_topology
                && summary.local_network.status == SegmentStatus::Healthy
                && !matches!(
                    summary.domestic_cloud.status,
                    SegmentStatus::Failed | SegmentStatus::Incomplete
                )
            {
                return Gate::RecoverOnly;
            }
            Gate::Hold
        }
        _ => {
            if decision == Gate::RecoverOnly
                && summary.suggested_action == Action::KeepCurrent
                && !is_total_failure
            {
                // Unswitchable chain fronts (fixed `ChainNode`, 1-member `ChainGroup`, non-select
                // group) OR a switchable `ChainGroup` that already hit a 2nd silent-drop wave on
                // the same unrecovered path (`chain_front_deadlock_escaped`): unlock
                // `Gate::RecoverOnly` so the business group can probe an independent healthy peer
                // without blaming the landing node.
                let front_deadlock_escape = matches!(
                    summary.outcome,
                    Outcome::FrontHop | Outcome::FrontToLanding
                ) && front_unswitchable_or_escaped
                    && has_live_probe
                    && (storm || l1_stall || matches!(live, Some(DualProbeHealth::Degraded { .. })));
                if front_deadlock_escape {
                    return Gate::RecoverOnly;
                }
                return Gate::Hold;
            }
            decision
        }
    }
}

pub(super) fn usable(topology: &CompiledRoutingTopology, id: &str) -> bool {
    !matches!(
        topology.bindings.get(id),
        Some(CompiledDialerBinding::Unresolved { .. })
    ) && (topology.node_names.is_empty() || topology.node_names.contains_key(id))
}

pub(super) fn pure_front(topology: &CompiledRoutingTopology, group: &MultiGroup) -> bool {
    topology.chain_only_group_ids.contains(&group.id)
        && topology.select_group_ids.contains(&group.id)
        && topology
            .chain_group_dependents
            .get(&group.id)
            .is_some_and(|ids| !ids.is_empty())
}

pub(super) fn same_switch(before: TopologyVersion, after: TopologyVersion) -> bool {
    before.core_session_id == after.core_session_id
        && before.topology_gen == after.topology_gen
        && before.route_selection_gen.checked_add(1) == Some(after.route_selection_gen)
}

fn passive_allowed(binding: Option<&CompiledDialerBinding>, health: DualProbeHealth) -> bool {
    match binding {
        Some(CompiledDialerBinding::Unresolved { .. }) | None => false,
        Some(CompiledDialerBinding::Direct) => true,
        _ => matches!(health, DualProbeHealth::FullHealthy(_)),
    }
}

pub(super) fn record_passive(
    state: &AppState,
    expected: TopologyVersion,
    node: &str,
    health: DualProbeHealth,
) {
    let (version, topology) = state.routing_snapshot();
    if version == expected
        && state.is_routing_version(expected)
        && passive_allowed(topology.bindings.get(node), health)
    {
        let (status, latency) = dual_health_to_runtime(health);
        state.record_node_health_probe(node, status, latency);
    }
}

async fn refresh_affinity(
    state: &AppState,
    version: TopologyVersion,
    summary: &ChainAttributionSummary,
) -> Option<bool> {
    let group = summary.affinity_group_name.as_deref()?;
    if !summary.cloud_selection_rechecked || !state.is_routing_version(version) {
        return None;
    }
    let cfg = state.snapshot_config();
    if !cfg.preaccel.enabled || !cfg.preaccel.auto_failover {
        return None;
    }
    let relays = state
        .storage
        .try_lock()
        .ok()?
        .list_preaccel_relays(true)
        .ok()?;
    let names = commands::build_compiled_preaccel_relay_id_to_name(&relays);
    let current = names.get(summary.cloud_id.as_ref()?)?;
    let alternate = names.get(summary.alternate_cloud_id.as_ref()?)?;
    if current == alternate
        || !state
            .adapter
            .verify_group_selection(group, current)
            .await
            .ok()?
    {
        return None;
    }
    let observed = state
        .adapter
        .trigger_group_delay_check(group, &cfg.preaccel.probe_url, 1500)
        .await
        .ok()?;
    let _transition = state.config_transition_lock.try_lock().ok()?;
    if !state.is_routing_version(version) || observed.get(alternate).copied().unwrap_or(0) == 0 {
        return None;
    }
    if !state
        .adapter
        .verify_group_selection(group, alternate)
        .await
        .ok()?
    {
        return Some(false);
    }
    state.bump_route_selection();
    state.reset_affinity_group_path_storms(group, current);
    let Ok(snapshot) = state.adapter.list_connections().await else {
        return Some(true);
    };
    let stale = snapshot
        .connections
        .iter()
        .filter(|connection| {
            connection.conn_type.eq_ignore_ascii_case("inner")
                && connection.chains.iter().any(|name| name == group)
                && connection.chains.contains(current)
                && !connection
                    .chains
                    .iter()
                    .any(|name| name == alternate || matches!(name.as_str(), "DIRECT" | "REJECT"))
        })
        .take(64);
    for connection in stale {
        state.suppress_planned_closes();
        let _ = state
            .adapter
            .close_connection_with_timeout(&connection.id, Duration::from_millis(350))
            .await;
    }
    Some(true)
}

#[cfg_attr(not(test), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
pub(super) async fn evaluate_active(
    app: &tauri::AppHandle,
    state: &AppState,
    node: &str,
    version: TopologyVersion,
    health: DualProbeHealth,
    urgent: bool,
    storm: bool,
    l1_stall: bool,
    allow_front_switch: bool,
) -> ActiveRouteEvaluation {
    evaluate_active_with_origin(
        app,
        state,
        node,
        version,
        health,
        urgent,
        storm,
        l1_stall,
        allow_front_switch,
        false,
        false,
        None,
        None,
        true,
    )
    .await
}

#[cfg_attr(not(test), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
pub(super) async fn evaluate_active_with_silent_drop(
    app: &tauri::AppHandle,
    state: &AppState,
    node: &str,
    version: TopologyVersion,
    health: DualProbeHealth,
    urgent: bool,
    storm: bool,
    l1_stall: bool,
    allow_front_switch: bool,
    confirmed_silent_drop: bool,
    chain_front_deadlock_escaped: bool,
) -> ActiveRouteEvaluation {
    evaluate_active_with_origin(
        app,
        state,
        node,
        version,
        health,
        urgent,
        storm,
        l1_stall,
        allow_front_switch,
        confirmed_silent_drop,
        chain_front_deadlock_escaped,
        None,
        None,
        true,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn evaluate_active_with_origin(
    app: &tauri::AppHandle,
    state: &AppState,
    node: &str,
    version: TopologyVersion,
    health: DualProbeHealth,
    urgent: bool,
    storm: bool,
    l1_stall: bool,
    allow_front_switch: bool,
    confirmed_silent_drop: bool,
    chain_front_deadlock_escaped: bool,
    origin_group_id: Option<&str>,
    origin_kind: Option<AttributionOriginKind>,
    can_switch_business_backup: bool,
) -> ActiveRouteEvaluation {
    evaluate_active_with_origin_and_drip(
        app,
        state,
        node,
        version,
        health,
        urgent,
        storm,
        l1_stall,
        allow_front_switch,
        confirmed_silent_drop,
        chain_front_deadlock_escaped,
        origin_group_id,
        origin_kind,
        can_switch_business_backup,
        false,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn evaluate_active_with_origin_and_drip(
    app: &tauri::AppHandle,
    state: &AppState,
    node: &str,
    version: TopologyVersion,
    health: DualProbeHealth,
    urgent: bool,
    storm: bool,
    l1_stall: bool,
    allow_front_switch: bool,
    confirmed_silent_drop: bool,
    chain_front_deadlock_escaped: bool,
    origin_group_id: Option<&str>,
    origin_kind: Option<AttributionOriginKind>,
    can_switch_business_backup: bool,
    chronic_drip: bool,
) -> ActiveRouteEvaluation {
    let (current, topology) = state.routing_snapshot();
    if current != version {
        return ActiveRouteEvaluation {
            gate: Gate::Stale,
            upstream_verified_single_path: false,
            observed_upstream_selections: Vec::new(),
            upstream_has_cloud: false,
            clear_storm_strikes_on_hold: true,
            preserve_strikes_on_pending_front_switch: false,
            park_silent_drop_on_pending_cloud_review: false,
            defer_silent_drop_on_unowned_cloud_review: false,
            pending_cloud_id: None,
            repeat_review_proof: super::chain_runtime::RepeatReviewProof::None,
            awaiting_cloud_review_for_l1: false,
            attribution_id: None,
        };
    }
    match topology.bindings.get(node) {
        Some(CompiledDialerBinding::Direct) => {
            return ActiveRouteEvaluation {
                gate: Gate::Accountable,
                upstream_verified_single_path: false,
                observed_upstream_selections: Vec::new(),
                upstream_has_cloud: false,
                clear_storm_strikes_on_hold: false,
                preserve_strikes_on_pending_front_switch: false,
                park_silent_drop_on_pending_cloud_review: false,
                defer_silent_drop_on_unowned_cloud_review: false,
                pending_cloud_id: None,
                repeat_review_proof: super::chain_runtime::RepeatReviewProof::None,
                awaiting_cloud_review_for_l1: false,
                attribution_id: None,
            };
        }
        Some(CompiledDialerBinding::Unresolved { .. }) | None => {
            return ActiveRouteEvaluation {
                gate: Gate::Hold,
                upstream_verified_single_path: false,
                observed_upstream_selections: Vec::new(),
                upstream_has_cloud: false,
                clear_storm_strikes_on_hold: true,
                preserve_strikes_on_pending_front_switch: false,
                park_silent_drop_on_pending_cloud_review: false,
                defer_silent_drop_on_unowned_cloud_review: false,
                pending_cloud_id: None,
                repeat_review_proof: super::chain_runtime::RepeatReviewProof::None,
                awaiting_cloud_review_for_l1: false,
                attribution_id: None,
            };
        }
        _ if matches!(health, DualProbeHealth::FullHealthy(_)) && !urgent => {
            return ActiveRouteEvaluation {
                gate: Gate::Accountable,
                upstream_verified_single_path: false,
                observed_upstream_selections: Vec::new(),
                upstream_has_cloud: false,
                clear_storm_strikes_on_hold: false,
                preserve_strikes_on_pending_front_switch: false,
                park_silent_drop_on_pending_cloud_review: false,
                defer_silent_drop_on_unowned_cloud_review: false,
                pending_cloud_id: None,
                repeat_review_proof: super::chain_runtime::RepeatReviewProof::None,
                awaiting_cloud_review_for_l1: false,
                attribution_id: None,
            };
        }
        _ => {}
    }
    let assess_started_at = std::time::Instant::now();
    let summary = assess_live_with_origin(
        state,
        node,
        version,
        health,
        urgent,
        origin_group_id,
        origin_kind,
        None,
    )
    .await;
    apply_evidence(
        app,
        state,
        node,
        version,
        summary,
        allow_front_switch,
        storm,
        l1_stall,
        Some(health),
        assess_started_at,
        confirmed_silent_drop,
        chain_front_deadlock_escaped,
        origin_kind,
        can_switch_business_backup,
        chronic_drip,
    )
    .await
}

#[cfg_attr(not(test), allow(dead_code))]
pub(super) async fn evaluate_front_alert(
    app: &tauri::AppHandle,
    state: &AppState,
    node: &str,
    version: TopologyVersion,
    storm: bool,
) {
    evaluate_front_alert_with_origin(app, state, node, version, storm, None, None).await;
}

pub(super) async fn evaluate_front_alert_with_origin(
    app: &tauri::AppHandle,
    state: &AppState,
    node: &str,
    version: TopologyVersion,
    storm: bool,
    front_group_id: Option<&str>,
    dependent_business_group_id: Option<&str>,
) {
    let assess_started_at = std::time::Instant::now();
    let origin_kind = front_group_id.map(|_| AttributionOriginKind::PureFront);
    let summary = assess_with_origin(
        state,
        node,
        version,
        None,
        true,
        front_group_id,
        origin_kind,
        dependent_business_group_id,
    )
    .await;
    let _ = apply_evidence(
        app,
        state,
        node,
        version,
        summary,
        true,
        storm,
        false,
        None,
        assess_started_at,
        false,
        false,
        origin_kind,
        false,
        false,
    )
    .await;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CloudIncidentEscalation {
    /// Immediately enqueue cross-cloud verification (proven DomesticCloud, strong suspicion, or
    /// stale multiplexed tunnel suspicion).
    enqueue_immediately: bool,
    /// Strictly true ONLY when isolated three-tier attribution proved `Outcome::DomesticCloud`
    /// (non-stale). NEVER set for `Outcome::Inconclusive` with `domestic_cloud == Incomplete`.
    proven_domestic_cloud: bool,
    allow_repeated_single_exit: bool,
    stale_suspected_at: Option<std::time::Instant>,
}

fn cloud_incident_escalation_detailed(
    summary: &ChainAttributionSummary,
    storm: bool,
    live: Option<DualProbeHealth>,
    assess_started_at: std::time::Instant,
) -> Option<CloudIncidentEscalation> {
    if summary.cloud_signal_ineligible {
        return None;
    }
    let severe_live = storm || matches!(live, Some(DualProbeHealth::TotalFailure));
    match summary.outcome {
        Outcome::DomesticCloud => Some(CloudIncidentEscalation {
            enqueue_immediately: true,
            proven_domestic_cloud: true,
            allow_repeated_single_exit: false,
            stale_suspected_at: None,
        }),
        Outcome::Inconclusive => {
            if !summary.has_any_valid_measurement() {
                return None;
            }
            let strong_cloud_hint = severe_live
                && ((summary.local_network.status == SegmentStatus::Healthy
                    && matches!(
                        summary.domestic_cloud.status,
                        SegmentStatus::Failed | SegmentStatus::Incomplete
                    ))
                    || summary.strong_alternate_cloud_proof);
            Some(CloudIncidentEscalation {
                enqueue_immediately: strong_cloud_hint,
                proven_domestic_cloud: false,
                allow_repeated_single_exit: severe_live,
                stale_suspected_at: None,
            })
        }
        Outcome::TransientSelfHealed
            if storm && matches!(live, Some(DualProbeHealth::TotalFailure)) =>
        {
            Some(CloudIncidentEscalation {
                enqueue_immediately: true,
                proven_domestic_cloud: false,
                allow_repeated_single_exit: false,
                stale_suspected_at: Some(assess_started_at),
            })
        }
        _ => None,
    }
}

#[cfg(test)]
fn cloud_incident_escalation(
    summary: &ChainAttributionSummary,
    storm: bool,
    live: Option<DualProbeHealth>,
    assess_started_at: std::time::Instant,
) -> Option<(bool, bool, Option<std::time::Instant>)> {
    cloud_incident_escalation_detailed(summary, storm, live, assess_started_at).map(|esc| {
        (
            esc.enqueue_immediately,
            esc.allow_repeated_single_exit,
            esc.stale_suspected_at,
        )
    })
}

/// Pure source-eligibility guard (F5): returns `true` only when the attribution source is
/// permitted to contribute shared global-cloud observations and actually traverses `GlobalPreAccel`.
fn source_eligible_for_global_cloud_observation(
    summary: &ChainAttributionSummary,
    topology: &CompiledRoutingTopology,
    node: &str,
    origin_kind: Option<AttributionOriginKind>,
) -> bool {
    if summary.cloud_signal_ineligible
        || summary.origin_route_unconfirmed
        || summary.affinity_group_name.is_some()
        || summary.cloud_scope == Some(ChainCloudScope::Affinity)
        || matches!(origin_kind, Some(AttributionOriginKind::IndependentReadonly))
    {
        return false;
    }
    if topology.bindings.is_empty() {
        return summary.cloud_id.is_some();
    }
    let binding_global = matches!(
        topology.bindings.get(node),
        Some(CompiledDialerBinding::GlobalPreAccel)
    ) || summary.from_relay_id.as_deref().is_some_and(|fid| {
        matches!(
            topology.bindings.get(fid),
            Some(CompiledDialerBinding::GlobalPreAccel)
        )
    });
    binding_global
}

/// Pure action-label resolver (F2): single-node or non-switchable business groups NEVER emit
/// misleading `verify_backup` on `Gate::RecoverOnly`; they emit `observe_only` instead.
fn resolve_attribution_action_label(
    decision: Gate,
    outcome: Outcome,
    awaiting_cloud: bool,
    has_backup_capability: bool,
) -> &'static str {
    match decision {
        Gate::ConfirmedLanding => "verified_exit_fault",
        Gate::RecoverOnly => {
            if has_backup_capability {
                "verify_backup"
            } else {
                "observe_only"
            }
        }
        _ if awaiting_cloud || outcome == Outcome::DomesticCloud => "check_cloud",
        _ => "hold",
    }
}

fn classify_hold_strike_policy(
    outcome: Outcome,
    awaiting_cloud: bool,
    confirmed_silent_drop: bool,
) -> (bool, bool) {
    if matches!(outcome, Outcome::DomesticCloud | Outcome::LocalNetwork) {
        return (true, false);
    }
    if awaiting_cloud && confirmed_silent_drop {
        return (false, true);
    }
    (false, false)
}

#[allow(clippy::too_many_arguments)]
async fn apply_evidence(
    app: &tauri::AppHandle,
    state: &AppState,
    node: &str,
    version: TopologyVersion,
    summary: ChainAttributionSummary,
    allow_front_switch: bool,
    storm: bool,
    l1_stall: bool,
    live: Option<DualProbeHealth>,
    assess_started_at: std::time::Instant,
    confirmed_silent_drop: bool,
    chain_front_deadlock_escaped: bool,
    origin_kind: Option<AttributionOriginKind>,
    can_switch_business_backup: bool,
    chronic_drip: bool,
) -> ActiveRouteEvaluation {
    let (_, topology) = state.routing_snapshot();
    if !state.is_routing_version(version)
        || state.shutting_down.load(Ordering::SeqCst)
        || state.probe_running.load(Ordering::SeqCst)
        || summary.node_id != node
    {
        return ActiveRouteEvaluation {
            gate: Gate::Stale,
            upstream_verified_single_path: false,
            observed_upstream_selections: Vec::new(),
            upstream_has_cloud: false,
            clear_storm_strikes_on_hold: !state.is_routing_version(version),
            preserve_strikes_on_pending_front_switch: false,
            park_silent_drop_on_pending_cloud_review: false,
            defer_silent_drop_on_unowned_cloud_review: false,
            pending_cloud_id: None,
            repeat_review_proof: super::chain_runtime::RepeatReviewProof::None,
            awaiting_cloud_review_for_l1: false,
            attribution_id: None,
        };
    }
    let affinity = summary.affinity_group_name.is_some();
    let cloud_observation_eligible =
        source_eligible_for_global_cloud_observation(&summary, &topology, node, origin_kind);
    let attribution_id = state.chain_runtime.alloc_attribution_id();
    let mut awaiting_cloud = false;
    let mut target_owns_cloud_review = false;
    let mut stale_cloud_already_cleared = false;
    let mut repeat_review_proof = super::chain_runtime::RepeatReviewProof::None;
    if let Some(cloud) = summary.cloud_id.as_deref().filter(|_| !affinity) {
        if state
            .chain_runtime
            .pending_selector(version.core_session_id)
            .is_some()
        {
            let recorded_id = state.chain_runtime.record_with_id(
                &state.paths.runtime_dir,
                version,
                &summary,
                "reconcile_cloud",
                None,
                Some(attribution_id),
            );
            return ActiveRouteEvaluation {
                gate: Gate::Hold,
                upstream_verified_single_path: false,
                observed_upstream_selections: Vec::new(),
                upstream_has_cloud: true,
                clear_storm_strikes_on_hold: true,
                preserve_strikes_on_pending_front_switch: false,
                park_silent_drop_on_pending_cloud_review: false,
                defer_silent_drop_on_unowned_cloud_review: false,
                pending_cloud_id: None,
                repeat_review_proof: super::chain_runtime::RepeatReviewProof::None,
                awaiting_cloud_review_for_l1: false,
                attribution_id: recorded_id,
            };
        }
        let escalation = if cloud_observation_eligible {
            cloud_incident_escalation_detailed(&summary, storm, live, assess_started_at)
        } else {
            None
        };
        if let Some(CloudIncidentEscalation {
            enqueue_immediately,
            proven_domestic_cloud,
            allow_repeated_single_exit,
            stale_suspected_at,
        }) = escalation
        {
            if stale_suspected_at.is_some()
                && state
                    .chain_runtime
                    .stale_review_already_cleared(version, cloud, node)
            {
                // Cloud already cleared one stale-mux review for this exact `(version, cloud, node)`
                // without switching clouds; break the infinite Hold loop and let the watchdog
                // fail over away from the broken exit.
                stale_cloud_already_cleared = true;
            } else {
                let mut effective_allow_repeat = allow_repeated_single_exit;
                if allow_repeated_single_exit
                    && !enqueue_immediately
                    && !proven_domestic_cloud
                    && stale_suspected_at.is_none()
                {
                    let ticket = state
                        .chain_runtime
                        .active_repeat_review_proof(version, cloud, node);
                    match ticket {
                        super::chain_runtime::RepeatReviewProof::ControlHealthy => {
                            if !state.has_local_network_suppression()
                                && summary.local_network.status == SegmentStatus::Healthy
                                && summary.domestic_cloud.status == SegmentStatus::Healthy
                            {
                                repeat_review_proof = ticket;
                                effective_allow_repeat = false;
                            } else {
                                state.chain_runtime.revoke_repeat_reviews_for_cloud(cloud);
                            }
                        }
                        super::chain_runtime::RepeatReviewProof::AllComparedFailed => {
                            // `AllComparedFailed` only proves another cloud did not rescue this
                            // exit; require live local + domestic cloud health and zero local
                            // interface suppression before letting it skip re-entering repeat Hold.
                            if !state.has_local_network_suppression()
                                && summary.local_network.status == SegmentStatus::Healthy
                                && summary.domestic_cloud.status == SegmentStatus::Healthy
                                && summary.cloud_selection_rechecked
                            {
                                repeat_review_proof = ticket;
                                effective_allow_repeat = false;
                            } else {
                                state.chain_runtime.revoke_repeat_reviews_for_cloud(cloud);
                            }
                        }
                        super::chain_runtime::RepeatReviewProof::None => {}
                    }
                }
                if state.chain_runtime.observe_cloud_incident_with_evidence(
                    version,
                    cloud,
                    node,
                    enqueue_immediately,
                    proven_domestic_cloud,
                    effective_allow_repeat,
                    stale_suspected_at,
                    Some(&attribution_id),
                ) {
                    state.watchdog_wake_notify.notify_one();
                }
            }
        } else if cloud_observation_eligible
            && summary.outcome == Outcome::TransientSelfHealed
            && storm
            && live.is_some()
            && !matches!(live, Some(DualProbeHealth::TotalFailure))
        {
            // Shared-cloud protection against fake-green single-hop 204 + multiplexed storm:
            // record a weak observation (`enqueue=false, proven=false, allow_repeat=false`).
            // The first exit can still recover, but if a SECOND distinct exit on the same cloud
            // storms within 90s (`shared == true`), escalate cross-cloud review immediately and
            // hold further exit switches so innocent exits are spared.
            if state.chain_runtime.observe_cloud_incident_with_evidence(
                version,
                cloud,
                node,
                false,
                false,
                false,
                None,
                Some(&attribution_id),
            ) {
                state.watchdog_wake_notify.notify_one();
            }
        }
        if state.chain_runtime.cloud_review_blocking_target(
            version,
            cloud,
            node,
            stale_cloud_already_cleared,
        ) {
            awaiting_cloud = true;
            repeat_review_proof = super::chain_runtime::RepeatReviewProof::None;
            target_owns_cloud_review = state
                .chain_runtime
                .cloud_review_pending_for_target(version, cloud, node);
        } else if summary.fallback_internal_drifted {
            // Mihomo's internal `PREACCEL_FALLBACK_GROUP` flipped mid-attribution while routing
            // generations and outer selection stayed untouched: keep `Gate::Hold` (never blame the
            // exit), and coalesce one rate-limited lightweight suspect-E2E check on the global
            // pre-acceleration guard.
            state.request_preaccel_suspect_e2e_check();
        }
    } else if !affinity
        && summary.fallback_internal_drifted
        && state
            .chain_runtime
            .pending_selector(version.core_session_id)
            .is_none()
    {
        state.request_preaccel_suspect_e2e_check();
    }
    let mut upstream_single_ok =
        upstream_verified_single_path(&summary, &topology, live, awaiting_cloud);
    let mut decision = evidence_gate_with_all_signals(
        &summary,
        &topology,
        live,
        awaiting_cloud,
        storm,
        l1_stall,
        stale_cloud_already_cleared,
        confirmed_silent_drop,
        chain_front_deadlock_escaped,
        chronic_drip,
    );
    // Only clear accumulated storm/silent-drop strikes automatically for confirmed domestic-cloud
    // or local-network incidents (or non-silent-drop pending cloud review). Park the original
    // confirmed silent-drop hit ONLY when THIS exact `(version, cloud, node)` owns an active or
    // queued cross-cloud review so sibling exits can never be parked without a settling review.
    let (mut clear_storm_strikes_on_hold, raw_park_silent_drop) =
        classify_hold_strike_policy(summary.outcome, awaiting_cloud, confirmed_silent_drop);
    let park_silent_drop_on_pending_cloud_review = raw_park_silent_drop && target_owns_cloud_review;
    let defer_silent_drop_on_unowned_cloud_review =
        raw_park_silent_drop && !target_owns_cloud_review;
    let mut preserve_strikes_on_pending_front_switch = false;
    let has_backup_capability =
        can_switch_business_backup && summary.has_business_backup_candidates;
    let mut action = resolve_attribution_action_label(
        decision,
        summary.outcome,
        awaiting_cloud,
        has_backup_capability,
    );
    let mut recovered = None;
    if affinity && summary.outcome == Outcome::DomesticCloud {
        let refreshed = tokio::time::timeout(
            Duration::from_millis(2800),
            refresh_affinity(state, version, &summary),
        )
        .await
        .ok()
        .flatten();
        action = match refreshed {
            Some(true) => "affinity_switched",
            Some(false) => "affinity_unchanged",
            None => "affinity_unconfirmed",
        };
    }
    if !awaiting_cloud && summary.outcome == Outcome::FrontHop {
        if let Some(front) = summary.from_relay_id.as_deref().filter(|id| *id != node) {
            let (health, latency) = dual_health_to_runtime(DualProbeHealth::TotalFailure);
            state.record_node_health_probe(front, health, latency);
            if storm {
                let now = std::time::Instant::now();
                let first = state.node_health_pool.write().is_ok_and(|mut pool| {
                    if pool
                        .get(front)
                        .is_some_and(|entry| entry.is_in_storm_cooldown(now))
                    {
                        return false;
                    }
                    pool.record_session_storm_failure(front, now);
                    true
                });
                if first {
                    if let Ok(db) = state.storage.lock() {
                        let _ = db.record_node_instability_event(
                            front,
                            catcloud_core::models::NodeInstabilityEventKind::SessionStorm,
                            "前置双源失败，同入口独立参照正常，断流归于前置",
                        );
                    }
                }
            }
        }
    }
    if !awaiting_cloud && summary.outcome == Outcome::FrontToLanding {
        if let Some(from) = summary.from_relay_id.as_deref() {
            state.chain_runtime.cool_pair(from, node);
        }
    }
    if !awaiting_cloud
        && allow_front_switch
        && matches!(summary.outcome, Outcome::FrontHop | Outcome::FrontToLanding)
    {
        if let (Some(group), Some(old), Some(new)) = (
            summary.relay_group_id.as_deref(),
            summary.from_relay_id.as_deref(),
            summary.to_relay_id.as_deref(),
        ) {
            if old != new
                && topology.select_group_ids.contains(group)
                && !state.chain_runtime.pair_cooling(new, node)
                && state
                    .group_last_auto_switch_elapsed(group)
                    .is_none_or(|elapsed| elapsed >= Duration::from_secs(45))
            {
                let scope = if summary.outcome == Outcome::FrontToLanding {
                    ChainRelayTeardownScope::TargetedLandings(
                        [node.to_owned()].into_iter().collect(),
                    )
                } else {
                    ChainRelayTeardownScope::AllDependents
                };
                let switched = commands::switch_chain_front_verified(
                    app, state, group, old, new, version, scope,
                )
                .await;
                match switched {
                    Ok(_) => {
                        decision = Gate::Hold;
                        upstream_single_ok = false;
                        clear_storm_strikes_on_hold = true;
                        state.record_group_auto_switch(group);
                        action = "front_switched";
                        let current = state.routing_snapshot().0;
                        if same_switch(version, current) {
                            if let Some(name) = topology.node_names.get(node) {
                                let runtime = state.snapshot_runtime();
                                let secret = state.adapter.controller_secret().await;
                                let host = match runtime.controller_host.trim() {
                                    "" | "0.0.0.0" | "::" => "127.0.0.1".to_owned(),
                                    addr if addr.contains(':') && !addr.starts_with('[') => {
                                        format!("[{addr}]")
                                    }
                                    addr => addr.to_owned(),
                                };
                                if let Ok(client) = reqwest::Client::builder().no_proxy().build() {
                                    let probe = super::probes::probe_compiled_proxy_dual_health(
                                        &client,
                                        &host,
                                        runtime.controller_port,
                                        &secret,
                                        name,
                                        2000,
                                    );
                                    if let Ok(result) =
                                        tokio::time::timeout(Duration::from_millis(2200), probe)
                                            .await
                                    {
                                        if state.is_routing_version(current) {
                                            recovered = Some(matches!(
                                                result,
                                                DualProbeHealth::FullHealthy(_)
                                            ));
                                            record_passive(state, current, node, result);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Err(ref err) if err.starts_with("CHAIN_SELECTION_PENDING:") => {
                        // Post-write unknown state: MUST reconcile front selection before touching
                        // the business group, but preserve accumulated strikes across the single
                        // `InvalidateSelectionOnExit` route_selection_gen bump.
                        decision = Gate::Hold;
                        upstream_single_ok = false;
                        clear_storm_strikes_on_hold = false;
                        preserve_strikes_on_pending_front_switch = true;
                        action = "reconcile_selection";
                    }
                    Err(ref err)
                        if err.starts_with("ROUTING_VERSION_CHANGED:")
                            || err.starts_with("ACTIVE_NODE_CHANGED:")
                            || err.starts_with("CHAIN_SELECTION_RECONCILED:") =>
                    {
                        decision = Gate::Hold;
                        upstream_single_ok = false;
                        clear_storm_strikes_on_hold = true;
                        action = "reconcile_selection";
                    }
                    Err(_) => {
                        // Definitive pre-write refusal (e.g., shared front deferred, target invalid,
                        // freeze failed) where the core selection was NOT modified: because
                        // `FrontHop`/`FrontToLanding` + `!awaiting_cloud` already verified local
                        // network and domestic cloud health, let a 2nd-wave deadlock escape proceed
                        // to `Gate::RecoverOnly` even under `TotalFailure` so the business group can
                        // evacuate to an independent healthy backup; otherwise Hold WITHOUT wiping
                        // strikes.
                        upstream_single_ok = false;
                        clear_storm_strikes_on_hold = false;
                        if chain_front_deadlock_escaped && live.is_some() {
                            decision = Gate::RecoverOnly;
                            action = resolve_attribution_action_label(
                                decision,
                                summary.outcome,
                                false,
                                has_backup_capability,
                            );
                        } else {
                            decision = Gate::Hold;
                            action = "front_switch_skipped";
                        }
                    }
                }
            }
        }
    }
    let observed_upstream_selections = if upstream_single_ok {
        summary.observed_upstream_selections.clone()
    } else {
        Vec::new()
    };
    let recorded_id = state.chain_runtime.record_with_id(
        &state.paths.runtime_dir,
        version,
        &summary,
        action,
        recovered,
        Some(attribution_id),
    );
    let awaiting_cloud_review_for_l1 = awaiting_cloud
        && !matches!(summary.outcome, Outcome::DomesticCloud | Outcome::LocalNetwork);
    ActiveRouteEvaluation {
        gate: decision,
        upstream_verified_single_path: upstream_single_ok,
        observed_upstream_selections,
        upstream_has_cloud: summary.cloud_id.is_some() || summary.cloud_scope.is_some(),
        clear_storm_strikes_on_hold,
        preserve_strikes_on_pending_front_switch,
        park_silent_drop_on_pending_cloud_review,
        defer_silent_drop_on_unowned_cloud_review,
        pending_cloud_id: (park_silent_drop_on_pending_cloud_review || awaiting_cloud_review_for_l1)
            .then(|| summary.cloud_id.clone())
            .flatten(),
        repeat_review_proof,
        awaiting_cloud_review_for_l1,
        attribution_id: recorded_id,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_confirmed_exit_fault_may_charge_landing() {
        for outcome in [
            Outcome::LocalNetwork,
            Outcome::DomesticCloud,
            Outcome::FrontHop,
            Outcome::FrontToLanding,
            Outcome::TransientSelfHealed,
            Outcome::Inconclusive,
        ] {
            assert!(!decide(outcome, true).may_charge());
        }
        assert!(!decide(Outcome::Landing, false).may_charge());
        assert!(decide(Outcome::Landing, true).may_charge());
        assert!(decide(Outcome::Inconclusive, false).may_recover());
        assert!(!decide(Outcome::LocalNetwork, false).may_recover());
    }

    #[test]
    fn four_innocent_exits_never_receive_storm_or_sweep_penalties() {
        let cloud = CompiledDialerBinding::GlobalPreAccel;
        let mut penalties = Vec::new();
        for (index, outcome) in [
            Outcome::Inconclusive,
            Outcome::DomesticCloud,
            Outcome::LocalNetwork,
            Outcome::DomesticCloud,
        ]
        .into_iter()
        .enumerate()
        {
            if decide(outcome, false).may_charge()
                || passive_allowed(Some(&cloud), DualProbeHealth::TotalFailure)
            {
                penalties.push(index);
            }
        }
        assert!(penalties.is_empty());
        assert!(passive_allowed(
            Some(&cloud),
            DualProbeHealth::FullHealthy(42)
        ));
        assert!(!passive_allowed(None, DualProbeHealth::TotalFailure));
        assert!(passive_allowed(
            Some(&CompiledDialerBinding::Direct),
            DualProbeHealth::TotalFailure
        ));
    }

    #[test]
    fn shared_cloud_incident_spares_four_exits_but_real_exit_uses_persistent_penalty() {
        use crate::watchdog::policy::WatchdogFailoverTrigger;
        use crate::watchdog::runner::persist_attributed_outage;
        use catcloud_core::models::{ProxyNode, SubscriptionRecord};
        use catcloud_core::storage::Storage;
        use catcloud_core::strategy::health_pool::NodeHealthPool;
        use std::sync::{Mutex, RwLock};
        use std::time::Instant;

        let store = Storage::open_in_memory().unwrap();
        store
            .upsert_subscription(&SubscriptionRecord {
                id: "fixture".into(),
                name: "fixture".into(),
                ..Default::default()
            })
            .unwrap();
        let exits = ["first", "second", "third", "fourth"];
        for id in exits {
            store
                .upsert_node(&ProxyNode {
                    id: id.into(),
                    sub_id: "fixture".into(),
                    name: id.into(),
                    protocol: "anytls".into(),
                    enabled: true,
                    multiplier: 1.0,
                    ..Default::default()
                })
                .unwrap();
        }
        let storage = Mutex::new(store);
        let pool = RwLock::new(NodeHealthPool::new());
        let runtime = crate::watchdog::ChainRuntime::default();
        let version = TopologyVersion::default();
        let trigger = WatchdogFailoverTrigger::TotalOutage { fail_count: 2 };
        let now = Instant::now();
        let commit = |node: &str, outcome, allowed| {
            persist_attributed_outage(
                decide(outcome, allowed),
                &storage,
                &pool,
                node,
                trigger,
                true,
                true,
                "two-hop test",
                now,
            )
        };
        for (index, node) in exits.into_iter().enumerate() {
            let outcome = if index == 0 {
                Outcome::Inconclusive
            } else {
                Outcome::DomesticCloud
            };
            let scheduled = runtime.observe_failure(version, "cloud", node, false);
            assert_eq!(scheduled, index == 1);
            assert_eq!(runtime.cloud_review_pending(version, "cloud"), index >= 1);
            assert!(!commit(node, outcome, false));
            assert!(!pool.read().unwrap().is_in_cooldown(node, now));
            assert!(
                storage
                    .lock()
                    .unwrap()
                    .get_probe_snapshot(node, None)
                    .unwrap()
                    .is_none()
            );
        }
        let request = runtime.take_cross_cloud_request(version).unwrap();
        assert_eq!(request.node_id, "second");
        assert_eq!(request.cloud_id, "cloud");
        assert!(runtime.cloud_review_pending(version, "cloud"));
        runtime.finish_cloud_review(version);
        assert!(!runtime.cloud_review_pending(version, "cloud"));
        assert!(!commit("third", Outcome::Landing, false));
        assert!(commit("third", Outcome::Landing, true));
        assert!(pool.read().unwrap().is_in_cooldown("third", now));
        let snapshot = storage
            .lock()
            .unwrap()
            .get_probe_snapshot("third", None)
            .unwrap()
            .unwrap();
        assert_eq!(snapshot.recent_instability_count, 1);
        assert_eq!(snapshot.recent_storm_count, 1);
        assert!(persist_attributed_outage(
            decide(Outcome::Landing, true),
            &storage,
            &pool,
            "fourth",
            trigger,
            true,
            false,
            "verified without storm",
            now,
        ));
        let snapshot = storage
            .lock()
            .unwrap()
            .get_probe_snapshot("fourth", None)
            .unwrap()
            .unwrap();
        assert_eq!(snapshot.recent_instability_count, 1);
        assert_eq!(snapshot.recent_storm_count, 0);
        let mut pool = pool.write().unwrap();
        pool.reset_node_at("fourth", now + Duration::from_secs(1));
        let entry = pool.get("fourth").unwrap();
        assert!(!entry.is_in_storm_cooldown(now));
        assert_eq!(entry.cooldown_remaining_sec(now), 900);
        assert!(!entry.is_in_cooldown(now + Duration::from_secs(901)));
    }

    #[test]
    fn successful_switch_only_authorizes_its_own_commit() {
        let version = TopologyVersion::default();
        let mut after = version;
        after.route_selection_gen += 1;
        assert!(same_switch(version, after));
        after.route_selection_gen += 1;
        assert!(!same_switch(version, after));
        after.route_selection_gen -= 1;
        after.topology_gen += 1;
        assert!(!same_switch(version, after));
    }

    #[test]
    fn cloud_escalation_detects_degraded_domestic_cloud_and_stale_multiplexed_tunnel() {
        use super::super::chain_attribution::ProbeSample;
        let started = std::time::Instant::now();
        let sample = |status: SegmentStatus, delay_ms: Option<u64>| {
            let mut s = ProbeSample::default();
            s.status = status;
            s.delay_ms = delay_ms;
            s
        };
        let make_summary = |outcome: Outcome,
                            local: SegmentStatus,
                            cloud: SegmentStatus,
                            alt: SegmentStatus,
                            alt_cloud_healthy: bool,
                            strong_alt_proof: bool| {
            ChainAttributionSummary {
                outcome,
                blame_allowed: false,
                node_id: "exit-1".into(),
                relay_group_id: None,
                from_relay_id: None,
                to_relay_id: None,
                cloud_id: Some("cloud-sh".into()),
                cloud_scope: None,
                affinity_group_name: None,
                cloud_selection_rechecked: true,
                alternate_cloud_id: None,
                business_group_id: None,
                business_backup_id: None,
                origin_group_id: None,
                origin_kind: None,
                origin_route_unconfirmed: false,
                evidence_note: String::new(),
                suggested_action: Action::KeepCurrent,
                local_network: sample(local, (local == SegmentStatus::Healthy).then_some(15)),
                domestic_cloud: sample(cloud, None),
                front_path: ProbeSample::default(),
                control_path: sample(SegmentStatus::Incomplete, None),
                alternate_path: sample(alt, (alt == SegmentStatus::Healthy).then_some(480)),
                business_backup_path: ProbeSample::default(),
                landing_segment: ProbeSample::default(),
                alternate_cloud_healthy: alt_cloud_healthy,
                strong_alternate_cloud_proof: strong_alt_proof,
                observed_upstream_selections: Vec::new(),
                uncomposable_topology: false,
                fallback_internal_drifted: false,
                has_business_backup_candidates: false,
                cloud_signal_ineligible: false,
            }
        };

        // 09:42 incident shape: healthy local net + incomplete domestic cloud + storm => immediate escalation.
        let degraded_cloud = make_summary(
            Outcome::Inconclusive,
            SegmentStatus::Healthy,
            SegmentStatus::Incomplete,
            SegmentStatus::NotProbed,
            false,
            false,
        );
        assert_eq!(
            cloud_incident_escalation(
                &degraded_cloud,
                true,
                Some(DualProbeHealth::TotalFailure),
                started
            ),
            Some((true, true, None))
        );

        // 3-hop false-positive guard: alternate_path populated from healthy front_trials (same
        // cloud!) MUST NOT set strong_cloud_hint when strong_alternate_cloud_proof is false.
        let three_hop_front_alt = make_summary(
            Outcome::Inconclusive,
            SegmentStatus::Healthy,
            SegmentStatus::Healthy,
            SegmentStatus::Healthy,
            false,
            false,
        );
        assert_eq!(
            cloud_incident_escalation(
                &three_hop_front_alt,
                true,
                Some(DualProbeHealth::TotalFailure),
                started
            ),
            Some((false, true, None))
        );

        // B4: Weak single incidental alternate-cloud hit while active cloud + same-entry ref are
        // healthy (`strong_alternate_cloud_proof == false`) must NOT force immediate enqueue.
        let weak_single_alt = make_summary(
            Outcome::Inconclusive,
            SegmentStatus::Healthy,
            SegmentStatus::Healthy,
            SegmentStatus::Healthy,
            true,
            false,
        );
        assert_eq!(
            cloud_incident_escalation(
                &weak_single_alt,
                true,
                Some(DualProbeHealth::TotalFailure),
                started
            ),
            Some((false, true, None))
        );

        // Strong alternate cloud proof in isolated probing escalates immediately.
        let alternate_cloud_ok = make_summary(
            Outcome::Inconclusive,
            SegmentStatus::Healthy,
            SegmentStatus::Healthy,
            SegmentStatus::Healthy,
            true,
            true,
        );
        assert_eq!(
            cloud_incident_escalation(
                &alternate_cloud_ok,
                true,
                Some(DualProbeHealth::TotalFailure),
                started
            ),
            Some((true, true, None))
        );

        // Confirmed landing fault never triggers cross-cloud.
        let landing_fault = make_summary(
            Outcome::Landing,
            SegmentStatus::Healthy,
            SegmentStatus::Healthy,
            SegmentStatus::Failed,
            false,
            false,
        );
        assert_eq!(
            cloud_incident_escalation(
                &landing_fault,
                true,
                Some(DualProbeHealth::TotalFailure),
                started
            ),
            None
        );

        // Stale multiplexed tunnel: isolated probe self-healed while live storm + total failure persist.
        let stale_mux = make_summary(
            Outcome::TransientSelfHealed,
            SegmentStatus::Healthy,
            SegmentStatus::Healthy,
            SegmentStatus::NotProbed,
            false,
            false,
        );
        assert_eq!(
            cloud_incident_escalation(
                &stale_mux,
                true,
                Some(DualProbeHealth::TotalFailure),
                started
            ),
            Some((true, false, Some(started)))
        );
        // Transient self-heal without BOTH live storm and total failure must not trigger cross-cloud.
        assert_eq!(
            cloud_incident_escalation(
                &stale_mux,
                false,
                Some(DualProbeHealth::TotalFailure),
                started
            ),
            None
        );
        assert_eq!(
            cloud_incident_escalation(
                &stale_mux,
                true,
                Some(DualProbeHealth::Degraded {
                    passed_delay_ms: 200,
                    failed_source: "Google",
                }),
                started
            ),
            None
        );
    }

    #[test]
    fn preaccel_live_storm_degraded_and_l1_stall_unlock_recover_only_when_upstream_healthy() {
        use super::super::chain_attribution::{ChainCloudScope, ProbeSample};
        let sample = |status: SegmentStatus, delay_ms: Option<u64>| {
            let mut s = ProbeSample::default();
            s.status = status;
            s.delay_ms = delay_ms;
            s
        };
        let mut summary = ChainAttributionSummary {
            outcome: Outcome::TransientSelfHealed,
            blame_allowed: false,
            node_id: "tw-02-a".into(),
            relay_group_id: None,
            from_relay_id: None,
            to_relay_id: None,
            cloud_id: Some("cloud-hz".into()),
            cloud_scope: Some(ChainCloudScope::Global),
            affinity_group_name: None,
            cloud_selection_rechecked: true,
            alternate_cloud_id: None,
            business_group_id: Some("grp-tw".into()),
            business_backup_id: None,
            origin_group_id: None,
            origin_kind: None,
            origin_route_unconfirmed: false,
            evidence_note: String::new(),
            suggested_action: Action::KeepCurrent,
            local_network: sample(SegmentStatus::Healthy, Some(18)),
            domestic_cloud: sample(SegmentStatus::Healthy, Some(42)),
            front_path: ProbeSample::default(),
            control_path: sample(SegmentStatus::Healthy, Some(180)),
            alternate_path: ProbeSample::default(),
            business_backup_path: ProbeSample::default(),
            landing_segment: ProbeSample::default(),
            alternate_cloud_healthy: false,
            strong_alternate_cloud_proof: false,
            observed_upstream_selections: vec![("⚡ 国内预加速入口".into(), "云-HZ".into())],
            uncomposable_topology: false,
            fallback_internal_drifted: false,
            has_business_backup_candidates: false,
            cloud_signal_ineligible: false,
        };
        let mut topology = CompiledRoutingTopology::default();
        topology.select_group_ids.insert("grp-front-select".into());

        // 1. Healthy single-path domestic cloud + live concurrency storm (FullHealthy or Degraded)
        //    or L1 TLS blackhole MUST unlock `Gate::RecoverOnly` instead of wiping strikes on Hold.
        let degraded = Some(DualProbeHealth::Degraded {
            passed_delay_ms: 190,
            failed_source: "Cloudflare",
        });
        assert!(upstream_verified_single_path(
            &summary,
            &topology,
            degraded,
            false
        ));
        assert_eq!(
            evidence_gate_with_signals(
                &summary,
                &topology,
                Some(DualProbeHealth::FullHealthy(180)),
                false,
                true,
                false,
                false,
            ),
            Gate::RecoverOnly
        );
        assert_eq!(
            evidence_gate_with_signals(&summary, &topology, degraded, false, true, false, false),
            Gate::RecoverOnly
        );
        assert_eq!(
            evidence_gate_with_signals(
                &summary,
                &topology,
                Some(DualProbeHealth::FullHealthy(180)),
                false,
                false,
                true,
                false,
            ),
            Gate::RecoverOnly
        );
        assert_eq!(
            evidence_gate_with_signals(&summary, &topology, degraded, false, false, false, false),
            Gate::RecoverOnly
        );

        // 2. Counterexamples:
        //    - plain self-heal (no storm/L1/degraded) => Hold
        //    - live == None (front alert, no active probe) => Hold (never pollutes verify_backup)
        //    - Global cloud TotalFailure + storm BEFORE cloud stale review cleared => Hold
        //    - Global cloud TotalFailure + storm AFTER stale review already cleared => RecoverOnly!
        //    - Affinity cloud TotalFailure + storm (no global cross-cloud) => RecoverOnly!
        //    - Pending cloud review => Hold even when storm/L1/cleared are true.
        assert_eq!(
            evidence_gate_with_signals(
                &summary,
                &topology,
                Some(DualProbeHealth::FullHealthy(180)),
                false,
                false,
                false,
                false,
            ),
            Gate::Hold
        );
        assert_eq!(
            evidence_gate_with_signals(&summary, &topology, None, false, true, false, false),
            Gate::Hold
        );
        assert_eq!(
            evidence_gate_with_signals(
                &summary,
                &topology,
                Some(DualProbeHealth::TotalFailure),
                false,
                true,
                false,
                false,
            ),
            Gate::Hold
        );
        assert_eq!(
            evidence_gate_with_signals(
                &summary,
                &topology,
                Some(DualProbeHealth::TotalFailure),
                false,
                true,
                false,
                true,
            ),
            Gate::RecoverOnly
        );
        let mut affinity_summary = summary.clone();
        affinity_summary.affinity_group_name = Some("aff-hz".into());
        assert_eq!(
            evidence_gate_with_signals(
                &affinity_summary,
                &topology,
                Some(DualProbeHealth::TotalFailure),
                false,
                true,
                false,
                false,
            ),
            Gate::RecoverOnly
        );
        // Affinity + TotalFailure + l1_stall WITHOUT storm MUST NOT bypass TotalFailure guard.
        assert_eq!(
            evidence_gate_with_signals(
                &affinity_summary,
                &topology,
                Some(DualProbeHealth::TotalFailure),
                false,
                false,
                true,
                false,
            ),
            Gate::Hold
        );
        assert_eq!(
            evidence_gate_with_signals(&summary, &topology, degraded, true, true, true, true),
            Gate::Hold
        );
        assert!(!upstream_verified_single_path(
            &summary,
            &topology,
            degraded,
            true
        ));

        // 3. Degraded DIRECT fallback (`cloud_scope=Some, cloud_id=None`) MUST stay Hold and
        //    fail closed for single-path positive control (A-P1-3).
        let mut direct_fallback = summary.clone();
        direct_fallback.cloud_id = None;
        direct_fallback.cloud_selection_rechecked = false;
        direct_fallback.domestic_cloud = ProbeSample::default();
        assert_eq!(
            evidence_gate_with_signals(
                &direct_fallback,
                &topology,
                degraded,
                false,
                true,
                true,
                true,
            ),
            Gate::Hold
        );
        assert!(!upstream_verified_single_path(
            &direct_fallback,
            &topology,
            degraded,
            false
        ));

        // 4. Inconclusive + KeepCurrent with healthy local/cloud unlocks RecoverOnly for Degraded/storm/L1,
        //    but NEVER when domestic_cloud is Incomplete/Failed or cloud selection was not rechecked;
        //    and unconfirmed shared-cloud TotalFailure NEVER blesses positive-control charging (A-P1-4).
        summary.outcome = Outcome::Inconclusive;
        assert_eq!(
            evidence_gate_with_signals(&summary, &topology, degraded, false, false, false, false),
            Gate::RecoverOnly
        );
        assert!(!upstream_verified_single_path(
            &summary,
            &topology,
            Some(DualProbeHealth::TotalFailure),
            false,
        ));
        let mut incomplete_cloud = summary.clone();
        incomplete_cloud.domestic_cloud = sample(SegmentStatus::Incomplete, None);
        assert_eq!(
            evidence_gate_with_signals(
                &incomplete_cloud,
                &topology,
                degraded,
                false,
                true,
                true,
                false,
            ),
            Gate::Hold
        );
        assert!(!upstream_verified_single_path(
            &incomplete_cloud,
            &topology,
            degraded,
            false
        ));

        let mut unverified_cloud = summary.clone();
        unverified_cloud.cloud_selection_rechecked = false;
        assert_eq!(
            evidence_gate_with_signals(
                &unverified_cloud,
                &topology,
                degraded,
                false,
                true,
                true,
                false,
            ),
            Gate::Hold
        );
        assert!(!upstream_verified_single_path(
            &unverified_cloud,
            &topology,
            degraded,
            false
        ));

        // 5. 3-hop chain front health guard (A-P1-2): missing/failed/incomplete `front_path` or
        //    non-select LB front group MUST fail closed for both recovery and positive control.
        let mut chain_front = summary.clone();
        chain_front.outcome = Outcome::TransientSelfHealed;
        chain_front.from_relay_id = Some("hk-front-1".into());
        chain_front.relay_group_id = Some("grp-front-select".into());
        chain_front.front_path = sample(SegmentStatus::Incomplete, None);
        assert_eq!(
            evidence_gate_with_signals(&chain_front, &topology, degraded, false, true, false, false),
            Gate::Hold
        );
        assert!(!upstream_verified_single_path(
            &chain_front,
            &topology,
            degraded,
            false
        ));
        chain_front.front_path = sample(SegmentStatus::Healthy, Some(55));
        assert_eq!(
            evidence_gate_with_signals(&chain_front, &topology, degraded, false, true, false, false),
            Gate::RecoverOnly
        );
        assert!(upstream_verified_single_path(
            &chain_front,
            &topology,
            degraded,
            false
        ));
        chain_front.relay_group_id = Some("grp-front-lb".into());
        assert_eq!(
            evidence_gate_with_signals(&chain_front, &topology, degraded, false, true, false, false),
            Gate::Hold
        );
        assert!(!upstream_verified_single_path(
            &chain_front,
            &topology,
            degraded,
            false
        ));

        // 6. Strict `candidate_binding == active_binding` positive-control guard (A-P0-1 & B-P1-4).
        let global = CompiledDialerBinding::GlobalPreAccel;
        let aff_a = CompiledDialerBinding::AffinityPreAccel("aff-a".into());
        let aff_b = CompiledDialerBinding::AffinityPreAccel("aff-b".into());
        let select_chain = CompiledDialerBinding::ChainGroup {
            group_id: "grp-front-select".into(),
            group_name: "Select".into(),
            is_select_group: true,
        };
        let lb_chain = CompiledDialerBinding::ChainGroup {
            group_id: "grp-front-lb".into(),
            group_name: "LB".into(),
            is_select_group: false,
        };
        assert!(same_upstream_binding_eligible(&global, Some(&global), true));
        assert!(!same_upstream_binding_eligible(&global, Some(&global), false));
        assert!(
            !same_upstream_binding_eligible(&aff_b, Some(&global), true),
            "GlobalPreAccel proof MUST NEVER bleed into a different AffinityPreAccel binding"
        );
        assert!(
            !same_upstream_binding_eligible(&global, Some(&aff_a), true),
            "AffinityPreAccel proof MUST NEVER bleed into GlobalPreAccel (which might be LB)"
        );
        assert!(!same_upstream_binding_eligible(
            &CompiledDialerBinding::Direct,
            Some(&CompiledDialerBinding::Direct),
            true
        ));
        assert!(!same_upstream_binding_eligible(&lb_chain, Some(&lb_chain), true));
        assert!(same_upstream_binding_eligible(
            &select_chain,
            Some(&select_chain),
            true
        ));

        // 7. ChainRuntime stale-review clearance:
        //    - `finish_cloud_review(version)` (`mark_stale_cleared = false`, used for busy-lock
        //      abandonment or `stale_inner_closed` mitigation) MUST release `cloud_review_pending`
        //      WITHOUT marking `stale_review_already_cleared` (A-R2-1).
        //    - ONLY `finish_cloud_review_with_stale_clearance(version, true)` (genuine `Noop`
        //      cloud clearance) sets `stale_review_already_cleared` to break infinite Hold loops.
        let runtime = crate::watchdog::ChainRuntime::default();
        let version = TopologyVersion::default();
        assert!(!runtime.stale_review_already_cleared(version, "cloud-hz", "tw-02-a"));
        assert!(runtime.observe_cloud_incident(
            version,
            "cloud-hz",
            "tw-02-a",
            true,
            false,
            Some(std::time::Instant::now()),
        ));
        let req = runtime
            .take_cross_cloud_request(version)
            .expect("stale cross-cloud request queued");
        assert_eq!(req.node_id, "tw-02-a");
        assert!(req.stale_suspected_at.is_some());
        runtime.finish_cloud_review(version);
        assert!(!runtime.cloud_review_pending(version, "cloud-hz"));
        assert!(
            !runtime.stale_review_already_cleared(version, "cloud-hz", "tw-02-a"),
            "mitigated stale_inner_closed or aborted review MUST NOT mark cloud stale-cleared"
        );

        let _ = runtime.observe_cloud_incident(
            version,
            "cloud-hz",
            "tw-02-a",
            true,
            false,
            Some(std::time::Instant::now()),
        );
        assert!(runtime.cloud_review_pending(version, "cloud-hz"));
        let _ = runtime
            .take_cross_cloud_request(version)
            .expect("second stale request queued");
        runtime.finish_cloud_review_with_stale_clearance(version, true);
        assert!(runtime.stale_review_already_cleared(version, "cloud-hz", "tw-02-a"));
        let mut next_gen = version;
        next_gen.route_selection_gen += 1;
        assert!(!runtime.stale_review_already_cleared(next_gen, "cloud-hz", "tw-02-a"));

        // Shared-cloud multi-exit storm protection: 1st exit does NOT hold; 2nd distinct exit
        // on the same cloud within 90s escalates cross-cloud review immediately.
        let runtime2 = crate::watchdog::ChainRuntime::default();
        assert!(!runtime2.observe_cloud_incident(version, "cloud-hz", "exit-1", false, false, None));
        assert!(!runtime2.cloud_review_pending(version, "cloud-hz"));
        assert!(runtime2.observe_cloud_incident(version, "cloud-hz", "exit-2", false, false, None));
        assert!(runtime2.cloud_review_pending(version, "cloud-hz"));
    }

    #[test]
    fn fixed_front_single_member_nested_and_escalated_group_deadlock_escape_gates() {
        use super::super::chain_attribution::ProbeSample;
        let sample = |status: SegmentStatus, delay_ms: Option<u64>| {
            let mut s = ProbeSample::default();
            s.status = status;
            s.delay_ms = delay_ms;
            s
        };
        let make_summary = |outcome: Outcome,
                            relay_group_id: Option<&str>,
                            from_relay_id: Option<&str>| ChainAttributionSummary {
            outcome,
            blame_allowed: false,
            node_id: "tw-hinet-ss".into(),
            relay_group_id: relay_group_id.map(str::to_owned),
            from_relay_id: from_relay_id.map(str::to_owned),
            to_relay_id: None,
            cloud_id: None,
            cloud_scope: None,
            affinity_group_name: None,
            cloud_selection_rechecked: false,
            alternate_cloud_id: None,
            business_group_id: Some("grp-tw".into()),
            business_backup_id: None,
            origin_group_id: None,
            origin_kind: None,
            origin_route_unconfirmed: false,
            evidence_note: String::new(),
            suggested_action: Action::KeepCurrent,
            local_network: sample(SegmentStatus::Healthy, Some(16)),
            domestic_cloud: ProbeSample::default(),
            front_path: ProbeSample::default(),
            control_path: ProbeSample::default(),
            alternate_path: ProbeSample::default(),
            business_backup_path: ProbeSample::default(),
            landing_segment: ProbeSample::default(),
            alternate_cloud_healthy: false,
            strong_alternate_cloud_proof: false,
            observed_upstream_selections: Vec::new(),
            uncomposable_topology: false,
            fallback_internal_drifted: false,
            has_business_backup_candidates: false,
            cloud_signal_ineligible: false,
        };

        let mut topology = CompiledRoutingTopology::default();
        topology.select_group_ids.insert("grp-front-multi".into());
        topology.group_members.insert(
            "grp-front-multi".into(),
            vec!["hk-1".into(), "hk-2".into()],
        );
        topology.select_group_ids.insert("grp-front-single".into());
        topology
            .group_members
            .insert("grp-front-single".into(), vec!["hk-only".into()]);
        topology
            .group_members
            .insert("grp-front-lb".into(), vec!["hk-1".into(), "hk-2".into()]);

        let healthy = Some(DualProbeHealth::FullHealthy(85));

        // 1. Fixed single-node ChainNode (`relay_group_id = None`) unlocks `RecoverOnly`.
        let fixed = make_summary(Outcome::FrontHop, None, Some("hk-ip4"));
        assert_eq!(
            evidence_gate_with_silent_drop_signals(
                &fixed, &topology, healthy, false, true, false, false, true, false,
            ),
            Gate::RecoverOnly
        );

        // 2. Single-member `ChainGroup` has no alternate front -> also unlocks `RecoverOnly`!
        let single_grp = make_summary(Outcome::FrontHop, Some("grp-front-single"), Some("hk-only"));
        assert_eq!(
            evidence_gate_with_silent_drop_signals(
                &single_grp, &topology, healthy, false, true, false, false, true, false,
            ),
            Gate::RecoverOnly
        );

        // 3. Multi-member switchable `select` `ChainGroup`:
        //    - Without deadlock escalation -> `Hold` so front-group switch handles it first.
        //    - With 2nd-wave deadlock escalation (`chain_front_deadlock_escaped = true`) ->
        //      `RecoverOnly` so business group can probe independent backup without blaming landing!
        let multi_grp = make_summary(Outcome::FrontHop, Some("grp-front-multi"), Some("hk-1"));
        assert_eq!(
            evidence_gate_with_silent_drop_signals(
                &multi_grp, &topology, healthy, false, true, false, false, true, false,
            ),
            Gate::Hold
        );
        assert_eq!(
            evidence_gate_with_silent_drop_signals(
                &multi_grp, &topology, healthy, false, true, false, false, true, true,
            ),
            Gate::RecoverOnly
        );

        // 4. Non-select LB / nested chain returning `Inconclusive + KeepCurrent`:
        //    - Ordinary timeout/snapshot failure (`uncomposable_topology = false`) -> strictly `Hold`!
        //    - Structural uncomposable topology (`uncomposable_topology = true`) + healthy DIRECT
        //      local network -> `RecoverOnly` (no blame on landing).
        //    - If local network is Incomplete/Failed or domestic cloud Failed/Incomplete -> strictly `Hold`.
        let mut inconclusive = make_summary(Outcome::Inconclusive, Some("grp-front-lb"), None);
        assert_eq!(
            evidence_gate_with_silent_drop_signals(
                &inconclusive, &topology, healthy, false, true, false, false, true, false,
            ),
            Gate::Hold,
            "generic Inconclusive (timeout/snapshot miss) MUST NOT unlock RecoverOnly"
        );
        inconclusive.uncomposable_topology = true;
        assert_eq!(
            evidence_gate_with_silent_drop_signals(
                &inconclusive, &topology, healthy, false, true, false, false, true, false,
            ),
            Gate::RecoverOnly
        );
        inconclusive.local_network = sample(SegmentStatus::Incomplete, None);
        assert_eq!(
            evidence_gate_with_silent_drop_signals(
                &inconclusive, &topology, healthy, false, true, false, false, true, false,
            ),
            Gate::Hold,
            "Incomplete local network MUST Hold even for uncomposable topology"
        );
        inconclusive.local_network = sample(SegmentStatus::Healthy, Some(16));
        inconclusive.domestic_cloud = sample(SegmentStatus::Incomplete, None);
        assert_eq!(
            evidence_gate_with_silent_drop_signals(
                &inconclusive, &topology, healthy, false, true, false, false, true, false,
            ),
            Gate::Hold,
            "Incomplete domestic cloud MUST Hold even for uncomposable topology"
        );

        // 5. Fixed single-node ChainNode where full-path 204 passed (`TransientSelfHealed`) while
        //    standalone front probe was incomplete:
        //    - No cloud scope (`cloud_id=None, cloud_scope=None`) + healthy local -> `RecoverOnly`.
        //    - Degraded-to-DIRECT cloud (`cloud_scope=Some(Global), cloud_id=None`) -> strictly `Hold`!
        let mut transient_fixed = make_summary(Outcome::TransientSelfHealed, None, Some("hk-ip4"));
        assert_eq!(
            evidence_gate_with_silent_drop_signals(
                &transient_fixed, &topology, healthy, false, true, false, false, true, false,
            ),
            Gate::RecoverOnly
        );
        transient_fixed.cloud_scope = Some(super::super::chain_attribution::ChainCloudScope::Global);
        assert_eq!(
            evidence_gate_with_silent_drop_signals(
                &transient_fixed, &topology, healthy, false, true, false, false, true, false,
            ),
            Gate::Hold,
            "degraded-to-DIRECT cloud scope MUST NOT be treated as no-cloud healthy"
        );
    }

    #[test]
    fn hold_strike_policy_parks_confirmed_silent_drop_during_pending_cloud_review_and_clears_confirmed_upstream_fault()
    {
        // 1. Confirmed silent-drop + `TransientSelfHealed` pending stale-cloud review:
        //    MUST NOT wipe strikes (`clear=false`), MUST park original hit (`park=true`).
        assert_eq!(
            classify_hold_strike_policy(Outcome::TransientSelfHealed, true, true),
            (false, true)
        );
        // 2. Confirmed upstream/local faults ALWAYS hard-clear strikes and NEVER park.
        assert_eq!(
            classify_hold_strike_policy(Outcome::DomesticCloud, true, true),
            (true, false)
        );
        assert_eq!(
            classify_hold_strike_policy(Outcome::LocalNetwork, false, true),
            (true, false)
        );
        // 3. B4: Non-DomesticCloud/Non-LocalNetwork pending cloud review preserves `storm_strikes`
        //    (`clear = false`) so unconfirmed cloud review waits never silently wipe accumulated strikes.
        assert_eq!(
            classify_hold_strike_policy(Outcome::TransientSelfHealed, true, false),
            (false, false)
        );
        assert_eq!(
            classify_hold_strike_policy(Outcome::Inconclusive, true, false),
            (false, false)
        );
        // 4. Benign hold without awaiting cloud neither clears nor parks.
        assert_eq!(
            classify_hold_strike_policy(Outcome::TransientSelfHealed, false, true),
            (false, false)
        );
    }

    #[test]
    fn f2_f5_f6_single_node_action_ineligible_cloud_and_proven_vs_suspicion_guards() {
        use super::super::chain_attribution::ProbeSample;
        let started = std::time::Instant::now();
        let sample = |status: SegmentStatus, delay_ms: Option<u64>| {
            let mut s = ProbeSample::default();
            s.status = status;
            s.delay_ms = delay_ms;
            s
        };

        // F2: single-node / non-switchable groups never produce `verify_backup` on RecoverOnly.
        assert_eq!(
            resolve_attribution_action_label(Gate::RecoverOnly, Outcome::Inconclusive, false, false),
            "observe_only"
        );
        assert_eq!(
            resolve_attribution_action_label(Gate::RecoverOnly, Outcome::Inconclusive, false, true),
            "verify_backup"
        );
        assert_eq!(
            resolve_attribution_action_label(Gate::Hold, Outcome::Inconclusive, false, true),
            "hold"
        );

        // F6: Inconclusive + domestic_cloud=Incomplete sets enqueue_immediately=true,
        // proven_domestic_cloud=false; true Outcome::DomesticCloud sets proven_domestic_cloud=true.
        let mut incomplete_summary = ChainAttributionSummary {
            outcome: Outcome::Inconclusive,
            blame_allowed: false,
            node_id: "exit-1".into(),
            relay_group_id: None,
            from_relay_id: None,
            to_relay_id: None,
            cloud_id: Some("cloud-sh".into()),
            cloud_scope: Some(ChainCloudScope::Global),
            affinity_group_name: None,
            cloud_selection_rechecked: true,
            alternate_cloud_id: None,
            business_group_id: Some("grp-main".into()),
            business_backup_id: None,
            origin_group_id: Some("grp-main".into()),
            origin_kind: Some(AttributionOriginKind::PrimaryFailover),
            origin_route_unconfirmed: false,
            evidence_note: String::new(),
            suggested_action: Action::KeepCurrent,
            local_network: sample(SegmentStatus::Healthy, Some(12)),
            domestic_cloud: sample(SegmentStatus::Incomplete, None),
            front_path: ProbeSample::default(),
            control_path: sample(SegmentStatus::Failed, None),
            alternate_path: ProbeSample::default(),
            business_backup_path: ProbeSample::default(),
            landing_segment: ProbeSample::default(),
            alternate_cloud_healthy: false,
            strong_alternate_cloud_proof: false,
            observed_upstream_selections: Vec::new(),
            uncomposable_topology: false,
            fallback_internal_drifted: false,
            has_business_backup_candidates: true,
            cloud_signal_ineligible: false,
        };
        let esc_susp = cloud_incident_escalation_detailed(
            &incomplete_summary,
            true,
            Some(DualProbeHealth::TotalFailure),
            started,
        )
        .expect("strong suspicion must still enqueue verification");
        assert!(esc_susp.enqueue_immediately);
        assert!(
            !esc_susp.proven_domestic_cloud,
            "domestic_cloud=Incomplete must NEVER set proven_domestic_cloud"
        );

        // True Outcome::DomesticCloud still sets proven_domestic_cloud = true.
        let mut proven_summary = incomplete_summary.clone();
        proven_summary.outcome = Outcome::DomesticCloud;
        let esc_proven = cloud_incident_escalation_detailed(
            &proven_summary,
            true,
            Some(DualProbeHealth::TotalFailure),
            started,
        )
        .expect("proven DomesticCloud must enqueue");
        assert!(esc_proven.enqueue_immediately);
        assert!(esc_proven.proven_domestic_cloud);

        // F5: identity-only timeout snapshot with no valid measurements OR ineligible subscription
        // must NEVER escalate into shared cloud queue.
        let mut no_measurement_snapshot = incomplete_summary.clone();
        no_measurement_snapshot.local_network = ProbeSample::default();
        no_measurement_snapshot.domestic_cloud = ProbeSample::default();
        no_measurement_snapshot.control_path = ProbeSample::default();
        assert!(
            cloud_incident_escalation_detailed(
                &no_measurement_snapshot,
                true,
                Some(DualProbeHealth::TotalFailure),
                started,
            )
            .is_none(),
            "identity-only snapshot with no valid probe measurements must NOT escalate"
        );

        incomplete_summary.cloud_signal_ineligible = true;
        assert!(
            cloud_incident_escalation_detailed(
                &incomplete_summary,
                true,
                Some(DualProbeHealth::TotalFailure),
                started,
            )
            .is_none(),
            "exhausted-subscription / ineligible summary must NOT escalate"
        );

        // F5: source eligibility rejects IndependentReadonly, Direct, and AffinityPreAccel bindings.
        incomplete_summary.cloud_signal_ineligible = false;
        let mut topo = CompiledRoutingTopology::default();
        topo.bindings
            .insert("exit-1".into(), CompiledDialerBinding::GlobalPreAccel);
        topo.bindings
            .insert("exit-direct".into(), CompiledDialerBinding::Direct);
        assert!(source_eligible_for_global_cloud_observation(
            &incomplete_summary,
            &topo,
            "exit-1",
            Some(AttributionOriginKind::PrimaryFailover),
        ));
        assert!(!source_eligible_for_global_cloud_observation(
            &incomplete_summary,
            &topo,
            "exit-1",
            Some(AttributionOriginKind::IndependentReadonly),
        ));
        assert!(!source_eligible_for_global_cloud_observation(
            &incomplete_summary,
            &topo,
            "exit-direct",
            Some(AttributionOriginKind::PrimaryFailover),
        ));
    }

    #[test]
    fn b3_chronic_drip_unlocks_recover_only_on_transient_self_healed_without_escalating_cloud() {
        use super::super::chain_attribution::ProbeSample;
        let sample = |status: SegmentStatus, delay_ms: Option<u64>| {
            let mut s = ProbeSample::default();
            s.status = status;
            s.delay_ms = delay_ms;
            s
        };
        let mut summary = ChainAttributionSummary {
            outcome: Outcome::TransientSelfHealed,
            blame_allowed: false,
            node_id: "tw-drip".into(),
            relay_group_id: None,
            from_relay_id: None,
            to_relay_id: None,
            cloud_id: Some("cloud-hz".into()),
            cloud_scope: Some(ChainCloudScope::Global),
            affinity_group_name: None,
            cloud_selection_rechecked: true,
            alternate_cloud_id: None,
            business_group_id: Some("grp-tw".into()),
            business_backup_id: None,
            origin_group_id: Some("grp-tw".into()),
            origin_kind: Some(AttributionOriginKind::PrimaryFailover),
            origin_route_unconfirmed: false,
            evidence_note: String::new(),
            suggested_action: Action::KeepCurrent,
            local_network: sample(SegmentStatus::Healthy, Some(15)),
            domestic_cloud: sample(SegmentStatus::Healthy, Some(38)),
            front_path: ProbeSample::default(),
            control_path: sample(SegmentStatus::Healthy, Some(165)),
            alternate_path: ProbeSample::default(),
            business_backup_path: ProbeSample::default(),
            landing_segment: ProbeSample::default(),
            alternate_cloud_healthy: false,
            strong_alternate_cloud_proof: false,
            observed_upstream_selections: Vec::new(),
            uncomposable_topology: false,
            fallback_internal_drifted: false,
            has_business_backup_candidates: true,
            cloud_signal_ineligible: false,
        };
        let mut topology = CompiledRoutingTopology::default();
        topology
            .bindings
            .insert("tw-drip".into(), CompiledDialerBinding::GlobalPreAccel);
        let healthy = Some(DualProbeHealth::FullHealthy(155));

        // Without chronic_drip (and without storm/l1/degraded): holds.
        assert_eq!(
            evidence_gate_with_all_signals(
                &summary, &topology, healthy, false, false, false, false, false, false, false,
            ),
            Gate::Hold
        );
        // With chronic_drip + upstream_ok: unlocks RecoverOnly without charging exit.
        assert_eq!(
            evidence_gate_with_all_signals(
                &summary, &topology, healthy, false, false, false, false, false, false, true,
            ),
            Gate::RecoverOnly
        );
        // When upstream domestic cloud is NOT healthy: stays Hold even with chronic_drip.
        summary.domestic_cloud = sample(SegmentStatus::Failed, None);
        assert_eq!(
            evidence_gate_with_all_signals(
                &summary, &topology, healthy, false, false, false, false, false, false, true,
            ),
            Gate::Hold
        );
        // Chronic drip passes `storm = false` to `cloud_incident_escalation_detailed` so it never
        // escalates a FullHealthy transient self-heal into forced cross-cloud queuing.
        assert!(
            cloud_incident_escalation_detailed(&summary, false, healthy, std::time::Instant::now())
                .is_none()
        );
    }
}
