use std::sync::atomic::Ordering;
use std::time::Duration;

use catcloud_core::core_adapter::config_compiler::{
    CompiledDialerBinding, CompiledRoutingTopology,
};
use catcloud_core::core_adapter::mihomo::ChainRelayTeardownScope;
use catcloud_core::models::MultiGroup;

use super::chain_attribution::{
    ChainAttributionAction as Action, ChainAttributionOutcome as Outcome, ChainAttributionSummary,
    SegmentStatus, assess, assess_live,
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
    state.reset_relay_path_storms(&[current.clone()].into_iter().collect());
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

#[allow(clippy::too_many_arguments)]
pub(super) async fn evaluate_active(
    app: &tauri::AppHandle,
    state: &AppState,
    node: &str,
    version: TopologyVersion,
    health: DualProbeHealth,
    urgent: bool,
    storm: bool,
    allow_front_switch: bool,
) -> Gate {
    let (current, topology) = state.routing_snapshot();
    if current != version {
        return Gate::Stale;
    }
    match topology.bindings.get(node) {
        Some(CompiledDialerBinding::Direct) => return Gate::Accountable,
        Some(CompiledDialerBinding::Unresolved { .. }) | None => return Gate::Hold,
        _ if matches!(health, DualProbeHealth::FullHealthy(_)) && !urgent => {
            return Gate::Accountable;
        }
        _ => {}
    }
    let assess_started_at = std::time::Instant::now();
    let summary = assess_live(state, node, version, health, urgent).await;
    apply_evidence(
        app,
        state,
        node,
        version,
        summary,
        allow_front_switch,
        storm,
        Some(health),
        assess_started_at,
    )
    .await
}

pub(super) async fn evaluate_front_alert(
    app: &tauri::AppHandle,
    state: &AppState,
    node: &str,
    version: TopologyVersion,
    storm: bool,
) {
    let assess_started_at = std::time::Instant::now();
    let summary = assess(state, node, version, None, true).await;
    apply_evidence(
        app,
        state,
        node,
        version,
        summary,
        true,
        storm,
        None,
        assess_started_at,
    )
    .await;
}

fn cloud_incident_escalation(
    summary: &ChainAttributionSummary,
    storm: bool,
    live: Option<DualProbeHealth>,
    assess_started_at: std::time::Instant,
) -> Option<(bool, bool, Option<std::time::Instant>)> {
    let severe_live = storm || matches!(live, Some(DualProbeHealth::TotalFailure));
    match summary.outcome {
        Outcome::DomesticCloud => Some((true, false, None)),
        Outcome::Inconclusive => {
            let strong_cloud_hint = severe_live
                && ((summary.local_network.status == SegmentStatus::Healthy
                    && matches!(
                        summary.domestic_cloud.status,
                        SegmentStatus::Failed | SegmentStatus::Incomplete
                    ))
                    || summary.alternate_cloud_healthy);
            Some((strong_cloud_hint, severe_live, None))
        }
        Outcome::TransientSelfHealed
            if storm && matches!(live, Some(DualProbeHealth::TotalFailure)) =>
        {
            Some((true, false, Some(assess_started_at)))
        }
        _ => None,
    }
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
    live: Option<DualProbeHealth>,
    assess_started_at: std::time::Instant,
) -> Gate {
    let (_, topology) = state.routing_snapshot();
    if !state.is_routing_version(version)
        || state.shutting_down.load(Ordering::SeqCst)
        || state.probe_running.load(Ordering::SeqCst)
        || summary.node_id != node
    {
        return Gate::Stale;
    }
    let affinity = summary.affinity_group_name.is_some();
    let mut awaiting_cloud = false;
    if let Some(cloud) = summary.cloud_id.as_deref().filter(|_| !affinity) {
        if state
            .chain_runtime
            .pending_selector(version.core_session_id)
            .is_some()
        {
            state.chain_runtime.record(
                &state.paths.runtime_dir,
                version,
                &summary,
                "reconcile_cloud",
                None,
            );
            return Gate::Hold;
        }
        if let Some((confirmed, allow_repeated_single_exit, stale_suspected_at)) =
            cloud_incident_escalation(&summary, storm, live, assess_started_at)
        {
            if state.chain_runtime.observe_cloud_incident(
                version,
                cloud,
                node,
                confirmed,
                allow_repeated_single_exit,
                stale_suspected_at,
            ) {
                state.watchdog_wake_notify.notify_one();
            }
        }
        if state.chain_runtime.cloud_review_pending(version, cloud) {
            awaiting_cloud = true;
        }
    }
    let mut decision = evidence_gate(&summary, live, awaiting_cloud);
    let mut action = match decision {
        Gate::ConfirmedLanding => "verified_exit_fault",
        Gate::RecoverOnly => "verify_backup",
        _ if awaiting_cloud || summary.outcome == Outcome::DomesticCloud => "check_cloud",
        _ => "hold",
    };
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
                decision = Gate::Hold;
                if switched.is_ok() {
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
                                    tokio::time::timeout(Duration::from_millis(2200), probe).await
                                {
                                    if state.is_routing_version(current) {
                                        recovered =
                                            Some(matches!(result, DualProbeHealth::FullHealthy(_)));
                                        record_passive(state, current, node, result);
                                    }
                                }
                            }
                        }
                    }
                } else {
                    action = "reconcile_selection";
                }
            }
        }
    }
    state.chain_runtime.record(
        &state.paths.runtime_dir,
        version,
        &summary,
        action,
        recovered,
    );
    decision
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
                            alt_cloud_healthy: bool| {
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
            }
        };

        // 09:42 incident shape: healthy local net + incomplete domestic cloud + storm => immediate escalation.
        let degraded_cloud = make_summary(
            Outcome::Inconclusive,
            SegmentStatus::Healthy,
            SegmentStatus::Incomplete,
            SegmentStatus::NotProbed,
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
        // cloud!) MUST NOT set strong_cloud_hint when alternate_cloud_healthy is false.
        let three_hop_front_alt = make_summary(
            Outcome::Inconclusive,
            SegmentStatus::Healthy,
            SegmentStatus::Healthy,
            SegmentStatus::Healthy,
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

        // True alternate cloud healthy in isolated probing escalates immediately.
        let alternate_cloud_ok = make_summary(
            Outcome::Inconclusive,
            SegmentStatus::Healthy,
            SegmentStatus::Healthy,
            SegmentStatus::Healthy,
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
}
