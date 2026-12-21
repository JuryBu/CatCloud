use std::collections::{HashMap, HashSet};

use catcloud_core::models::{PreAccelRelay, ProxyNode};

use crate::watchdog::chain_probe::PathObservation;

use super::controller::{ControllerSnapshot, ProxyView};
use super::evidence::{CloudTrial, Evidence, FrontTrial, classify, observations};
use super::matrix::Matrix;
use super::routes::{CloudEntry, NamedCloud, Route, Routes};
use super::{
    ChainAttributionAction as Action, ChainAttributionOutcome as Outcome, ProbeSample,
    SegmentStatus,
};

fn healthy() -> ProbeSample {
    ProbeSample::healthy(Some(40))
}

#[tokio::test]
async fn app_state_snapshots_missing_evidence_and_busy_isolated_probe_are_read_only() {
    use crate::commands::AppState;
    use crate::watchdog::chain_probe::{ProbePath, compare_paths};
    use crate::watchdog::preaccel_guard::{PreAccelGuardSnapshot, RelayLiveSample};
    use catcloud_core::AppPaths;
    use catcloud_core::core_adapter::config_compiler::{
        CompiledDialerBinding, CompiledRoutingTopology,
    };
    use catcloud_core::models::AppConfig;
    use catcloud_core::process_guard::JobGuard;
    use catcloud_core::storage::Storage;
    use std::sync::Arc;
    use tokio::time::{Duration, Instant, timeout};

    let root = std::env::temp_dir().join(format!("catcloud-state-{}", uuid::Uuid::new_v4()));
    let state = AppState::new(
        AppPaths::from_data_dir(root.clone(), true).unwrap(),
        AppConfig::default(),
        Storage::open_in_memory().unwrap(),
        Arc::new(JobGuard::new().unwrap()),
    );
    let mut topology = CompiledRoutingTopology::default();
    topology.bindings.insert(
        "exit-1".into(),
        CompiledDialerBinding::ChainGroup {
            group_id: "front-group".into(),
            group_name: "Group".into(),
            is_select_group: true,
        },
    );
    topology
        .bindings
        .insert("front-a".into(), CompiledDialerBinding::GlobalPreAccel);
    topology
        .bindings
        .insert("front-b".into(), CompiledDialerBinding::Direct);
    topology.group_members.insert(
        "front-group".into(),
        vec!["front-a".into(), "front-b".into()],
    );
    for id in ["exit-1", "front-a", "front-b"] {
        topology.node_names.insert(id.into(), id.into());
    }
    state.publish_test_topology(topology);
    let version = state.routing_snapshot().0;
    assert!(state.snapshot_preaccel_live_health().is_none());
    state
        .chain_runtime
        .update_relay_health(&PreAccelGuardSnapshot {
            select_target: "cloud-a".into(),
            effective_relay_name: Some("cloud-a".into()),
            fallback_group_now: None,
            samples: vec![RelayLiveSample {
                proxy_name: "cloud-a".into(),
                live_delay_ms: None,
                throughput_degraded: false,
                throughput_collapsed: false,
                low_down_debouncing: false,
                e2e_blackhole: false,
            }],
        });
    let health = state.snapshot_preaccel_live_health().unwrap();
    assert!(health["samples"][0]["delay_ms"].is_null());
    let topology = state.snapshot_active_chain_topology("exit-1").unwrap();
    assert_eq!(
        topology["front_candidates"][0]["entry_kind"],
        "global_preaccel"
    );
    assert_eq!(topology["front_candidates"][1]["entry_kind"], "direct");
    assert_eq!(topology["selection_verified_live"], false);
    assert_eq!(topology["other_landing_count"], 0);
    let held = state.isolated_probe_lock.lock().await;
    let attempt = compare_paths(
        &state,
        vec![ProbePath {
            key: "control".into(),
            cloud: None,
            front: None,
            landing: node("never-launched"),
        }],
        Instant::now() + Duration::from_millis(3500),
    );
    let samples = timeout(Duration::from_millis(200), attempt).await.unwrap();
    assert_eq!(samples[0].both_ok, None);
    assert!(!samples[0].verified_route);
    let summary = state
        .diagnose_chain_three_tier_core("exit-1")
        .await
        .unwrap();
    assert_eq!(summary["outcome"], "inconclusive");
    assert_eq!(summary["blame_allowed"], false);
    assert_eq!(summary["landing_segment"]["status"], "not_probed");
    assert!(summary["landing_segment"]["delay_ms"].is_null());
    assert!(
        state
            .diagnose_chain_three_tier_core("missing")
            .await
            .is_err()
    );
    assert!(state.snapshot_chain_attributions().is_empty());
    assert!(state.is_routing_version(version));
    drop(held);
    let decision = super::ChainAttributionSummary::inconclusive("exit-1", "缺乏有效对照");
    state.chain_runtime.record(
        &state.paths.runtime_dir,
        version,
        &decision,
        "verify_backup",
        None,
    );
    state.chain_runtime.record_action(
        &state.paths.runtime_dir,
        version,
        "exit-1",
        "business_switched",
    );
    let records = state.snapshot_chain_attributions();
    assert_eq!(records[0]["action"], "business_switched");
    assert!(records[0]["recovered"].is_null());
    assert_eq!(records[0]["summary"]["node_id"], "exit-1");
    println!(
        "API_FIXTURE={}",
        serde_json::json!({
            "topology": topology, "preaccel_health": health, "diagnosis": summary, "records": records,
        })
    );
    drop(state);
    std::fs::remove_dir_all(root).unwrap();
}

fn cloud(id: &str, full_path: ProbeSample, witness: ProbeSample) -> CloudTrial {
    CloudTrial {
        id: id.into(),
        full_path,
        witness,
    }
}

fn front(shared_landings_verified: bool) -> FrontTrial {
    FrontTrial {
        id: "front-alt".into(),
        first_hop: healthy(),
        full_path: healthy(),
        same_entry: true,
        shared_landings_verified,
    }
}

#[test]
fn repeated_relay_write_failures_and_cross_cloud_observations_keep_four_exits_clean() {
    use super::ChainAttributionSummary;
    use crate::commands::TopologyVersion;
    use crate::watchdog::policy::{DualProbeHealth, WatchdogFailoverTrigger};
    use crate::watchdog::route_guard::{Gate, evidence_gate};
    use crate::watchdog::runner::persist_attributed_outage;
    use crate::watchdog::storm::SessionStormTracker;
    use catcloud_core::models::SubscriptionRecord;
    use catcloud_core::storage::Storage;
    use catcloud_core::strategy::health_pool::NodeHealthPool;
    use std::sync::{Mutex, RwLock};
    use std::time::{Duration, Instant};

    let now = Instant::now();
    let version = TopologyVersion::default();
    let runtime = crate::watchdog::ChainRuntime::default();
    let storage = Mutex::new(Storage::open_in_memory().unwrap());
    storage
        .lock()
        .unwrap()
        .upsert_subscription(&SubscriptionRecord {
            id: "fixture".into(),
            name: "fixture".into(),
            ..Default::default()
        })
        .unwrap();
    let pool = RwLock::new(NodeHealthPool::new());
    let mut tracker = SessionStormTracker::new();
    tracker.set_known_relay_endpoints(HashSet::from(["198.51.100.27:443".to_owned()]));
    for (index, id) in ["exit-a", "exit-b", "exit-c", "exit-d"]
        .into_iter()
        .enumerate()
    {
        let at = now + Duration::from_secs(index as u64);
        let mut fixture = node(id);
        fixture.name = id.into();
        fixture.enabled = true;
        fixture.sub_id = "fixture".into();
        fixture.protocol = "anytls".into();
        storage.lock().unwrap().upsert_node(&fixture).unwrap();
        let line = "write tcp 192.0.2.9:51017->198.51.100.27:443: use of closed network connection";
        let (_, alert) = tracker.observe_log_with_relay("warning", line, at);
        let alert = alert.unwrap();
        assert_eq!(alert.repeated_io, index > 0);
        let mut evidence = Evidence {
            control: ProbeSample::failed(),
            cloud: healthy(),
            reference: healthy(),
            cloud_trials: vec![cloud("B", ProbeSample::failed(), healthy())],
            ..Evidence::default()
        };
        if index >= 2 {
            evidence.cloud_trials.push(cloud("C", healthy(), healthy()));
        }
        let verdict = classify(&evidence, false, true, false);
        if index >= 2 {
            assert_eq!(verdict.cloud, Some("C"));
        }
        let mut summary = ChainAttributionSummary::inconclusive(id, verdict.note);
        summary.outcome = verdict.outcome;
        summary.suggested_action = verdict.action;
        summary.blame_allowed = verdict.outcome == Outcome::Landing;
        let wake = runtime.observe_failure(
            version,
            &alert.endpoint,
            id,
            verdict.outcome == Outcome::DomesticCloud,
        );
        assert_eq!(wake, index == 1);
        let pending = runtime.cloud_review_pending(version, &alert.endpoint);
        let gate = evidence_gate(&summary, Some(DualProbeHealth::TotalFailure), pending);
        assert_eq!(
            gate,
            if index == 0 {
                Gate::RecoverOnly
            } else {
                Gate::Hold
            }
        );
        if index == 1 {
            assert_eq!(
                runtime.take_cross_cloud_request(version).unwrap().node_id,
                "exit-b"
            );
        }
        assert!(!persist_attributed_outage(
            gate,
            &storage,
            &pool,
            id,
            WatchdogFailoverTrigger::TotalOutage { fail_count: 2 },
            true,
            true,
            "relay failure",
            at,
        ));
        assert!(
            storage
                .lock()
                .unwrap()
                .get_probe_snapshot(id, None)
                .unwrap()
                .is_none()
        );
        assert!(pool.read().unwrap().get(id).is_none());
    }
}

#[test]
fn cloud_204_green_does_not_stop_two_hop_e2e_search_or_blame_four_exits() {
    let mut evidence = Evidence {
        control: ProbeSample::failed(),
        cloud: healthy(),
        reference: healthy(),
        cloud_trials_exhaustive: true,
        cloud_trials: vec![cloud("cloud-b", ProbeSample::failed(), healthy())],
        ..Evidence::default()
    };
    for _iteration in 0..4 {
        assert_eq!(
            classify(&evidence, false, true, false).outcome,
            Outcome::Inconclusive
        );
    }
    evidence
        .cloud_trials
        .push(cloud("cloud-c", healthy(), healthy()));
    let result = classify(&evidence, false, true, false);
    assert_eq!(result.outcome, Outcome::DomesticCloud);
    assert_eq!(result.action, Action::VerifyAndSwitchGlobalCloud);
    assert_eq!(result.cloud, Some("cloud-c"));
    assert_eq!(
        classify(&evidence, false, true, true).action,
        Action::RefreshAffinityCloud
    );
}

#[test]
fn missing_partial_or_unbound_control_never_enables_an_alternate_cloud() {
    for control in [
        ProbeSample::default(),
        ProbeSample {
            status: SegmentStatus::Incomplete,
            ..ProbeSample::default()
        },
        ProbeSample {
            status: SegmentStatus::UnverifiedRoute,
            ..ProbeSample::default()
        },
    ] {
        let evidence = Evidence {
            control,
            cloud_trials: vec![cloud("cloud-alt", healthy(), healthy())],
            ..Evidence::default()
        };
        let result = classify(&evidence, false, true, false);
        assert_eq!(result.outcome, Outcome::Inconclusive);
        assert_eq!(result.cloud, None);
    }
}

#[test]
fn front_failure_and_front_to_landing_need_different_controls() {
    let mut evidence = Evidence {
        control: ProbeSample::failed(),
        front: ProbeSample::failed(),
        front_trials: vec![front(true)],
        ..Evidence::default()
    };
    let result = classify(&evidence, true, false, false);
    assert_eq!(result.outcome, Outcome::FrontHop);
    assert_eq!(result.next_front, Some("front-alt"));
    evidence.front_trials[0].same_entry = false;
    assert_eq!(
        classify(&evidence, true, true, false).outcome,
        Outcome::Inconclusive
    );
    evidence.front = healthy();
    evidence.front_trials[0].shared_landings_verified = false;
    evidence.reference = healthy();
    let result = classify(&evidence, true, true, false);
    assert_eq!(result.outcome, Outcome::FrontToLanding);
    assert_eq!(result.action, Action::TryBusinessBackupWithoutBlame);
    assert_eq!(result.next_front, None);
}

#[test]
fn two_hop_landing_requires_complete_independent_witnesses() {
    let mut evidence = Evidence {
        control: ProbeSample::failed(),
        reference: healthy(),
        reference_on_current_entry: true,
        cloud_trials_exhaustive: true,
        cloud_trials: vec![cloud("cloud-alt", ProbeSample::failed(), healthy())],
        ..Evidence::default()
    };
    assert_eq!(
        classify(&evidence, false, true, false).outcome,
        Outcome::Landing
    );
    evidence.cloud_trials[0].witness = ProbeSample::default();
    assert_eq!(
        classify(&evidence, false, true, false).outcome,
        Outcome::Inconclusive
    );
    evidence.cloud_trials[0].witness = healthy();
    evidence.cloud_trials_exhaustive = false;
    assert_eq!(
        classify(&evidence, false, true, false).outcome,
        Outcome::Inconclusive
    );
}

#[test]
fn three_hop_landing_requires_alternate_front_healthy_and_a_live_business_reference() {
    let mut evidence = Evidence {
        control: ProbeSample::failed(),
        front: healthy(),
        front_trials: vec![FrontTrial {
            full_path: ProbeSample::failed(),
            ..front(true)
        }],
        reference: healthy(),
        ..Evidence::default()
    };
    assert_eq!(
        classify(&evidence, true, false, false).outcome,
        Outcome::Landing
    );
    evidence.reference = ProbeSample::default();
    assert_eq!(
        classify(&evidence, true, false, false).outcome,
        Outcome::Inconclusive
    );
    evidence.reference = healthy();
    evidence.front_trials[0].first_hop = ProbeSample::failed();
    assert_eq!(
        classify(&evidence, true, false, false).outcome,
        Outcome::Inconclusive
    );
}

#[test]
fn positive_control_wins_over_other_failures_and_explicit_local_outage_is_never_an_exit_fault() {
    let mut evidence = Evidence {
        control: healthy(),
        local: ProbeSample {
            network_unreachable: true,
            ..ProbeSample::failed()
        },
        ..Evidence::default()
    };
    assert_eq!(
        classify(&evidence, false, true, false).outcome,
        Outcome::TransientSelfHealed
    );
    evidence.control = ProbeSample::failed();
    assert_eq!(
        classify(&evidence, false, true, false).outcome,
        Outcome::LocalNetwork
    );
}

fn obs(key: &str, verified_route: bool, both_ok: Option<bool>) -> PathObservation {
    PathObservation {
        key: key.into(),
        verified_route,
        both_ok,
        delay_ms: both_ok.filter(|ok| *ok).map(|_| 40),
    }
}

fn node(id: &str) -> ProxyNode {
    ProxyNode {
        id: id.into(),
        server: format!("{id}.invalid"),
        port: 443,
        ..ProxyNode::default()
    }
}

fn route(front_id: &str) -> Route {
    Route {
        landing: node("landing-one"),
        front: Some(node(front_id)),
        front_group: Some("front-pool".into()),
        entry: None,
        observed_groups: HashSet::new(),
    }
}

#[test]
fn shared_landing_unprobed_or_unbound_blocks_switch_even_when_target_is_rescued() {
    let mut routes = Routes {
        current: route("front-current"),
        fronts: vec![route("front-alt")],
        references: Vec::new(),
        business_group: None,
        business_group_name: None,
        shared_landings: Some(vec![node("landing-two"), node("landing-three")]),
    };
    let fast = HashMap::new();
    let matrix = Matrix::new(&mut routes, &fast);
    let probes = vec![
        obs("control", true, Some(false)),
        obs("current_front", true, Some(true)),
        obs("front_health_0", true, Some(true)),
        obs("front_path_0", true, Some(true)),
        obs("protected_0_0", true, Some(true)),
    ];
    let (evidence, _) = matrix.evidence(probes.clone(), &fast, &routes.current);
    assert_eq!(classify(&evidence, true, false, false).next_front, None);
    let mut unbound = probes.clone();
    unbound.push(obs("protected_0_1", false, Some(true)));
    let (evidence, _) = matrix.evidence(unbound, &fast, &routes.current);
    assert_eq!(classify(&evidence, true, false, false).next_front, None);
    let mut complete = probes;
    complete.push(obs("protected_0_1", true, Some(true)));
    let (evidence, _) = matrix.evidence(complete, &fast, &routes.current);
    assert_eq!(
        classify(&evidence, true, false, false).next_front,
        Some("front-alt")
    );
}

#[test]
fn duplicate_isolated_results_are_dropped_and_unbound_failure_is_not_failed() {
    let mapped = observations(vec![
        obs("control", true, Some(false)),
        obs("control", true, Some(true)),
        obs("unbound", false, Some(false)),
        obs("missing", false, None),
    ]);
    assert!(!mapped.contains_key("control"));
    assert_eq!(mapped["unbound"].status, SegmentStatus::UnverifiedRoute);
    assert_eq!(mapped["missing"].status, SegmentStatus::NotProbed);
}

#[test]
fn readback_detects_selection_drift_without_relying_on_nominal_group_name() {
    let snapshot = |selected: &str| ControllerSnapshot {
        proxies: HashMap::from([(
            "front-pool".into(),
            ProxyView {
                kind: "Selector".into(),
                now: Some(selected.into()),
                all: vec!["front-a".into(), "front-b".into()],
            },
        )]),
    };
    let watched = HashSet::from(["front-pool".into()]);
    assert!(snapshot("front-a").matches_groups(&snapshot("front-a"), &watched));
    assert!(!snapshot("front-a").matches_groups(&snapshot("front-b"), &watched));
}

#[test]
fn forced_preaccel_does_not_admit_ipv4_only_cloud_for_ipv6_only_entry() {
    let relay = |id: &str, supports_ipv6: bool| NamedCloud {
        relay: PreAccelRelay {
            id: id.into(),
            supports_ipv6,
            ..PreAccelRelay::default()
        },
        name: id.into(),
    };
    let landing = ProxyNode {
        server: "2001:db8::5".into(),
        preaccel_override: Some(true),
        ..node("landing-ipv6")
    };
    let mut routes = Routes {
        current: Route {
            landing,
            front: None,
            front_group: None,
            observed_groups: HashSet::new(),
            entry: Some(CloudEntry {
                affinity: true,
                group_name: "affinity-example".into(),
                current: Some(relay("forced-v4", false)),
                alternatives: vec![relay("alternate-v4", false), relay("alternate-v6", true)],
            }),
        },
        fronts: Vec::new(),
        references: Vec::new(),
        business_group: None,
        business_group_name: None,
        shared_landings: None,
    };
    let fast = HashMap::new();
    let matrix = Matrix::new(&mut routes, &fast);
    assert_eq!(matrix.paths.len(), 2);
    assert_eq!(matrix.paths[0].cloud.as_ref().unwrap().id, "forced-v4");
    assert_eq!(matrix.paths[1].cloud.as_ref().unwrap().id, "alternate-v6");
    let (evidence, _) = matrix.evidence(Vec::new(), &fast, &routes.current);
    assert!(!evidence.cloud_trials_exhaustive);
}

#[test]
fn attribution_budget_preserves_full_isolated_probe_window_after_windows_cold_start() {
    use crate::watchdog::chain_probe::{
        FULL_WINDOW_MIN_REMAINING, PROBE_CLEANUP_RESERVE, has_full_sample_window,
    };
    use catcloud_core::probe::isolated_runner::{
        CHAIN_PROBE_CONTROLLER_QUERY_TIMEOUT, CHAIN_PROBE_INTERFACE_LOOKUP_BUDGET,
        CHAIN_PROBE_PINNED_START_BUDGET,
    };
    use std::time::Duration;

    let realistic_cold_spawn = Duration::from_millis(1200);
    assert!(
        CHAIN_PROBE_PINNED_START_BUDGET
            >= realistic_cold_spawn + CHAIN_PROBE_CONTROLLER_QUERY_TIMEOUT,
        "pinned start budget {:?} must cover realistic cold spawn + controller readback",
        CHAIN_PROBE_PINNED_START_BUDGET
    );
    let worst_overhead = super::SNAPSHOT_BUDGET
        + super::FAST_PROBE_BUDGET
        + super::READBACK_RESERVE
        + PROBE_CLEANUP_RESERVE
        + CHAIN_PROBE_INTERFACE_LOOKUP_BUDGET
        + CHAIN_PROBE_CONTROLLER_QUERY_TIMEOUT;
    let remaining_for_sampling = super::TOTAL_BUDGET
        .checked_sub(worst_overhead + realistic_cold_spawn)
        .expect("TOTAL_BUDGET must exceed worst overhead plus isolated core cold spawn");
    assert!(
        remaining_for_sampling >= FULL_WINDOW_MIN_REMAINING
            && has_full_sample_window(remaining_for_sampling),
        "remaining sampling window {:?} must yield a full sample_window (>= {:?}) so 504 timeouts stay Failed instead of Incomplete",
        remaining_for_sampling,
        FULL_WINDOW_MIN_REMAINING
    );
}

#[test]
fn v0326_detect_internal_fallback_drift_only_scopes_strictly_to_global_fallback() {
    use catcloud_core::preaccel::{PREACCEL_FALLBACK_GROUP, PREACCEL_SELECT_GROUP};

    let make_snap = |outer_now: &str, fb_now: &str, biz_now: &str, fb_kind: &str| ControllerSnapshot {
        proxies: HashMap::from([
            (
                PREACCEL_SELECT_GROUP.to_string(),
                ProxyView {
                    kind: "Selector".into(),
                    now: Some(outer_now.into()),
                    all: vec![
                        PREACCEL_FALLBACK_GROUP.into(),
                        "Relay-A".into(),
                        "Relay-B".into(),
                    ],
                },
            ),
            (
                PREACCEL_FALLBACK_GROUP.to_string(),
                ProxyView {
                    kind: fb_kind.into(),
                    now: Some(fb_now.into()),
                    all: vec!["Relay-A".into(), "Relay-B".into()],
                },
            ),
            (
                "Biz-Group".to_string(),
                ProxyView {
                    kind: "Selector".into(),
                    now: Some(biz_now.into()),
                    all: vec!["Exit-1".into(), "Exit-2".into()],
                },
            ),
        ]),
    };

    let watched = HashSet::from([
        PREACCEL_SELECT_GROUP.to_string(),
        PREACCEL_FALLBACK_GROUP.to_string(),
        "Biz-Group".to_string(),
    ]);

    let before = make_snap(PREACCEL_FALLBACK_GROUP, "Relay-B", "Exit-1", "Fallback");
    let after_internal_flip = make_snap(PREACCEL_FALLBACK_GROUP, "Relay-A", "Exit-1", "Fallback");
    assert!(
        super::detect_internal_fallback_drift_only(&before, &after_internal_flip, &watched, true),
        "pure internal Mihomo fallback flip under stable outer selector must be recognized"
    );
    assert!(
        !super::detect_internal_fallback_drift_only(&before, &after_internal_flip, &watched, false),
        "affinity cloud scope must NOT trigger global fallback drift signal"
    );
    assert!(
        !super::detect_internal_fallback_drift_only(&before, &before, &watched, true),
        "unchanged fallback selection must NOT report drift"
    );

    // Outer selector changed (e.g. manual pin or guard SwitchToBackup) -> must NOT match.
    let after_outer_pin = make_snap("Relay-B", "Relay-A", "Exit-1", "Fallback");
    assert!(
        !super::detect_internal_fallback_drift_only(&before, &after_outer_pin, &watched, true),
        "outer selector change must NOT be mistaken for pure internal fallback drift"
    );

    // Unrelated business group also changed -> must NOT match.
    let after_biz_drift = make_snap(PREACCEL_FALLBACK_GROUP, "Relay-A", "Exit-2", "Fallback");
    assert!(
        !super::detect_internal_fallback_drift_only(&before, &after_biz_drift, &watched, true),
        "simultaneous business group drift must NOT report pure internal fallback drift"
    );
}
