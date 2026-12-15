use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use catcloud_core::models::{
    MultiGroup, MultiGroupMode, NodeSummary, ProbeSnapshot, ProxyNode, SwitchMode,
};
use catcloud_core::strategy::health_pool::{
    NodeHealthPool, RuntimeDualHealth, WatchdogDecisionEvent, WatchdogStateSnapshot,
    read_watchdog_state_snapshot,
};

use crate::account_guard::PreSwitchVerifyOutcome;
use crate::commands;

use super::WATCHDOG_STORM_WAKE_COOLDOWN;
use super::policy::{
    DualProbeHealth, PreSwitchGateAction, WatchdogFailoverTrigger, WatchdogTickDecision,
    WatchdogTraceContext, build_watchdog_candidate_traces,
    build_watchdog_candidate_traces_with_context, build_watchdog_cooldown_entries,
    choose_verified_candidate_from_probes, classify_dual_probe_health,
    collect_enabled_group_member_ids, collect_enabled_group_member_ids_from_summaries,
    dual_health_to_runtime, evaluate_pre_switch_gate_for_trigger, evaluate_storm_assisted_tick,
    evaluate_watchdog_active_health_tick, filter_l1_stall_failover_candidates,
    format_dual_probe_summary, format_trigger_reason, format_watchdog_decision_log_line,
    has_verified_fast_clean_standby, node_entry_needs_high_throughput_recovery,
    prioritize_watchdog_failover_candidates, record_watchdog_decision_event_and_persist,
    resolve_effective_watchdog_cooldown_elapsed, resolve_effective_watchdog_switch_close_policy,
    resolve_l1_stall_override_trigger,
    resolve_watchdog_switch_close_policy, should_run_high_throughput_recovery_refresh,
    should_skip_tick_after_wake, should_suppress_watchdog_for_high_throughput,
    sustained_upload_tier, trigger_allows_strict_circuit_break_reject,
};
use super::storm::{
    DialLogClassification, SessionStormAlert, SessionStormTracker, classify_mihomo_dial_log,
};
use super::WATCHDOG_DEGRADED_THRESHOLD_ROUNDS;

#[test]
fn dual_probe_watchdog_classifies_health_and_blocks_half_broken_ping_pong() {
    assert_eq!(
        classify_dual_probe_health(Some(60), Some(80)),
        DualProbeHealth::FullHealthy(70)
    );
    assert_eq!(
        classify_dual_probe_health(Some(64), None),
        DualProbeHealth::Degraded {
            passed_delay_ms: 64,
            failed_source: "Cloudflare",
        }
    );
    assert_eq!(
        classify_dual_probe_health(None, Some(65)),
        DualProbeHealth::Degraded {
            passed_delay_ms: 65,
            failed_source: "Google",
        }
    );
    assert_eq!(
        classify_dual_probe_health(None, None),
        DualProbeHealth::TotalFailure
    );

    let degraded_trigger = WatchdogFailoverTrigger::SustainedDegraded {
        degraded_rounds: WATCHDOG_DEGRADED_THRESHOLD_ROUNDS,
        failed_source: "Cloudflare",
    };
    let outage_trigger = WatchdogFailoverTrigger::TotalOutage { fail_count: 2 };

    // Sustained degraded node must SKIP another degraded candidate and pick the verified 2/2 node.
    let mixed_candidates = vec![
        (
            "tw-02",
            DualProbeHealth::Degraded {
                passed_delay_ms: 64,
                failed_source: "Google",
            },
        ),
        ("tw-05", DualProbeHealth::FullHealthy(108)),
    ];
    assert_eq!(
        choose_verified_candidate_from_probes(degraded_trigger, &mixed_candidates),
        Some(("tw-05", 108, true))
    );

    // If NO 2/2 healthy candidate exists, a degraded node must NOT ping-pong into another degraded node.
    let only_degraded = vec![
        (
            "tw-02",
            DualProbeHealth::Degraded {
                passed_delay_ms: 64,
                failed_source: "Google",
            },
        ),
        ("tw-04", DualProbeHealth::TotalFailure),
    ];
    assert_eq!(
        choose_verified_candidate_from_probes(degraded_trigger, &only_degraded),
        None
    );

    // On total outage (0/2), a full-healthy backup still wins, and degraded is only last-resort fallback.
    assert_eq!(
        choose_verified_candidate_from_probes(outage_trigger, &mixed_candidates),
        Some(("tw-05", 108, true))
    );
    assert_eq!(
        choose_verified_candidate_from_probes(outage_trigger, &only_degraded),
        Some(("tw-02", 64, false))
    );
}


#[test]
fn dual_health_to_runtime_and_member_collection_behave_accurately() {
    assert_eq!(
        dual_health_to_runtime(DualProbeHealth::FullHealthy(82)),
        (RuntimeDualHealth::FullHealthy, Some(82.0))
    );
    assert_eq!(
        dual_health_to_runtime(DualProbeHealth::Degraded {
            passed_delay_ms: 95,
            failed_source: "Google",
        }),
        (RuntimeDualHealth::Degraded, Some(95.0))
    );
    assert_eq!(
        dual_health_to_runtime(DualProbeHealth::TotalFailure),
        (RuntimeDualHealth::Failed, None)
    );

    let make_node = |id: &str, enabled: bool| ProxyNode {
        id: id.to_string(),
        name: format!("node-{id}"),
        enabled,
        ..Default::default()
    };
    let nodes = vec![
        make_node("a", true),
        make_node("b", false),
        make_node("c", true),
    ];
    let explicit_group = MultiGroup {
        id: "g1".to_string(),
        mode: MultiGroupMode::StickyBest,
        member_node_ids: vec!["a".into(), "b".into(), "a".into(), "c".into()],
        ..Default::default()
    };
    assert_eq!(
        collect_enabled_group_member_ids(&explicit_group, &nodes),
        vec!["a".to_string(), "c".to_string()]
    );

    let dynamic_pool = MultiGroup {
        id: "g2".to_string(),
        mode: MultiGroupMode::ConditionalPool,
        member_node_ids: Vec::new(),
        ..Default::default()
    };
    assert_eq!(
        collect_enabled_group_member_ids(&dynamic_pool, &nodes),
        vec!["a".to_string(), "c".to_string()]
    );

    let summaries: Vec<NodeSummary> = nodes
        .iter()
        .map(|n| NodeSummary {
            id: n.id.clone(),
            sub_id: n.sub_id.clone(),
            name: n.name.clone(),
            region_code: n.region_code.clone(),
            protocol: n.protocol.clone(),
            server: n.server.clone(),
            port: n.port,
            multiplier: n.multiplier,
            enabled: n.enabled,
            ..Default::default()
        })
        .collect();
    assert_eq!(
        collect_enabled_group_member_ids_from_summaries(&explicit_group, &summaries),
        vec!["a".to_string(), "c".to_string()]
    );
    assert_eq!(
        collect_enabled_group_member_ids_from_summaries(&dynamic_pool, &summaries),
        vec!["a".to_string(), "c".to_string()]
    );
    assert_eq!(
        commands::count_enabled_group_members_from_summaries(&explicit_group, &summaries),
        2
    );
}


#[test]
fn watchdog_does_not_flap_when_business_healthy_or_single_transient_jitter() {
    let mut fails = 0u32;
    let mut degraded = 0u32;
    let required_failures = 2u32;

    // 1. Healthy dual-origin probe -> stays sticky, zero switch.
    assert_eq!(
        evaluate_watchdog_active_health_tick(
            DualProbeHealth::FullHealthy(62),
            &mut fails,
            &mut degraded,
            required_failures,
            true,
        ),
        WatchdogTickDecision::HoldHealthy
    );
    assert_eq!(fails, 0);
    assert_eq!(degraded, 0);

    // 2. Single transient total failure (1 < 2) followed by recovery -> holds and resets, never flaps.
    assert_eq!(
        evaluate_watchdog_active_health_tick(
            DualProbeHealth::TotalFailure,
            &mut fails,
            &mut degraded,
            required_failures,
            true,
        ),
        WatchdogTickDecision::HoldTransient {
            count: 1,
            threshold: 2,
        }
    );
    assert_eq!(
        evaluate_watchdog_active_health_tick(
            DualProbeHealth::FullHealthy(68),
            &mut fails,
            &mut degraded,
            required_failures,
            true,
        ),
        WatchdogTickDecision::HoldHealthy
    );
    assert_eq!(fails, 0);

    // 3. Partial single-origin timeouts (business still reachable on the other origin) for 1..3 rounds
    //    followed by recovery -> holds and resets without spurious switching.
    for round in 1..WATCHDOG_DEGRADED_THRESHOLD_ROUNDS {
        assert_eq!(
            evaluate_watchdog_active_health_tick(
                DualProbeHealth::Degraded {
                    passed_delay_ms: 74,
                    failed_source: "Cloudflare",
                },
                &mut fails,
                &mut degraded,
                required_failures,
                true,
            ),
            WatchdogTickDecision::HoldTransient {
                count: round,
                threshold: WATCHDOG_DEGRADED_THRESHOLD_ROUNDS,
            }
        );
    }
    assert_eq!(
        evaluate_watchdog_active_health_tick(
            DualProbeHealth::FullHealthy(70),
            &mut fails,
            &mut degraded,
            required_failures,
            true,
        ),
        WatchdogTickDecision::HoldHealthy
    );
    assert_eq!(degraded, 0);

    // 4. Inside cooldown window, even consecutive total failures hold to prevent ping-pong.
    let _ = evaluate_watchdog_active_health_tick(
        DualProbeHealth::TotalFailure,
        &mut fails,
        &mut degraded,
        required_failures,
        false,
    );
    assert_eq!(
        evaluate_watchdog_active_health_tick(
            DualProbeHealth::TotalFailure,
            &mut fails,
            &mut degraded,
            required_failures,
            false,
        ),
        WatchdogTickDecision::HoldCooldown
    );
}


#[test]
fn watchdog_switches_to_verified_backup_and_persists_structured_event_on_sustained_outage() {
    let tmp = std::env::temp_dir().join(format!(
        "catcloud_watchdog_event_test_{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&tmp).expect("create temp dir");

    let make_node = |id: &str, name: &str| ProxyNode {
        id: id.to_string(),
        name: name.to_string(),
        region_code: "TW".to_string(),
        protocol: "vless".to_string(),
        server: "203.0.113.10".to_string(),
        port: 443,
        multiplier: 1.0,
        enabled: true,
        ..Default::default()
    };
    let nodes = vec![
        make_node("n-active", "TW-Primary"),
        make_node("n-old-cool", "JP-RecentlySwitchedOut"),
        make_node("n-bad-bak", "SG-Backup-Down"),
        make_node("n-good-bak", "HK-Backup-Healthy"),
    ];
    let group = MultiGroup {
        id: "grp-ai".to_string(),
        name: "AI主力组".to_string(),
        mode: MultiGroupMode::StickyBest,
        member_node_ids: vec![
            "n-active".into(),
            "n-old-cool".into(),
            "n-bad-bak".into(),
            "n-good-bak".into(),
        ],
        active_node_id: Some("n-active".to_string()),
        switch_mode: SwitchMode::GracefulNewOnly,
        cooldown_sec: 60,
        ..Default::default()
    };
    let mut snaps = HashMap::new();
    for (nid, up, lat) in [
        ("n-active", 12.0, 50.0),
        ("n-old-cool", 18.0, 45.0),
        ("n-bad-bak", 15.0, 55.0),
        ("n-good-bak", 14.0, 60.0),
    ] {
        snaps.insert(
            nid.to_string(),
            ProbeSnapshot {
                node_id: nid.to_string(),
                ok: true,
                up_mbps: Some(up),
                down_mbps: Some(120.0),
                latency_ms: Some(lat),
                google_clean: Some(true),
                keepalive_60s_ok: Some(true),
                ..Default::default()
            },
        );
    }

    // 1. Sustained dual-origin outage hits threshold (2/2) with cooldown elapsed -> triggers failover.
    let mut fails = 0u32;
    let mut degraded = 0u32;
    assert_eq!(
        evaluate_watchdog_active_health_tick(
            DualProbeHealth::TotalFailure,
            &mut fails,
            &mut degraded,
            2,
            true,
        ),
        WatchdogTickDecision::HoldTransient {
            count: 1,
            threshold: 2,
        }
    );
    let trigger = match evaluate_watchdog_active_health_tick(
        DualProbeHealth::TotalFailure,
        &mut fails,
        &mut degraded,
        2,
        true,
    ) {
        WatchdogTickDecision::Trigger(t) => t,
        other => panic!("expected Trigger on 2nd failure, got {other:?}"),
    };
    assert_eq!(trigger, WatchdogFailoverTrigger::TotalOutage { fail_count: 2 });

    // 2. Recently switched-out old node is shielded from ping-pong candidate ranking.
    let now = Instant::now();
    let mut pool = NodeHealthPool::new();
    pool.record_probe_result("n-active", RuntimeDualHealth::Failed, None, now);
    let switch_out_cooldowns: HashSet<String> =
        ["n-old-cool".to_string()].into_iter().collect();
    let ranked = commands::pick_group_candidates_with_cooldown_and_runtime(
        &group,
        &nodes,
        &snaps,
        Some("n-active"),
        &switch_out_cooldowns,
        Some(&pool),
        now,
        4,
    );
    assert!(
        !ranked.contains(&"n-old-cool".to_string()),
        "recently switched-out node must be excluded during cooldown window: {ranked:?}"
    );
    assert_eq!(ranked, vec!["n-bad-bak".to_string(), "n-good-bak".to_string()]);

    // 3. Live probing: n-bad-bak fails, n-good-bak passes 2/2 -> decisively selects n-good-bak.
    pool.record_probe_result("n-bad-bak", RuntimeDualHealth::Failed, None, now);
    pool.record_probe_result("n-good-bak", RuntimeDualHealth::FullHealthy, Some(58.0), now);
    let probed_results = vec![
        (
            ("n-bad-bak".to_string(), "SG-Backup-Down".to_string()),
            DualProbeHealth::TotalFailure,
        ),
        (
            ("n-good-bak".to_string(), "HK-Backup-Healthy".to_string()),
            DualProbeHealth::FullHealthy(58),
        ),
    ];
    let ((chosen_id, chosen_name), delay_ms, full_healthy) =
        choose_verified_candidate_from_probes(trigger, &probed_results)
            .expect("verified backup must be selected");
    assert_eq!(chosen_id, "n-good-bak");
    assert_eq!(chosen_name, "HK-Backup-Healthy");
    assert_eq!(delay_ms, 58);
    assert!(full_healthy);

    // 4. Construct structured decision event and atomically persist `watchdog-state.json`.
    let traces = build_watchdog_candidate_traces(
        &group,
        &nodes,
        &snaps,
        &pool,
        now,
        "n-active",
        &switch_out_cooldowns,
        &probed_results,
        None,
        Some(&chosen_id),
    );
    assert_eq!(traces.len(), 4);
    assert_eq!(
        traces
            .iter()
            .find(|t| t.node_id == "n-old-cool")
            .map(|t| t.status.as_str()),
        Some("skipped_recently_switched_out")
    );
    assert_eq!(
        traces
            .iter()
            .find(|t| t.node_id == "n-bad-bak")
            .map(|t| t.status.as_str()),
        Some("probed_failed")
    );
    assert_eq!(
        traces
            .iter()
            .find(|t| t.node_id == "n-good-bak")
            .map(|t| t.status.as_str()),
        Some("selected")
    );

    let event = WatchdogDecisionEvent {
        timestamp: chrono::Utc::now().to_rfc3339(),
        group_id: group.id.clone(),
        group_name: group.name.clone(),
        trigger_reason: format_trigger_reason(trigger),
        action: "switch_node".to_string(),
        from_node_id: Some("n-active".to_string()),
        from_node_name: Some("TW-Primary".to_string()),
        to_node_id: Some(chosen_id.clone()),
        to_node_name: Some(chosen_name.clone()),
        current_probe_summary: format_dual_probe_summary(DualProbeHealth::TotalFailure),
        candidates: traces,
        next_recheck_at: Some((chrono::Utc::now() + chrono::Duration::seconds(60)).to_rfc3339()),
        keep_existing_connections: true,
    };
    let log_line = format_watchdog_decision_log_line(&event);
    assert!(log_line.contains("AI主力组"));
    assert!(log_line.contains("TW-Primary -> HK-Backup-Healthy"));
    assert!(log_line.contains("skipped_recently_switched_out"));

    let mut snapshot = WatchdogStateSnapshot::default();
    let cooldown_entries = build_watchdog_cooldown_entries(&pool, &nodes, now);
    assert!(cooldown_entries.iter().any(|c| c.node_id == "n-active"));
    assert!(cooldown_entries.iter().any(|c| c.node_id == "n-bad-bak"));

    // Persist 22 events to verify atomic disk persistence + 20-event ring cap.
    for _ in 0..22 {
        record_watchdog_decision_event_and_persist(
            &tmp,
            &mut snapshot,
            event.clone(),
            Vec::new(),
            cooldown_entries.clone(),
        )
        .expect("persist watchdog-state.json");
    }
    let reloaded =
        read_watchdog_state_snapshot(&tmp).expect("read persisted watchdog-state.json");
    assert_eq!(reloaded.recent_events.len(), 20);
    let last = reloaded.recent_events.last().unwrap();
    assert_eq!(last.action, "switch_node");
    assert_eq!(last.from_node_id.as_deref(), Some("n-active"));
    assert_eq!(last.to_node_id.as_deref(), Some("n-good-bak"));
    assert!(last.keep_existing_connections);
    assert!(last.next_recheck_at.is_some());
    assert_eq!(last.candidates.len(), 4);
    assert!(!reloaded.cooldown_nodes.is_empty());

    let _ = std::fs::remove_dir_all(&tmp);
}


#[test]
fn watchdog_switch_policy_preserves_both_switch_modes_and_failure_threshold_floor() {
    use catcloud_core::models::TriggerRule;

    let degraded = WatchdogFailoverTrigger::SustainedDegraded {
        degraded_rounds: 4,
        failed_source: "Google",
    };
    let outage = WatchdogFailoverTrigger::TotalOutage { fail_count: 2 };

    // Partial degradation always keeps existing live connections regardless of switch_mode.
    assert_eq!(
        resolve_watchdog_switch_close_policy(degraded, &SwitchMode::ForceCloseOld),
        (Some(false), true)
    );
    assert_eq!(
        resolve_watchdog_switch_close_policy(degraded, &SwitchMode::GracefulNewOnly),
        (Some(false), true)
    );

    // Total outage strictly preserves both SwitchMode options without regression.
    assert_eq!(
        resolve_watchdog_switch_close_policy(outage, &SwitchMode::ForceCloseOld),
        (None, false)
    );
    assert_eq!(
        resolve_watchdog_switch_close_policy(outage, &SwitchMode::GracefulNewOnly),
        (None, true)
    );

    // SwitchMode serialization contract remains untouched.
    assert_eq!(
        serde_json::to_string(&SwitchMode::ForceCloseOld).unwrap(),
        "\"force_close_old\""
    );
    assert_eq!(
        serde_json::to_string(&SwitchMode::GracefulNewOnly).unwrap(),
        "\"graceful_new_only\""
    );

    // Failure threshold guard stays clamped at >= 2.
    let mut group = MultiGroup::default();
    assert!(commands::group_watchdog_failure_threshold(&group) >= 2);
    group.trigger_rules = vec![TriggerRule {
        expr: "ok == 0".to_string(),
        consecutive_failures: 1,
        bypass_cooldown_on_disconnect: true,
    }];
    assert_eq!(commands::group_watchdog_failure_threshold(&group), 2);
    group.trigger_rules = vec![TriggerRule {
        expr: "ok == 0".to_string(),
        consecutive_failures: 3,
        bypass_cooldown_on_disconnect: true,
    }];
    assert_eq!(commands::group_watchdog_failure_threshold(&group), 3);
}


#[test]
fn session_storm_tracker_detects_burst_ignores_dns_noise_and_suppresses_direct_outage() {
    // 1. Log classification accurately separates proxy-group AnyTLS bursts, DIRECT network
    //    failures, and benign DNS race cancellations.
    assert_eq!(
        classify_mihomo_dial_log(
            "warning",
            "[TCP] dial 测试多选组 (match Match/) 198.18.0.1:50123 --> api.github.com:443 error: failed to create session: use of closed network connection"
        ),
        DialLogClassification::ProxyGroupSessionError {
            group_name: "测试多选组".to_string()
        }
    );
    assert_eq!(
        classify_mihomo_dial_log(
            "warning",
            "[TCP] dial DIRECT (match DomainSuffix/qq.com) 198.18.0.1:50124 --> oth.eve.mdt.qq.com:8081 error: dial tcp 203.0.113.10:8081: i/o timeout"
        ),
        DialLogClassification::DirectNetworkError
    );
    assert_eq!(
        classify_mihomo_dial_log(
            "warning",
            "[TCP] dial DIRECT 198.18.0.1:50125 --> 120.53.53.53:853 error: i/o timeout"
        ),
        DialLogClassification::DirectNetworkError
    );
    assert_eq!(
        classify_mihomo_dial_log(
            "warning",
            "[TCP] dial DIRECT 198.18.0.1:50126 --> 223.5.5.5:853 error: operation was canceled"
        ),
        DialLogClassification::Ignore
    );
    assert_eq!(
        classify_mihomo_dial_log(
            "info",
            "[TCP] dial 测试多选组 (match Match/) 198.18.0.1:50123 --> api.github.com:443 error: failed to create session"
        ),
        DialLogClassification::Ignore
    );

    // 2. Six burst errors within 10s trigger exactly once, then throttle for 12s.
    let mut tracker = SessionStormTracker::new();
    let t0 = Instant::now();
    let line = "[TCP] dial 测试多选组 (match Match/) 198.18.0.1:50123 --> api.github.com:443 error: failed to create session: io: read/write on closed pipe";
    for i in 0..5 {
        assert!(
            tracker
                .observe_log("warning", line, t0 + Duration::from_millis(i * 500))
                .is_none(),
            "must not fire before threshold 6"
        );
    }
    let alert = tracker
        .observe_log("warning", line, t0 + Duration::from_secs(3))
        .expect("6th burst error must emit storm alert");
    assert_eq!(alert.group_name, "测试多选组");
    assert_eq!(alert.burst_count, 6);

    // Immediate follow-up burst within 12s wake cooldown is throttled.
    for i in 0..8 {
        assert!(
            tracker
                .observe_log("warning", line, t0 + Duration::from_secs(5) + Duration::from_millis(i * 100))
                .is_none()
        );
    }
    let drained = tracker.drain_pending_alerts(t0 + Duration::from_secs(6));
    assert!(drained.contains_key("测试多选组"));
    assert!(tracker.drain_pending_alerts(t0 + Duration::from_secs(7)).is_empty());

    // 3. Physical upstream internet outage (>= 3 DIRECT failures in 15s) suppresses storm alerts.
    let t1 = t0 + Duration::from_secs(40);
    let direct_line = "[TCP] dial DIRECT 198.18.0.1:50200 --> 120.53.53.53:853 error: i/o timeout";
    for i in 0..3 {
        assert!(
            tracker
                .observe_log("warning", direct_line, t1 + Duration::from_millis(i * 300))
                .is_none()
        );
    }
    for i in 0..10 {
        assert!(
            tracker
                .observe_log("warning", line, t1 + Duration::from_secs(2) + Duration::from_millis(i * 100))
                .is_none(),
            "proxy storm must be suppressed while DIRECT is failing"
        );
    }
    assert!(tracker.drain_pending_alerts(t1 + Duration::from_secs(4)).is_empty());
}


#[test]
fn storm_assisted_tick_observes_first_self_healed_strike_and_migrates_gracefully_on_repeat() {
    let t0 = Instant::now();
    let mut fails = 0u32;
    let mut degraded = 0u32;
    let mut strikes = VecDeque::new();
    let alert = SessionStormAlert {
        group_name: "测试多选组".to_string(),
        burst_count: 14,
        window_secs: 10,
        triggered_at: t0,
        severe_session_create: false,
    };

    // 1. First self-healed storm strike -> observe & hold, never flap on a one-off blip.
    assert_eq!(
        evaluate_storm_assisted_tick(
            DualProbeHealth::FullHealthy(142),
            Some(&alert),
            &mut fails,
            &mut degraded,
            2,
            true,
            &mut strikes,
            t0,
        ),
        WatchdogTickDecision::HoldStormFirstStrike {
            burst_count: 14,
            window_secs: 10,
            strikes: 1,
        }
    );

    // 2. Second self-healed storm within 15 minutes -> triggers RepeatedSessionStorm.
    let alert2 = SessionStormAlert {
        group_name: "测试多选组".to_string(),
        burst_count: 18,
        window_secs: 180,
        triggered_at: t0 + Duration::from_secs(300),
        severe_session_create: false,
    };
    assert_eq!(
        evaluate_storm_assisted_tick(
            DualProbeHealth::FullHealthy(148),
            Some(&alert2),
            &mut fails,
            &mut degraded,
            2,
            true,
            &mut strikes,
            t0 + Duration::from_secs(300),
        ),
        WatchdogTickDecision::Trigger(WatchdogFailoverTrigger::RepeatedSessionStorm {
            burst_count: 18,
            window_secs: 180,
            strikes_in_window: 2,
        })
    );
    let reason_180 = format_trigger_reason(WatchdogFailoverTrigger::RepeatedSessionStorm {
        burst_count: 8,
        window_secs: 180,
        strikes_in_window: 2,
    });
    assert!(
        reason_180.contains("3 分钟内持续 8 次失败") && !reason_180.contains("10 秒内"),
        "180s sustained storm reason must report 3-minute window, got: {reason_180}"
    );

    // 3. Storm + active node actually dead right now -> immediate TotalOutage escalation
    //    without waiting another 25s tick.
    let mut fails2 = 0u32;
    let mut degraded2 = 0u32;
    let mut strikes2 = VecDeque::new();
    assert_eq!(
        evaluate_storm_assisted_tick(
            DualProbeHealth::TotalFailure,
            Some(&alert),
            &mut fails2,
            &mut degraded2,
            2,
            true,
            &mut strikes2,
            t0,
        ),
        WatchdogTickDecision::Trigger(WatchdogFailoverTrigger::TotalOutage { fail_count: 2 })
    );
}


#[test]
fn repeated_session_storm_and_total_outage_honor_switch_mode_even_under_high_throughput() {
    let storm_trigger = WatchdogFailoverTrigger::RepeatedSessionStorm {
        burst_count: 12,
        window_secs: 10,
        strikes_in_window: 2,
    };
    let outage_trigger = WatchdogFailoverTrigger::TotalOutage { fail_count: 2 };
    let degraded_trigger = WatchdogFailoverTrigger::SustainedDegraded {
        degraded_rounds: 4,
        failed_source: "Google",
    };

    // RepeatedSessionStorm & TotalOutage strictly honor group SwitchMode (draining stale
    // connections under ForceCloseOld; preserving under GracefulNewOnly).
    assert_eq!(
        resolve_watchdog_switch_close_policy(storm_trigger, &SwitchMode::ForceCloseOld),
        (None, false)
    );
    assert_eq!(
        resolve_watchdog_switch_close_policy(storm_trigger, &SwitchMode::GracefulNewOnly),
        (None, true)
    );
    assert_eq!(
        resolve_effective_watchdog_switch_close_policy(
            storm_trigger,
            &SwitchMode::ForceCloseOld,
            true
        ),
        (None, false),
        "high throughput must NOT block draining dead connections on RepeatedSessionStorm"
    );
    assert_eq!(
        resolve_effective_watchdog_switch_close_policy(
            outage_trigger,
            &SwitchMode::ForceCloseOld,
            true
        ),
        (None, false),
        "high throughput must NOT block draining dead connections on TotalOutage"
    );
    assert_eq!(
        resolve_effective_watchdog_switch_close_policy(
            degraded_trigger,
            &SwitchMode::ForceCloseOld,
            true
        ),
        (Some(false), true),
        "SustainedDegraded still preserves live streams during high throughput"
    );

    // Only accepts 2/2 FullHealthy backups; refuses to migrate into a half-broken node.
    let only_degraded = vec![(
        "tw-degraded",
        DualProbeHealth::Degraded {
            passed_delay_ms: 88,
            failed_source: "Google",
        },
    )];
    assert_eq!(
        choose_verified_candidate_from_probes(storm_trigger, &only_degraded),
        None
    );

    let with_healthy = vec![
        (
            "tw-degraded",
            DualProbeHealth::Degraded {
                passed_delay_ms: 88,
                failed_source: "Google",
            },
        ),
        ("jp-healthy", DualProbeHealth::FullHealthy(76)),
    ];
    assert_eq!(
        choose_verified_candidate_from_probes(storm_trigger, &with_healthy),
        Some(("jp-healthy", 76, true))
    );
}

#[test]
fn failover_candidate_prioritization_diversifies_provider_prefers_preaccel_and_respects_purity() {
    let make_node = |id: &str, sub: &str, srv: &str, cn: Option<bool>, direct_verified: bool| ProxyNode {
        id: id.to_string(),
        sub_id: sub.to_string(),
        name: id.to_string(),
        protocol: "anytls".to_string(),
        server: srv.to_string(),
        port: 443,
        enabled: true,
        entry_is_cn: cn,
        entry_direct_verified: direct_verified,
        ..Default::default()
    };

    let active = make_node("ns-a4", "sub-nightsha", "vc.fireduocc.com", Some(false), false);
    let nodes = vec![
        active.clone(),
        make_node("ns-a2", "sub-nightsha", "vc.fireduocc.com", Some(false), false),
        make_node("ns-vss", "sub-nightsha", "vss.fireduocc.com", Some(false), false),
        make_node("ns-iepl", "sub-nightsha", "2xp.fireduocc.com", Some(true), false),
        make_node("tag-bare", "sub-tag", "tw.feishupkg.net", Some(true), true),
        make_node("shark-02", "sub-shark", "yhth.sharkm.xyz", Some(false), false),
        make_node("luoyun-dirty", "sub-luoyun", "clean.luoyun2.com", Some(false), false),
        make_node("other-rejected", "sub-other", "bad.other.invalid", Some(false), false),
    ];

    let mut snaps: HashMap<String, ProbeSnapshot> = HashMap::new();
    for id in ["ns-a2", "ns-vss", "ns-iepl", "tag-bare", "shark-02", "other-rejected"] {
        snaps.insert(
            id.to_string(),
            ProbeSnapshot {
                node_id: id.to_string(),
                ok: true,
                google_clean: Some(true),
                recent_google_dirty_count: 0,
                ..Default::default()
            },
        );
    }
    // Tier 1 (intermittent dirty in 24h) MUST stay behind all Tier 0 clean nodes even if cross-sub + preaccel.
    snaps.insert(
        "luoyun-dirty".to_string(),
        ProbeSnapshot {
            node_id: "luoyun-dirty".to_string(),
            ok: true,
            google_clean: Some(true),
            recent_google_dirty_count: 1,
            ..Default::default()
        },
    );

    // Input carries exact health/gate stratum buckets (`0 = healthy_ok`, `3 = gate_rejected_ok`).
    let ranked_bucketed = vec![
        ("ns-a2".to_string(), 0u8),
        ("tag-bare".to_string(), 0u8),
        ("ns-iepl".to_string(), 0u8),
        ("ns-vss".to_string(), 0u8),
        ("shark-02".to_string(), 0u8),
        ("luoyun-dirty".to_string(), 0u8),
        ("other-rejected".to_string(), 3u8),
    ];
    let storm = WatchdogFailoverTrigger::RepeatedSessionStorm {
        burst_count: 8,
        window_secs: 10,
        strikes_in_window: 2,
    };

    let ordered = prioritize_watchdog_failover_candidates(
        ranked_bucketed,
        &active,
        &nodes,
        &snaps,
        storm,
        true, // domestic 443 pre-acceleration active
        7,
    );
    assert_eq!(
        ordered,
        vec![
            "shark-02",       // bucket 0 + Tier 0 + preaccel + cross-sub & cross-host
            "ns-iepl",        // bucket 0 + Tier 0 + true domestic IEPL (`entry_direct_verified=false`) + different host
            "ns-vss",         // bucket 0 + Tier 0 + preaccel + same-sub, different host
            "ns-a2",          // bucket 0 + Tier 0 + preaccel + same-sub & same-host (storm cluster)
            "tag-bare",       // bucket 0 + Tier 0 + forced bare-direct (`entry_direct_verified=true`) deferred
            "luoyun-dirty",   // bucket 0 + Tier 1 (24h dirty history) strictly behind all Tier 0 nodes
            "other-rejected", // bucket 3 (`gate_rejected`) MUST NEVER overtake healthy bucket 0 nodes!
        ]
    );
}

#[test]
fn high_throughput_guard_never_swallows_storms_and_allows_throttled_stale_unhealthy_recovery() {
    // 1. Routine high-throughput rounds stay suppressed when no session storm is pending.
    assert!(should_suppress_watchdog_for_high_throughput(true, false));
    assert!(!should_suppress_watchdog_for_high_throughput(false, false));
    // 2. Confirmed session-storm alerts MUST bypass high-throughput suppression.
    assert!(!should_suppress_watchdog_for_high_throughput(true, true));
    assert!(!should_suppress_watchdog_for_high_throughput(false, true));

    // 3. During high-throughput suppression, any active node that still needs recovery
    //    attention (Failed/Degraded/cooldown/probation) qualifies for read-only recovery
    //    probes throttled to 20s until NodeHealthPool returns all the way to "healthy".
    let t0 = Instant::now();
    assert!(!should_run_high_throughput_recovery_refresh(false, None, t0));
    assert!(should_run_high_throughput_recovery_refresh(true, None, t0));
    assert!(!should_run_high_throughput_recovery_refresh(
        true,
        Some(t0),
        t0 + Duration::from_secs(19),
    ));
    assert!(should_run_high_throughput_recovery_refresh(
        true,
        Some(t0),
        t0 + Duration::from_secs(20),
    ));

    // 4. Full NodeHealthPool state-machine progression under sustained high throughput:
    //    Failed (cooldown) -> FullHealthy #1 (still cooldown, must NOT stop refreshing!)
    //    -> FullHealthy #2 (probation, still needs 1 more tick) -> FullHealthy #3 (healthy).
    let mut pool = catcloud_core::strategy::NodeHealthPool::new();
    pool.record_probe_result("tw04", RuntimeDualHealth::Failed, None, t0);
    let e0 = pool.get("tw04").expect("entry exists after Failed");
    assert_eq!(e0.status_label(t0), "cooldown");
    assert!(node_entry_needs_high_throughput_recovery(e0));

    let t1 = t0 + Duration::from_secs(25);
    pool.record_probe_result("tw04", RuntimeDualHealth::FullHealthy, Some(141.0), t1);
    let e1 = pool.get("tw04").expect("entry after 1st FullHealthy");
    assert_eq!(e1.status_label(t1), "cooldown");
    assert!(
        node_entry_needs_high_throughput_recovery(e1),
        "must keep refreshing after 1st FullHealthy while cooldown/backoff_stage still active"
    );

    let t2 = t1 + Duration::from_secs(25);
    pool.record_probe_result("tw04", RuntimeDualHealth::FullHealthy, Some(138.0), t2);
    let e2 = pool.get("tw04").expect("entry after 2nd FullHealthy");
    assert!(!e2.is_in_cooldown(t2), "2nd FullHealthy must lift cooldown");
    assert_eq!(e2.status_label(t2), "probation");
    assert!(
        node_entry_needs_high_throughput_recovery(e2),
        "must keep refreshing through probation until fully healthy"
    );

    let t3 = t2 + Duration::from_secs(25);
    pool.record_probe_result("tw04", RuntimeDualHealth::FullHealthy, Some(135.0), t3);
    let e3 = pool.get("tw04").expect("entry after 3rd FullHealthy");
    assert_eq!(e3.status_label(t3), "healthy");
    assert!(
        !node_entry_needs_high_throughput_recovery(e3),
        "fully recovered healthy node must stop high-throughput recovery probes"
    );
}

#[test]
fn session_storm_cooldown_drops_tail_packets_preventing_single_log_false_retrigger() {
    let mut tracker = SessionStormTracker::new();
    let t0 = Instant::now();
    let line = "[TCP] dial 测试多选组 (match Match/) 198.18.0.1:50123 --> api.github.com:443 error: failed to create session: use of closed network connection";

    // 1. Trigger first storm within t=0..2s (6 errors, alert emitted at t=2s; 12s cooldown runs until t=14s).
    for i in 0..5 {
        assert!(
            tracker
                .observe_log("warning", line, t0 + Duration::from_millis(i * 400))
                .is_none()
        );
    }
    let first = tracker
        .observe_log("warning", line, t0 + Duration::from_secs(2))
        .expect("6th log at t=2s must trigger 1st storm");
    assert_eq!(first.burst_count, 6);

    // 2. Residual tail logs arrive during t=5..8s (still inside the 12s cooldown, yet <= 10s
    //    before t=15s). They MUST be dropped before entering the sliding window.
    for sec in 5..=8 {
        for sub in 0..2 {
            assert!(
                tracker
                    .observe_log(
                        "warning",
                        line,
                        t0 + Duration::from_secs(sec) + Duration::from_millis(sub * 200),
                    )
                    .is_none(),
                "tail logs inside 12s cooldown must be dropped"
            );
        }
    }

    // 3. At t=15s (just past the 12s cooldown), a single isolated error MUST NOT re-trigger
    //    using leftover tail packets from t=5..8s.
    assert!(
        tracker
            .observe_log("warning", line, t0 + Duration::from_secs(15))
            .is_none(),
        "isolated single log at t=15s must NOT trigger 2nd storm via stale cooldown tail packets"
    );
}

#[test]
fn session_storm_12s_cooldown_retriggers_promptly_on_sustained_burst() {
    let mut tracker = SessionStormTracker::new();
    let t0 = Instant::now();
    let line = "[TCP] dial 测试多选组 (match Match/) 198.18.0.1:50123 --> api.github.com:443 error: failed to create session: io: read/write on closed pipe";

    // 1. Trigger 1st storm at t=0.5s (12s cooldown expires at t=12.5s).
    for i in 0..5 {
        assert!(
            tracker
                .observe_log("warning", line, t0 + Duration::from_millis(i * 100))
                .is_none()
        );
    }
    let first = tracker
        .observe_log("warning", line, t0 + Duration::from_millis(500))
        .expect("initial burst must trigger 1st storm");
    assert_eq!(first.burst_count, 6);

    // 2. Errors continue through cooldown (t=2..11s) -> throttled & dropped.
    for sec in 2..=11 {
        assert!(
            tracker
                .observe_log("warning", line, t0 + Duration::from_secs(sec))
                .is_none()
        );
    }

    // 3. Sustained burst continues after cooldown (t=13..22s): first 5 fresh errors accumulate
    //    at t=13..17s, and the 6th fresh error at t=18s (earlier than legacy 20s cooldown)
    //    promptly triggers the 2nd storm alert.
    for sec in 13..=17 {
        assert!(
            tracker
                .observe_log("warning", line, t0 + Duration::from_secs(sec))
                .is_none(),
            "fresh errors 1..5 after cooldown must not fire prematurely"
        );
    }
    let second = tracker
        .observe_log("warning", line, t0 + Duration::from_secs(18))
        .expect("6th fresh error after 12s cooldown must promptly trigger 2nd storm alert");
    assert_eq!(second.group_name, "测试多选组");
    assert_eq!(second.burst_count, 6);
}

#[test]
fn session_storm_reset_after_switch_drops_departing_closed_pipe_burst() {
    let mut tracker = SessionStormTracker::new();
    let t0 = Instant::now();
    let closed_pipe_line = "[TCP] dial 台湾多选组 (match Match/) 198.19.0.1:64059(language_server.exe) --> daily-cloudcode-pa.googleapis.com:443 error: YHTH.SHARKM.XYZ:443 connect error: io: read/write on closed pipe";

    // Old node accumulated 5 errors right before ForceCloseOld failover.
    for i in 0..5 {
        assert!(
            tracker
                .observe_log("warning", closed_pipe_line, t0 + Duration::from_millis(i * 100))
                .is_none()
        );
    }

    // Failover switches group to a fresh node and resets the tracker for that group.
    tracker.reset_group_after_switch("台湾多选组", t0 + Duration::from_secs(1));

    // Departing node's drained connections immediately emit 8 `closed pipe` logs within 2s:
    // none may trigger a phantom storm against the newly selected node.
    for i in 0..8 {
        assert!(
            tracker
                .observe_log(
                    "warning",
                    closed_pipe_line,
                    t0 + Duration::from_millis(1200 + i * 100),
                )
                .is_none(),
            "departing node closed-pipe burst within 12s grace window must never blame new node"
        );
    }
    assert!(
        tracker
            .drain_pending_alerts(t0 + Duration::from_secs(3))
            .is_empty(),
        "pending alerts must remain empty during post-switch grace window"
    );

    // After the 12s grace window expires, a genuine 6-error burst on the new node DOES fire.
    let new_burst_start = t0 + Duration::from_secs(14);
    for i in 0..5 {
        assert!(
            tracker
                .observe_log(
                    "warning",
                    closed_pipe_line,
                    new_burst_start + Duration::from_millis(i * 100),
                )
                .is_none()
        );
    }
    let genuine = tracker
        .observe_log(
            "warning",
            closed_pipe_line,
            new_burst_start + Duration::from_millis(600),
        )
        .expect("genuine post-grace burst on new node must still trigger storm detection");
    assert_eq!(genuine.group_name, "台湾多选组");
    assert_eq!(genuine.burst_count, 6);
}

#[test]
fn session_storm_sustained_180s_window_catches_periodic_dripping_failures() {
    let mut tracker = SessionStormTracker::new();
    let t0 = Instant::now();
    let line = "[TCP] dial 台湾多选组 (match Match/) 127.0.0.1:50970(cockpit-tools.exe) --> daily-cloudcode-pa.googleapis.com:443 error: failed to create session: context deadline exceeded";

    // Periodic dripping failures: 3 errors at t=0s, 3 errors at t=40s, 1 error at t=80s (7 total).
    // Short 10s burst window never exceeds 3, so it stays silent until the 8th error in 180s.
    for wave_sec in [0u64, 40u64] {
        for i in 0..3u64 {
            assert!(
                tracker
                    .observe_log(
                        "warning",
                        line,
                        t0 + Duration::from_secs(wave_sec) + Duration::from_millis(i * 300),
                    )
                    .is_none(),
                "waves 1..2 (<=6 errors spaced 40s apart) must not fire prematurely"
            );
        }
    }
    assert!(
        tracker
            .observe_log("warning", line, t0 + Duration::from_secs(80))
            .is_none(),
        "7th dripping error within 180s must not fire before sustained threshold 8"
    );
    let alert = tracker
        .observe_log("warning", line, t0 + Duration::from_secs(81))
        .expect("8th dripping error within 180s must trigger sustained storm alert");
    assert_eq!(alert.group_name, "台湾多选组");
    assert_eq!(alert.burst_count, 8);
    assert_eq!(alert.window_secs, 180);

    // Sustained tracker map must remain bounded even when >32 distinct groups fail >10s apart.
    let mut cap_tracker = SessionStormTracker::new();
    let cap_t0 = Instant::now();
    for idx in 0..50u64 {
        let g_line = format!(
            "[TCP] dial Group{idx} (match Match/) 127.0.0.1:50000(app.exe) --> example.com:443 error: context deadline exceeded"
        );
        let _ = cap_tracker.observe_log(
            "warning",
            &g_line,
            cap_t0 + Duration::from_secs(idx * 2),
        );
    }
    let _ = cap_tracker.drain_pending_alerts(cap_t0 + Duration::from_secs(120));

    // Reset after switch must also clear the 180s sustained buffer.
    let t1 = t0 + Duration::from_secs(100);
    for i in 0..5u64 {
        assert!(
            tracker
                .observe_log("warning", line, t1 + Duration::from_secs(i * 20))
                .is_none()
        );
    }
    tracker.reset_group_after_switch("台湾多选组", t1 + Duration::from_secs(85));
    let t2 = t1 + Duration::from_secs(100);
    for i in 0..4u64 {
        assert!(
            tracker
                .observe_log("warning", line, t2 + Duration::from_secs(i * 15))
                .is_none(),
            "post-reset sustained errors must start from zero"
        );
    }
}

#[test]
fn session_storm_tracker_global_relay_failover_reset_suppresses_residual_errors_for_12s_then_recovers()
{
    let mut tracker = SessionStormTracker::new();
    let t0 = Instant::now();
    let tw_line = "[TCP] dial 台湾多选组 (match Match/) 127.0.0.1:54430(app.exe) --> chatgpt.com:443 error: 2xp.fireduocc.com:22508 connect error: use of closed network connection";
    let jp_line = "[TCP] dial 日本独立组 (match Match/) 127.0.0.1:54431(app.exe) --> api.github.com:443 error: io: read/write on closed pipe";

    // Accumulate a pending storm alert on 台湾多选组 and partial errors on 日本独立组 caused by
    // a failing domestic pre-acceleration relay.
    for i in 0..6u64 {
        let _ = tracker.observe_log("warning", tw_line, t0 + Duration::from_millis(i * 200));
    }
    for i in 0..4u64 {
        let _ = tracker.observe_log("warning", jp_line, t0 + Duration::from_millis(i * 200));
    }

    // Domestic relay guard fails over / drains faulty relay at t0 + 2s: all buffered errors and
    // pending alerts across every group must clear and enter a 12s grace window.
    let reset_at = t0 + Duration::from_secs(2);
    tracker.reset_all_groups_after_relay_failover(reset_at);
    assert!(tracker.is_in_relay_failover_grace(reset_at + Duration::from_secs(1)));
    assert!(
        tracker
            .drain_pending_alerts(reset_at + Duration::from_millis(100))
            .is_empty(),
        "pending storm alerts emitted by a broken domestic relay must be cleared"
    );

    // 10 residual errors within the 12s post-failover grace window must NOT blame any exit group.
    for i in 0..10u64 {
        assert!(
            tracker
                .observe_log(
                    "warning",
                    tw_line,
                    reset_at + Duration::from_secs(1) + Duration::from_millis(i * 500),
                )
                .is_none(),
            "residual relay-teardown errors within 12s must never trigger exit-node storm"
        );
        assert!(
            tracker
                .observe_log(
                    "warning",
                    jp_line,
                    reset_at + Duration::from_secs(1) + Duration::from_millis(i * 500),
                )
                .is_none(),
        );
    }

    // Once the 12s grace window expires, genuine overseas exit-node storms must trigger normally.
    let after_grace = reset_at + WATCHDOG_STORM_WAKE_COOLDOWN + Duration::from_secs(1);
    assert!(!tracker.is_in_relay_failover_grace(after_grace));
    for i in 0..5u64 {
        assert!(
            tracker
                .observe_log(
                    "warning",
                    tw_line,
                    after_grace + Duration::from_millis(i * 300),
                )
                .is_none()
        );
    }
    let genuine = tracker
        .observe_log("warning", tw_line, after_grace + Duration::from_secs(2))
        .expect("genuine exit-node burst after 12s grace window must still alert");
    assert_eq!(genuine.group_name, "台湾多选组");
    assert_eq!(genuine.burst_count, 6);
    assert_eq!(genuine.window_secs, 10);

    // Runner helper clears same-tick storms whenever the domestic relay guard mitigated/observed a
    // faulty relay OR a concurrent control-plane relay failover grace window is active.
    use super::preaccel_guard::PreAccelGuardTickOutcome;
    use super::runner::should_clear_pending_storms_after_relay_guard;
    assert!(should_clear_pending_storms_after_relay_guard(
        PreAccelGuardTickOutcome::MitigatedFaultyRelay,
        false
    ));
    assert!(should_clear_pending_storms_after_relay_guard(
        PreAccelGuardTickOutcome::FaultyRelayObserved,
        false
    ));
    assert!(should_clear_pending_storms_after_relay_guard(
        PreAccelGuardTickOutcome::Noop,
        true
    ));
    assert!(!should_clear_pending_storms_after_relay_guard(
        PreAccelGuardTickOutcome::Noop,
        false
    ));
    assert!(!should_clear_pending_storms_after_relay_guard(
        PreAccelGuardTickOutcome::SmoothRestored,
        false
    ));
}

#[test]
fn failover_prioritization_ranks_verified_fast_upload_above_untested_and_stalled_garbage() {
    let mk_node = |id: &str, sub: &str| ProxyNode {
        id: id.to_string(),
        sub_id: sub.to_string(),
        name: id.to_string(),
        protocol: "vless".to_string(),
        server: format!("{id}.example.com"),
        port: 443,
        enabled: true,
        ..Default::default()
    };

    let active = mk_node("active", "sub-a");
    let fast_standby = mk_node("fast-standby", "sub-a");
    let untested = mk_node("untested", "sub-b");
    let slow_standby = mk_node("slow-standby", "sub-c");
    let failed_upload = mk_node("failed-upload", "sub-d");
    let nodes = vec![
        active.clone(),
        fast_standby.clone(),
        untested.clone(),
        slow_standby.clone(),
        failed_upload.clone(),
    ];

    let mut snaps = HashMap::new();
    let mut s_fast = ProbeSnapshot {
        node_id: "fast-standby".into(),
        ok: true,
        google_clean: Some(true),
        up_mbps: Some(18.5),
        ..Default::default()
    };
    s_fast.per_probe_ok.insert("builtin_upload".into(), true);
    snaps.insert("fast-standby".into(), s_fast);

    snaps.insert(
        "untested".into(),
        ProbeSnapshot {
            node_id: "untested".into(),
            ok: true,
            google_clean: Some(true),
            ..Default::default()
        },
    );

    let mut s_slow = ProbeSnapshot {
        node_id: "slow-standby".into(),
        ok: true,
        google_clean: Some(true),
        up_mbps: Some(1.8),
        ..Default::default()
    };
    s_slow.per_probe_ok.insert("builtin_upload".into(), true);
    snaps.insert("slow-standby".into(), s_slow);

    let mut s_fail = ProbeSnapshot {
        node_id: "failed-upload".into(),
        ok: true,
        google_clean: Some(true),
        up_mbps: None,
        ..Default::default()
    };
    s_fail.per_probe_ok.insert("builtin_upload".into(), false);
    snaps.insert("failed-upload".into(), s_fail);

    assert_eq!(sustained_upload_tier(snaps.get("fast-standby")), 0);
    assert_eq!(sustained_upload_tier(snaps.get("untested")), 1);
    assert_eq!(sustained_upload_tier(snaps.get("slow-standby")), 2);
    assert_eq!(sustained_upload_tier(snaps.get("failed-upload")), 2);

    // Even when `failed-upload` & `slow-standby` come from different providers (cross-sub bonus),
    // verified sustained upload (`fast-standby`) strictly beats untested, which strictly beats
    // stalled / failed-upload nodes so garbage backups never jump ahead on 204 green alone.
    let ranked = vec![
        ("failed-upload".into(), 0u8),
        ("slow-standby".into(), 0u8),
        ("untested".into(), 0u8),
        ("fast-standby".into(), 0u8),
    ];
    let ordered = prioritize_watchdog_failover_candidates(
        ranked,
        &active,
        &nodes,
        &snaps,
        WatchdogFailoverTrigger::RepeatedSessionStorm {
            burst_count: 10,
            window_secs: 10,
            strikes_in_window: 1,
        },
        true,
        4,
    );
    assert_eq!(ordered[0], "fast-standby");
    assert_eq!(ordered[1], "untested");
    assert!(ordered[2..].contains(&"slow-standby".to_string()));
    assert!(ordered[2..].contains(&"failed-upload".to_string()));
}

#[test]
fn verified_fast_clean_standby_gates_first_strike_storm_escalation() {
    let now_utc = chrono::Utc::now();
    let now_inst = Instant::now();
    let fresh_ts = (now_utc - chrono::Duration::minutes(5)).to_rfc3339();
    let stale_l2_ts = (now_utc - chrono::Duration::hours(4)).to_rfc3339();

    let mk_node = |id: &str, proto: &str| ProxyNode {
        id: id.to_string(),
        name: id.to_string(),
        protocol: proto.to_string(),
        server: format!("{id}.example.com"),
        port: 443,
        enabled: true,
        ..Default::default()
    };
    let active = mk_node("active", "vless");
    let standby = mk_node("standby", "vless");
    let nodes = vec![active.clone(), standby.clone()];
    let group = MultiGroup {
        id: "g-tw".into(),
        name: "台湾多选组".into(),
        mode: MultiGroupMode::StickyBest,
        member_node_ids: vec!["active".into(), "standby".into()],
        active_node_id: Some("active".into()),
        hard_gates: vec!["google_clean == 1".into(), "site_unlocked(\"gemini\") == 1".into()],
        ..Default::default()
    };
    let protected = vec!["google_clean".to_string(), "gemini".to_string()];

    let mut good_snap = ProbeSnapshot {
        node_id: "standby".into(),
        ok: true,
        google_clean: Some(true),
        up_mbps: Some(15.2),
        down_mbps: Some(30.0),
        tested_at: fresh_ts.clone(),
        ..Default::default()
    };
    good_snap.unlocked_sites.insert("gemini".into(), true);
    good_snap
        .per_probe_tested_at
        .insert("builtin_google_cn".into(), fresh_ts.clone());
    good_snap
        .per_probe_tested_at
        .insert("builtin_unlock_gemini".into(), fresh_ts.clone());
    good_snap
        .per_probe_tested_at
        .insert("builtin_upload".into(), fresh_ts.clone());
    good_snap.per_probe_ok.insert("builtin_upload".into(), true);

    let mut snaps = HashMap::new();
    snaps.insert("standby".into(), good_snap.clone());
    let empty_pool = NodeHealthPool::new();
    let empty_cd = HashSet::new();

    // 1. Fresh Tier-0 clean + verified >= 5M upload standby -> immediate first-strike escalation!
    assert!(has_verified_fast_clean_standby(
        &group,
        "active",
        &nodes,
        &snaps,
        &protected,
        30,
        &empty_cd,
        &empty_pool,
        now_inst,
        now_utc,
    ));

    // 2. Standby recently switched out (anti-ping-pong cooldown) -> MUST hold instead of flapping.
    let mut cd = HashSet::new();
    cd.insert("standby".to_string());
    assert!(!has_verified_fast_clean_standby(
        &group,
        "active",
        &nodes,
        &snaps,
        &protected,
        30,
        &cd,
        &empty_pool,
        now_inst,
        now_utc,
    ));

    // 3. Standby upload < 5 Mbps -> MUST NOT trigger eager first-strike cutover.
    let mut slow_snap = good_snap.clone();
    slow_snap.up_mbps = Some(2.4);
    snaps.insert("standby".into(), slow_snap);
    assert!(!has_verified_fast_clean_standby(
        &group,
        "active",
        &nodes,
        &snaps,
        &protected,
        30,
        &empty_cd,
        &empty_pool,
        now_inst,
        now_utc,
    ));

    // 4. Stale L2 timestamp (> 2h) -> MUST NOT trigger eager first-strike cutover.
    let mut stale_l2_snap = good_snap.clone();
    stale_l2_snap
        .per_probe_tested_at
        .insert("builtin_upload".into(), stale_l2_ts);
    snaps.insert("standby".into(), stale_l2_snap);
    assert!(!has_verified_fast_clean_standby(
        &group,
        "active",
        &nodes,
        &snaps,
        &protected,
        30,
        &empty_cd,
        &empty_pool,
        now_inst,
        now_utc,
    ));

    // 5. Dirty history in 24h -> MUST NOT trigger eager first-strike cutover.
    let mut dirty_snap = good_snap;
    dirty_snap.recent_google_dirty_count = 1;
    snaps.insert("standby".into(), dirty_snap);
    assert!(!has_verified_fast_clean_standby(
        &group,
        "active",
        &nodes,
        &snaps,
        &protected,
        30,
        &empty_cd,
        &empty_pool,
        now_inst,
        now_utc,
    ));
}

#[test]
fn l1_stall_blackhole_enforces_strict_clean_gate_never_rejects_and_is_never_skipped_on_wake() {
    let trigger = WatchdogFailoverTrigger::L1StallBlackhole;

    // 1. Trigger reason & smooth close policy.
    let reason = format_trigger_reason(trigger);
    assert!(
        reason.contains("L1黑洞"),
        "expected L1黑洞 in trigger reason, got: {reason}"
    );
    assert_eq!(
        resolve_watchdog_switch_close_policy(trigger, &SwitchMode::ForceCloseOld),
        (Some(false), true),
        "L1StallBlackhole must migrate smoothly without dropping live connections"
    );
    assert_eq!(
        resolve_effective_watchdog_switch_close_policy(trigger, &SwitchMode::ForceCloseOld, true),
        (Some(false), true)
    );

    // 2. Wakeup & high-throughput gates MUST NOT skip pending L1 stall alerts when `has_pending_storms == false`.
    assert!(
        !should_skip_tick_after_wake(true, false, true, false),
        "woken_by_signal with pending_l1_stalls and no storms MUST NOT be skipped"
    );
    assert!(
        should_skip_tick_after_wake(true, false, false, false),
        "spurious signal wakeup with neither storms nor L1 stalls still skips"
    );
    assert!(
        should_skip_tick_after_wake(true, false, true, true),
        "domestic relay failover tick yields 1 tick for the new relay to settle"
    );
    assert!(
        !should_suppress_watchdog_for_high_throughput(true, true),
        "high throughput must not suppress urgent L1 stall alerts"
    );

    // 3. Matching active-node L1 stall alert overrides HoldHealthy (204 FullHealthy),
    //    while mismatched alert (already switched away) is ignored and TotalOutage stays intact.
    assert_eq!(
        resolve_l1_stall_override_trigger(None, Some("n-active"), "n-active"),
        Some(WatchdogFailoverTrigger::L1StallBlackhole)
    );
    assert_eq!(
        resolve_l1_stall_override_trigger(None, Some("n-old"), "n-new"),
        None
    );
    assert_eq!(
        resolve_l1_stall_override_trigger(
            Some(WatchdogFailoverTrigger::TotalOutage { fail_count: 2 }),
            Some("n-active"),
            "n-active",
        ),
        Some(WatchdogFailoverTrigger::TotalOutage { fail_count: 2 })
    );

    // 4. Pre-switch gate: `L1StallBlackhole` MUST strictly reject `Inconclusive` (zero fail-open),
    //    whereas `TotalOutage` retains emergency clean-history fail-open.
    let inc = PreSwitchVerifyOutcome::Inconclusive {
        reason: "live probe timed out".into(),
    };
    let risk = PreSwitchVerifyOutcome::RiskDetected {
        reasons: vec!["google_cn".into()],
    };
    assert_eq!(
        evaluate_pre_switch_gate_for_trigger(trigger, &inc),
        PreSwitchGateAction::RejectInconclusiveStrict
    );
    assert_eq!(
        evaluate_pre_switch_gate_for_trigger(trigger, &risk),
        PreSwitchGateAction::RejectRisk
    );
    assert_eq!(
        evaluate_pre_switch_gate_for_trigger(trigger, &PreSwitchVerifyOutcome::Clean),
        PreSwitchGateAction::Accept
    );
    assert_eq!(
        evaluate_pre_switch_gate_for_trigger(
            WatchdogFailoverTrigger::TotalOutage { fail_count: 2 },
            &inc,
        ),
        PreSwitchGateAction::AllowInconclusiveEmergency
    );

    // 5. Probe candidate selection accepts ONLY dual-204 FullHealthy (2/2), never Degraded (1/2).
    let only_degraded = vec![(
        "n-deg",
        DualProbeHealth::Degraded {
            passed_delay_ms: 85,
            failed_source: "Google",
        },
    )];
    assert_eq!(choose_verified_candidate_from_probes(trigger, &only_degraded), None);
    let with_full = vec![
        (
            "n-deg",
            DualProbeHealth::Degraded {
                passed_delay_ms: 85,
                failed_source: "Google",
            },
        ),
        ("n-ok", DualProbeHealth::FullHealthy(72)),
    ];
    assert_eq!(
        choose_verified_candidate_from_probes(trigger, &with_full),
        Some(("n-ok", 72, true))
    );

    // 6. StrictCircuitBreak -> REJECT is unconditionally forbidden for `L1StallBlackhole`.
    assert!(!trigger_allows_strict_circuit_break_reject(trigger, true));
    assert!(!trigger_allows_strict_circuit_break_reject(trigger, false));
    assert!(trigger_allows_strict_circuit_break_reject(
        WatchdogFailoverTrigger::TotalOutage { fail_count: 2 },
        false,
    ));

    // 7. Candidate hard filter blocks recently-switched-out, cooldown, l1_stall_cooldown, and pure-UDP downgrade.
    let now = Instant::now();
    let mk_node = |id: &str, proto: &str| ProxyNode {
        id: id.into(),
        name: id.into(),
        protocol: proto.into(),
        enabled: true,
        ..Default::default()
    };
    let active = mk_node("n-active", "vless");
    let nodes = vec![
        active.clone(),
        mk_node("n-udp", "hysteria2"),
        mk_node("n-switched-out", "vless"),
        mk_node("n-cooldown", "vless"),
        mk_node("n-l1-cool", "vless"),
        mk_node("n-good", "vless"),
    ];
    let mut pool = NodeHealthPool::new();
    pool.record_probe_result("n-cooldown", RuntimeDualHealth::Failed, None, now);
    pool.record_l1_stall_cooldown("n-l1-cool", now);
    let switched_out: HashSet<String> = ["n-switched-out".to_string()].into_iter().collect();
    let ranked = vec![
        ("n-udp".into(), 0),
        ("n-switched-out".into(), 0),
        ("n-cooldown".into(), 0),
        ("n-l1-cool".into(), 0),
        ("n-good".into(), 0),
    ];
    let filtered = filter_l1_stall_failover_candidates(
        ranked,
        &active,
        &nodes,
        &switched_out,
        &pool,
        now + Duration::from_secs(5),
    );
    assert_eq!(filtered, vec![("n-good".to_string(), 0)]);
}

#[test]
fn relay_dial_failure_extractor_and_tracker_catch_real_mihomo_timeout_and_ignore_noise() {
    use super::storm::{extract_dial_failure_endpoint, normalize_relay_endpoint};

    // 1. Exact real-world Mihomo log shape from 2026-12-11 19:19:33 / 19:22:38 (sanitized RFC 5737 IPs).
    let real_log = "[TCP] dial 台湾多选组 (match Match/) 198.19.0.1:64659(CatCloud.exe) --> 203.0.113.10:443 error: 2xp.example.test:22507 connect error: failed to create session: dial tcp 198.51.100.47:443: i/o timeout";
    assert_eq!(
        extract_dial_failure_endpoint("warning", real_log).as_deref(),
        Some("198.51.100.47:443")
    );

    // 2. Go net.OpError `local->remote` form and IPv6 bracketed form.
    let op_err = "dial tcp 192.168.2.10:53124->203.0.113.88:443: context deadline exceeded";
    assert_eq!(
        extract_dial_failure_endpoint("warn", op_err).as_deref(),
        Some("203.0.113.88:443")
    );
    let ipv6_err = "failed to create session: dial tcp [2001:db8::42]:443: i/o timeout";
    assert_eq!(
        extract_dial_failure_endpoint("warning", ipv6_err).as_deref(),
        Some("[2001:db8::42]:443")
    );
    assert_eq!(normalize_relay_endpoint("2001:DB8::42", 443), "[2001:db8::42]:443");

    // 3. Negative cases: canceled, info level, local/private addr, non-error text.
    assert_eq!(
        extract_dial_failure_endpoint(
            "warning",
            "dial tcp 198.51.100.47:443: operation was canceled"
        ),
        None
    );
    assert_eq!(
        extract_dial_failure_endpoint("info", real_log),
        None
    );
    assert_eq!(
        extract_dial_failure_endpoint("warning", "dial tcp 127.0.0.1:27890: connection refused"),
        None
    );

    // 4. Tracker triggers ONLY on known configured enabled relay endpoints, suppresses during
    //    post-failover grace and local DIRECT internet outage.
    let t0 = Instant::now();
    let mut tracker = SessionStormTracker::new();
    let mut known = HashSet::new();
    known.insert(normalize_relay_endpoint("198.51.100.47", 443));
    tracker.set_known_relay_endpoints(known);

    // Unknown external host must NOT trigger relay dial alert.
    let (_, unknown_alert) = tracker.observe_log_with_relay("warning", op_err, t0);
    assert!(unknown_alert.is_none());

    // Known relay endpoint triggers immediately on first real timeout log!
    let (storm_alert, relay_alert) = tracker.observe_log_with_relay("warning", real_log, t0);
    assert!(storm_alert.is_none());
    let alert = relay_alert.expect("known relay timeout must emit RelayDialAlert");
    assert_eq!(alert.endpoint, "198.51.100.47:443");
    assert_eq!(alert.error_count, 1);
    let drained = tracker.drain_pending_relay_dial_alerts(t0 + Duration::from_secs(2));
    assert!(drained.contains_key("198.51.100.47:443"));

    // After relay failover grace starts, residual logs are suppressed cleanly.
    tracker.reset_all_groups_after_relay_failover(t0 + Duration::from_secs(3));
    let (_, during_grace) =
        tracker.observe_log_with_relay("warning", real_log, t0 + Duration::from_secs(5));
    assert!(during_grace.is_none());

    // Counterexample (P2-1): The 3rd DIRECT network error triggering local ISP outage suppression
    // MUST NOT return a spurious `Some(relay_alert)` even if its payload mentions a known relay IP.
    let mut direct_tracker = SessionStormTracker::new();
    let mut known2 = HashSet::new();
    known2.insert(normalize_relay_endpoint("198.51.100.47", 443));
    direct_tracker.set_known_relay_endpoints(known2);
    let direct_err_1 = "[TCP] dial DIRECT 198.19.0.1:50001 --> 198.51.100.47:443 error: dial tcp 198.51.100.47:443: i/o timeout";
    let _ = direct_tracker.observe_log_with_relay("warning", direct_err_1, t0);
    let _ = direct_tracker.observe_log_with_relay("warning", direct_err_1, t0 + Duration::from_secs(1));
    let (s3, r3) = direct_tracker.observe_log_with_relay("warning", direct_err_1, t0 + Duration::from_secs(2));
    assert!(s3.is_none());
    assert!(r3.is_none(), "3rd DIRECT error triggering ISP outage suppression must NOT wake relay guard");
    assert!(direct_tracker.drain_pending_relay_dial_alerts(t0 + Duration::from_secs(3)).is_empty());
}

#[test]
fn bad_backup_emergency_escape_breaks_90s_cooldown_trap_with_rate_limit_and_keeps_first_strike_safe() {
    let t0 = Instant::now();
    let degraded = DualProbeHealth::Degraded {
        passed_delay_ms: 190,
        failed_source: "Cloudflare",
    };

    // 1. Normal cooldown elapsed always passes without consuming an emergency escape.
    assert_eq!(
        resolve_effective_watchdog_cooldown_elapsed(
            true,
            false,
            Some(Duration::from_secs(90)),
            degraded,
            true,
            0,
            None,
            t0,
        ),
        (true, false)
    );

    // 2. All-candidates-failed 180s backoff (`in_group_backoff=true`) or non-switch holds
    //    (`switched_into_active_elapsed=None`) MUST NEVER trigger emergency escape (B-P0-1).
    assert_eq!(
        resolve_effective_watchdog_cooldown_elapsed(
            false,
            true,
            Some(Duration::from_secs(30)),
            degraded,
            true,
            2,
            None,
            t0,
        ),
        (false, false)
    );
    assert_eq!(
        resolve_effective_watchdog_cooldown_elapsed(
            false,
            false,
            None,
            degraded,
            true,
            2,
            None,
            t0,
        ),
        (false, false)
    );

    // 3. Settling guard: inside first 25s after cutover (e.g. 21s), never escape yet.
    assert_eq!(
        resolve_effective_watchdog_cooldown_elapsed(
            false,
            false,
            Some(Duration::from_secs(21)),
            degraded,
            true,
            1,
            None,
            t0,
        ),
        (false, false)
    );

    // 4. After >=25s settling on a genuinely newly-switched backup: Degraded + storm, TotalFailure,
    //    or repeated >=2 storm strikes escape immediately instead of trapping for 90s.
    assert_eq!(
        resolve_effective_watchdog_cooldown_elapsed(
            false,
            false,
            Some(Duration::from_secs(25)),
            degraded,
            true,
            0,
            None,
            t0,
        ),
        (true, true)
    );
    assert_eq!(
        resolve_effective_watchdog_cooldown_elapsed(
            false,
            false,
            Some(Duration::from_secs(30)),
            DualProbeHealth::TotalFailure,
            false,
            0,
            None,
            t0,
        ),
        (true, true)
    );
    assert_eq!(
        resolve_effective_watchdog_cooldown_elapsed(
            false,
            false,
            Some(Duration::from_secs(30)),
            DualProbeHealth::FullHealthy(140),
            true,
            1, // +1 current strike => 2 >= threshold
            None,
            t0,
        ),
        (true, true)
    );

    // 5. First self-healed FullHealthy jitter (no prior strikes) or plain Degraded without storm
    //    MUST still respect the full cooldown so transient spikes do not flap.
    assert_eq!(
        resolve_effective_watchdog_cooldown_elapsed(
            false,
            false,
            Some(Duration::from_secs(30)),
            DualProbeHealth::FullHealthy(140),
            true,
            0,
            None,
            t0,
        ),
        (false, false)
    );
    assert_eq!(
        resolve_effective_watchdog_cooldown_elapsed(
            false,
            false,
            Some(Duration::from_secs(30)),
            degraded,
            false,
            0,
            None,
            t0,
        ),
        (false, false)
    );

    // 6. Rate-limit guard + multi-tick state machine chain: T=0 switch into dud -> T=21s blocked
    //    -> T=25s escape #1 (budget 1/2) -> T=65s escape #2 (budget 2/2) -> T=95s blocked by cap
    //    -> T=185s budget reopens cleanly.
    let mut escapes = VecDeque::new();
    let mut strikes = VecDeque::new();
    let mut fails = 0u32;
    let mut deg = 0u32;
    let alert_21 = SessionStormAlert {
        group_name: "台湾多选组".into(),
        burst_count: 10,
        window_secs: 10,
        triggered_at: t0 + Duration::from_secs(21),
        severe_session_create: false,
    };
    let (cd21, esc21) = resolve_effective_watchdog_cooldown_elapsed(
        false,
        false,
        Some(Duration::from_secs(21)),
        degraded,
        true,
        strikes.len(),
        Some(&escapes),
        t0 + Duration::from_secs(21),
    );
    assert_eq!((cd21, esc21), (false, false));
    assert_eq!(
        evaluate_storm_assisted_tick(
            degraded,
            Some(&alert_21),
            &mut fails,
            &mut deg,
            2,
            cd21,
            &mut strikes,
            t0 + Duration::from_secs(21),
        ),
        WatchdogTickDecision::HoldCooldown
    );

    let alert_25 = SessionStormAlert {
        group_name: "台湾多选组".into(),
        burst_count: 12,
        window_secs: 10,
        triggered_at: t0 + Duration::from_secs(25),
        severe_session_create: false,
    };
    let (cd25, esc25) = resolve_effective_watchdog_cooldown_elapsed(
        false,
        false,
        Some(Duration::from_secs(25)),
        degraded,
        true,
        strikes.len(),
        Some(&escapes),
        t0 + Duration::from_secs(25),
    );
    assert_eq!((cd25, esc25), (true, true));
    assert!(matches!(
        evaluate_storm_assisted_tick(
            degraded,
            Some(&alert_25),
            &mut fails,
            &mut deg,
            2,
            cd25,
            &mut strikes,
            t0 + Duration::from_secs(25),
        ),
        WatchdogTickDecision::Trigger(WatchdogFailoverTrigger::RepeatedSessionStorm { .. })
    ));
    escapes.push_back(t0 + Duration::from_secs(25));
    escapes.push_back(t0 + Duration::from_secs(65));
    assert_eq!(
        resolve_effective_watchdog_cooldown_elapsed(
            false,
            false,
            Some(Duration::from_secs(30)),
            degraded,
            true,
            0,
            Some(&escapes),
            t0 + Duration::from_secs(95),
        ),
        (false, false)
    );
    // Once the older escape expires (>180s), budget reopens cleanly.
    assert_eq!(
        resolve_effective_watchdog_cooldown_elapsed(
            false,
            false,
            Some(Duration::from_secs(30)),
            degraded,
            true,
            0,
            Some(&escapes),
            t0 + Duration::from_secs(210),
        ),
        (true, true)
    );
    // Counterexample (B-P1-R2-1): after a failed escape attempt keeps the current node and clears
    // `last_actual_switch_into_node`, a subsequent storm 12s later (`None`) MUST NOT re-trigger
    // emergency escape inside the 90s cooldown window.
    assert_eq!(
        resolve_effective_watchdog_cooldown_elapsed(
            false,
            false,
            None,
            degraded,
            true,
            0,
            Some(&escapes),
            t0 + Duration::from_secs(222),
        ),
        (false, false)
    );
}

#[test]
fn candidate_traces_explain_priority_keys_accurately_and_never_misattribute() {
    use catcloud_core::core_adapter::config_compiler::{
        CompiledDialerBinding, CompiledRoutingTopology,
    };

    let now = Instant::now();
    let mk_node = |id: &str, name: &str, sub: &str, host: &str, bare_direct: bool| ProxyNode {
        id: id.into(),
        name: name.into(),
        sub_id: sub.into(),
        protocol: "trojan".into(),
        server: host.into(),
        port: 443,
        enabled: true,
        multiplier: 1.0,
        entry_direct_verified: bare_direct,
        ..Default::default()
    };
    let nodes = vec![
        mk_node("tw-05", "台湾 05 | 2x", "sub-ys2", "2xp.example.test", false),
        mk_node("tw-07", "台湾 07 | 2x (2)", "sub-ys2", "2xp.example.test", false),
        mk_node("tw-06", "台湾 06 | 2x", "sub-ys1", "2xp.example.test", false),
        mk_node("tw-03-a", "台湾 03 [A]", "sub-ys1", "any.example.test", false),
        mk_node("tw-02-a", "台湾 02 [A]", "sub-ys1", "any.example.test", false),
        mk_node("tw-bare", "台湾 Bare", "sub-other", "bare.example.test", true),
        mk_node("tw-l1", "台湾 L1Cool", "sub-other", "l1.example.test", false),
        mk_node("tw-exp", "台湾 Expired", "sub-exp", "exp.example.test", false),
        mk_node("tw-alt", "台湾 AltSub", "sub-ys2", "alt.example.test", false),
    ];
    let group = MultiGroup {
        id: "grp-tw".into(),
        name: "台湾多选组".into(),
        mode: MultiGroupMode::StickyBest,
        member_node_ids: nodes.iter().map(|n| n.id.clone()).collect(),
        active_node_id: Some("tw-05".into()),
        ..Default::default()
    };
    let mut snaps = HashMap::new();
    for (id, ms) in [
        ("tw-05", 130.0),
        ("tw-07", 120.0),
        ("tw-06", 152.0),
        ("tw-03-a", 160.0),
        ("tw-02-a", 187.0),
        ("tw-bare", 95.0),
        ("tw-l1", 100.0),
        ("tw-exp", 90.0),
        ("tw-alt", 110.0),
    ] {
        snaps.insert(
            id.to_string(),
            ProbeSnapshot {
                node_id: id.to_string(),
                ok: true,
                latency_ms: Some(ms),
                google_clean: Some(true),
                ..Default::default()
            },
        );
    }
    let mut topology = CompiledRoutingTopology::default();
    for n in &nodes {
        topology.node_names.insert(n.id.clone(), n.name.clone());
        let b = if n.entry_direct_verified {
            CompiledDialerBinding::Direct
        } else {
            CompiledDialerBinding::GlobalPreAccel
        };
        topology.bindings.insert(n.id.clone(), b);
    }
    let effective_ids: HashSet<String> = nodes
        .iter()
        .filter(|n| n.id != "tw-exp")
        .map(|n| n.id.clone())
        .collect();
    let mut ranked_buckets: HashMap<String, u8> =
        nodes.iter().map(|n| (n.id.clone(), 0u8)).collect();
    ranked_buckets.insert("tw-06".into(), 1u8); // rank_bucket 1 vs selected 0
    let shortlisted: HashSet<String> = [
        "tw-03-a", "tw-02-a", "tw-07", "tw-06", "tw-bare", "tw-alt",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let probed_results = vec![
        (
            ("tw-03-a".to_string(), "台湾 03 [A]".to_string()),
            DualProbeHealth::TotalFailure,
        ),
        (
            ("tw-02-a".to_string(), "台湾 02 [A]".to_string()),
            DualProbeHealth::FullHealthy(187),
        ),
    ];
    let empty_switched = HashSet::new();

    // Case A: RepeatedSessionStorm with full context ->
    //   - `tw-07` (same host, bucket 0) accurately cites 同入口主机 + 风暴避险
    //   - `tw-06` (bucket 1 > selected bucket 0) cites 实时健康池优先档位 (NOT skipped to same-host!)
    //   - `tw-bare` (forced_bare_direct) cites 裸直连入口优先级 (NOT misattributed!)
    //   - `tw-l1` (in l1_stall_cooldown) is `skipped_cooldown`, NOT `skipped_unprobed`!
    //   - `tw-exp` (not in effective_ids) is `skipped_unavailable`, NOT `skipped_unprobed`!
    //   - `tw-03-a` charged in pool says 已记入退避冷却.
    let mut pool_charged = NodeHealthPool::new();
    pool_charged.record_probe_result("tw-03-a", RuntimeDualHealth::Failed, None, now);
    pool_charged.record_l1_stall_cooldown("tw-l1", now);
    let storm_ctx = WatchdogTraceContext {
        trigger: WatchdogFailoverTrigger::RepeatedSessionStorm {
            burst_count: 10,
            window_secs: 10,
            strikes_in_window: 2,
        },
        preaccel_active: true,
        enabled_relays: &[],
        topology: &topology,
        groups: &[group.clone()],
        effective_node_ids: &effective_ids,
        ranked_buckets: &ranked_buckets,
        shortlisted_candidate_ids: &shortlisted,
    };
    let traces = build_watchdog_candidate_traces_with_context(
        &group,
        &nodes,
        &snaps,
        &pool_charged,
        now,
        "tw-05",
        &empty_switched,
        &probed_results,
        None,
        Some("tw-02-a"),
        Some(&storm_ctx),
    );
    let find = |id: &str| traces.iter().find(|t| t.node_id == id).unwrap();
    assert!(find("tw-07").reason.contains("同入口主机") && find("tw-07").reason.contains("风暴避险"));
    assert!(
        find("tw-06").reason.contains("实时健康池优先档位"),
        "rank_bucket difference must win before provider_penalty, got: {}",
        find("tw-06").reason
    );
    assert!(
        find("tw-bare").reason.contains("裸直连入口"),
        "forced_bare_direct must be attributed accurately, got: {}",
        find("tw-bare").reason
    );
    assert_eq!(find("tw-l1").status, "skipped_cooldown");
    assert_eq!(find("tw-exp").status, "skipped_unavailable");
    assert!(find("tw-03-a").reason.contains("已记入退避冷却"));

    // Case B: SustainedDegraded (diversify_provider == false!) MUST NEVER falsely claim 风暴避险.
    let degraded_ctx = WatchdogTraceContext {
        trigger: WatchdogFailoverTrigger::SustainedDegraded {
            degraded_rounds: 4,
            failed_source: "Cloudflare",
        },
        ..storm_ctx
    };
    let traces_deg = build_watchdog_candidate_traces_with_context(
        &group,
        &nodes,
        &snaps,
        &pool_charged,
        now,
        "tw-05",
        &empty_switched,
        &probed_results,
        None,
        Some("tw-02-a"),
        Some(&degraded_ctx),
    );
    let tw07_deg = traces_deg.iter().find(|t| t.node_id == "tw-07").unwrap();
    assert!(
        !tw07_deg.reason.contains("风暴避险") && !tw07_deg.reason.contains("同入口主机"),
        "SustainedDegraded does not diversify provider and must not misattribute: {}",
        tw07_deg.reason
    );

    // Case C: Monotonicity check (B-P1-2 #3): selected = `tw-06` (sub-ys1, same host => penalty=2)
    // while candidate `tw-alt` (sub-ys2 same sub, different host => penalty=1 < 2!).
    // `tw-alt` MUST NOT be falsely accused of 同订阅避险 because its provider_penalty is BETTER!
    let mut mono_buckets = ranked_buckets.clone();
    mono_buckets.insert("tw-06".into(), 0u8);
    let mono_probed = vec![(
        ("tw-06".to_string(), "台湾 06 | 2x".to_string()),
        DualProbeHealth::FullHealthy(152),
    )];
    let mono_ctx = WatchdogTraceContext {
        trigger: WatchdogFailoverTrigger::RepeatedSessionStorm {
            burst_count: 10,
            window_secs: 10,
            strikes_in_window: 2,
        },
        preaccel_active: true,
        enabled_relays: &[],
        topology: &topology,
        groups: &[group.clone()],
        effective_node_ids: &effective_ids,
        ranked_buckets: &mono_buckets,
        shortlisted_candidate_ids: &shortlisted,
    };
    let traces_mono = build_watchdog_candidate_traces_with_context(
        &group,
        &nodes,
        &snaps,
        &NodeHealthPool::new(),
        now,
        "tw-05",
        &empty_switched,
        &mono_probed,
        None,
        Some("tw-06"),
        Some(&mono_ctx),
    );
    let tw_alt = traces_mono.iter().find(|t| t.node_id == "tw-alt").unwrap();
    assert!(
        !tw_alt.reason.contains("同订阅"),
        "cand with provider_penalty=1 must NOT be misattributed against sel with penalty=2: {}",
        tw_alt.reason
    );

    // Case D: Uncharged failed probe accurately avoids claiming cooldown was recorded.
    let traces_unblamed = build_watchdog_candidate_traces(
        &group,
        &nodes,
        &snaps,
        &NodeHealthPool::new(),
        now,
        "tw-05",
        &empty_switched,
        &probed_results,
        None,
        Some("tw-02-a"),
    );
    let tw03_unblamed = traces_unblamed
        .iter()
        .find(|t| t.node_id == "tw-03-a")
        .unwrap();
    assert!(tw03_unblamed.reason.contains("暂未归责冷却"));
}

#[test]
fn severe_session_create_burst_triggers_rapid_dud_escape_without_false_triggering_idle_closes() {
    use super::policy::{
        evaluate_storm_assisted_tick_with_context,
        resolve_effective_watchdog_cooldown_elapsed_with_signal,
    };

    let t0 = Instant::now();
    let mut tracker = SessionStormTracker::new();

    // 1. Negative (zero false positives on benign sporadic idle mux closes):
    //    8 `use of closed network connection` lines over 140s trigger sustained storm with
    //    `severe_session_create = false`, never falsely classifying idle closes as handshake blackholes.
    let idle_payload = "[TCP] dial 台湾多选组 (match Match/) 127.0.0.1:55140(agy.exe) --> daily-cloudcode-pa.googleapis.com:443 error: 2xp.example.com:22509 connect error: use of closed network connection";
    for i in 0..7u64 {
        assert!(
            tracker
                .observe_log("warning", idle_payload, t0 + Duration::from_secs(i * 20))
                .is_none(),
            "benign idle close #{i} must not fire before sustained threshold 8"
        );
    }
    let idle_alert = tracker
        .observe_log("warning", idle_payload, t0 + Duration::from_secs(140))
        .expect("8th sustained idle close emits normal storm alert");
    assert!(!idle_alert.severe_session_create);

    // 2. Positive (concurrent half-dead backup blackhole, reproducing two 4-error bursts 60s apart):
    //    Keeps the strict 6/10s & 8/180s trigger thresholds intact, and tags `severe_session_create = true`
    //    once >= 4 non-relay `failed to create session` errors dominate the storm.
    let mut sc_tracker = SessionStormTracker::new();
    let t1 = t0 + Duration::from_secs(300);
    let sc_payload = "[TCP] dial 台湾多选组 (match Match/) 127.0.0.1:56000(agy.exe) --> www.googleapis.com:443 error: hk.example.com:443 connect error: failed to create session: context deadline exceeded";
    for i in 0..4u64 {
        assert!(
            sc_tracker
                .observe_log("warning", sc_payload, t1 + Duration::from_secs(i * 2))
                .is_none(),
            "first 4 errors must respect standard 6/10s burst gate"
        );
    }
    for i in 0..3u64 {
        assert!(
            sc_tracker
                .observe_log("warning", sc_payload, t1 + Duration::from_secs(60 + i * 2))
                .is_none()
        );
    }
    let alert = sc_tracker
        .observe_log("warning", sc_payload, t1 + Duration::from_secs(67))
        .expect("8th sustained `failed to create session` within 180s must fire severe storm alert");
    assert_eq!(alert.burst_count, 8);
    assert_eq!(alert.window_secs, 180);
    assert!(alert.severe_session_create);

    // 3. Reset clears `session_create_errors` cleanly so post-switch logs never inherit stale count.
    let t_reset = t1 + Duration::from_secs(80);
    sc_tracker.reset_group_after_switch("台湾多选组", t_reset);
    let t_after_cd = t_reset + WATCHDOG_STORM_WAKE_COOLDOWN + Duration::from_secs(1);
    for i in 0..5u64 {
        assert!(
            sc_tracker
                .observe_log("warning", sc_payload, t_after_cd + Duration::from_secs(i))
                .is_none(),
            "reset must clear prior burst & session_create_errors"
        );
    }

    // 4. Policy adjudication: freshly switched-in backup (elapsed=30s) with `severe_session_create`
    //    and flash-green single-stream 204 (`FullHealthy`) escapes immediately on strike #1;
    //    whereas a long-running primary (`recently_switched_in_dud_window = false`) still observes
    //    strike #1 without premature flapping.
    let mut escapes = VecDeque::new();
    let (cd_dud, esc_dud) = resolve_effective_watchdog_cooldown_elapsed_with_signal(
        false,
        false,
        Some(Duration::from_secs(30)),
        DualProbeHealth::FullHealthy(180),
        true,
        true,
        0,
        Some(&escapes),
        t1 + Duration::from_secs(30),
    );
    assert_eq!((cd_dud, esc_dud), (true, true));
    let mut fails = 0u32;
    let mut deg = 0u32;
    let mut strikes = VecDeque::new();
    let dud_tick = evaluate_storm_assisted_tick_with_context(
        DualProbeHealth::FullHealthy(180),
        Some(&alert),
        &mut fails,
        &mut deg,
        2,
        cd_dud,
        true,
        &mut strikes,
        t1 + Duration::from_secs(30),
    );
    assert!(
        matches!(
            dud_tick,
            WatchdogTickDecision::Trigger(WatchdogFailoverTrigger::RepeatedSessionStorm {
                burst_count: 8,
                window_secs: 180,
                strikes_in_window: 1,
            })
        ),
        "fresh dud backup with severe_session_create must escape on strike #1, got {dud_tick:?}"
    );
    escapes.push_back(t1 + Duration::from_secs(30));

    // Long-running steady primary (`recently_switched_in_dud_window = false`) with flash-green 204
    // still obeys 1st-strike observation unless fast standby is ready.
    let mut primary_strikes = VecDeque::new();
    let primary_tick = evaluate_storm_assisted_tick_with_context(
        DualProbeHealth::FullHealthy(110),
        Some(&alert),
        &mut fails,
        &mut deg,
        2,
        true,
        false,
        &mut primary_strikes,
        t1 + Duration::from_secs(30),
    );
    assert_eq!(
        primary_tick,
        WatchdogTickDecision::HoldStormFirstStrike {
            burst_count: 8,
            window_secs: 180,
            strikes: 1,
        }
    );

    // 5. Domestic relay `failed to create session` MUST NOT count toward `severe_session_create`
    //    on business exit groups (only emits `relay_alert` so preaccel_guard handles the relay).
    let mut relay_tracker = SessionStormTracker::new();
    let relay_ep = "relay.example.invalid:443".to_string();
    relay_tracker.set_known_relay_endpoints([relay_ep.clone()].into_iter().collect());
    let relay_sc_payload = "[TCP] dial 台湾多选组 (match Match/) 127.0.0.1:56100(agy.exe) --> www.googleapis.com:443 error: dial tcp relay.example.invalid:443: failed to create session: i/o timeout";
    let t_relay = t1 + Duration::from_secs(120);
    let mut saw_relay_alert = false;
    let mut relay_storm = None;
    for i in 0..6u64 {
        let (storm_opt, relay_opt) = relay_tracker.observe_log_with_relay(
            "warning",
            relay_sc_payload,
            t_relay + Duration::from_secs(i),
        );
        if storm_opt.is_some() {
            relay_storm = storm_opt;
        }
        if relay_opt.is_some() {
            saw_relay_alert = true;
        }
    }
    assert!(
        saw_relay_alert,
        "known domestic relay errors must still wake preaccel_guard via relay_alert"
    );
    assert!(
        relay_storm.as_ref().is_some_and(|a| !a.severe_session_create),
        "known domestic relay errors must NEVER set severe_session_create on exit groups"
    );

    // 6. Upper bound enforcement: elapsed > WATCHDOG_BAD_BACKUP_ESCAPE_WINDOW (180s) MUST NOT
    //    bypass a longer group cooldown via emergency escape, and exhausting the 2/180s budget
    //    blocks further emergency escapes.
    let (cd_over_window, esc_over_window) = resolve_effective_watchdog_cooldown_elapsed_with_signal(
        false,
        false,
        Some(super::policy::WATCHDOG_BAD_BACKUP_ESCAPE_WINDOW + Duration::from_secs(1)),
        DualProbeHealth::FullHealthy(180),
        true,
        true,
        0,
        None,
        t1 + Duration::from_secs(200),
    );
    assert_eq!((cd_over_window, esc_over_window), (false, false));

    escapes.push_back(t1 + Duration::from_secs(60));
    assert_eq!(
        super::policy::count_recent_bad_backup_escapes(Some(&escapes), t1 + Duration::from_secs(90)),
        super::policy::WATCHDOG_BAD_BACKUP_MAX_ESCAPES_PER_WINDOW
    );
    let (cd_budget_exhausted, esc_budget_exhausted) =
        resolve_effective_watchdog_cooldown_elapsed_with_signal(
            false,
            false,
            Some(Duration::from_secs(30)),
            DualProbeHealth::FullHealthy(180),
            true,
            true,
            0,
            Some(&escapes),
            t1 + Duration::from_secs(90),
        );
    assert_eq!((cd_budget_exhausted, esc_budget_exhausted), (false, false));
}

#[test]
fn emergency_pinned_backup_handoff_survives_transitioning_and_stale_session_cleanup() {
    let rt = super::chain_runtime::ChainRuntime::default();
    rt.record_emergency_pinned_backup(1, "backup-sh".to_string(), "faulty-hz".to_string());

    // Transitioning snapshot (`core_session_id == 0`) MUST NOT destroy the pending handoff.
    assert_eq!(rt.peek_emergency_pinned_backup(0), None);
    assert_eq!(
        rt.peek_emergency_pinned_backup(1),
        Some(("backup-sh".to_string(), "faulty-hz".to_string()))
    );
    // Repeated peek (e.g. after transient controller timeout) still preserves the handoff.
    assert_eq!(
        rt.peek_emergency_pinned_backup(1),
        Some(("backup-sh".to_string(), "faulty-hz".to_string()))
    );
    // Mismatched backup clear must NOT remove a newer handoff.
    rt.clear_emergency_pinned_backup(1, "other-backup");
    assert!(rt.peek_emergency_pinned_backup(1).is_some());
    // Exact match clears cleanly.
    rt.clear_emergency_pinned_backup(1, "backup-sh");
    assert_eq!(rt.peek_emergency_pinned_backup(1), None);

    // Newer non-zero core session cleanly retires a stale handoff from an earlier session.
    rt.record_emergency_pinned_backup(1, "backup-sh".to_string(), "faulty-hz".to_string());
    assert_eq!(rt.peek_emergency_pinned_backup(2), None);
    assert_eq!(rt.peek_emergency_pinned_backup(1), None);
}
