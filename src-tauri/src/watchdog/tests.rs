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
        recent_failover_departures: None,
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
        recent_failover_departures: None,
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

#[test]
fn incident_1629_top_score_anchor_and_soft_observation_protect_full_strength_standby() {
    use catcloud_core::core_adapter::config_compiler::{
        CompiledDialerBinding, CompiledRoutingTopology,
    };
    use super::policy::prioritize_with_topology_and_pool_and_scores;

    let mk_node = |id: &str, name: &str, sub: &str, host: &str| ProxyNode {
        id: id.to_string(),
        name: name.to_string(),
        sub_id: sub.to_string(),
        protocol: "trojan".to_string(),
        server: host.to_string(),
        port: 443,
        enabled: true,
        multiplier: 1.0,
        preaccel_eligible: true,
        ..Default::default()
    };
    let mk_snap = |id: &str, up: f64, down: f64, instab: u32| {
        let mut s = ProbeSnapshot {
            node_id: id.to_string(),
            ok: true,
            latency_ms: Some(110.0),
            google_clean: Some(true),
            up_mbps: Some(up),
            down_mbps: Some(down),
            recent_instability_count: instab,
            ..Default::default()
        };
        s.per_probe_ok.insert("builtin_upload".to_string(), true);
        s
    };

    let active = mk_node("tw-05", "台湾 05", "sub-ys", "2xp.example.test");
    let tw06 = mk_node("tw-06", "台湾 06", "sub-ys", "2xp.example.test");
    let tw07 = mk_node("tw-07", "台湾 07", "sub-ys", "2xp.example.test");
    let cross_nodes: Vec<ProxyNode> = (1..=6)
        .map(|i| {
            mk_node(
                &format!("cross-{i}"),
                &format!("跨订阅-{i}"),
                &format!("sub-other-{i}"),
                &format!("c{i}.example.test"),
            )
        })
        .collect();
    let hk_prob = mk_node("hk-ip3-prob", "HK-iP3", "sub-home", "hk3.example.test");
    let deg_peer = mk_node("degraded-peer", "半残节点", "sub-deg", "deg.example.test");
    let instab_peer = mk_node("instab-tier1", "失稳节点", "sub-instab", "instab.example.test");

    let mut nodes = vec![active.clone(), tw06, tw07];
    nodes.extend(cross_nodes);
    nodes.push(hk_prob);
    nodes.push(deg_peer);
    nodes.push(instab_peer);

    let mut snaps: HashMap<String, ProbeSnapshot> = HashMap::new();
    snaps.insert("tw-05".into(), mk_snap("tw-05", 18.0, 80.0, 0));
    snaps.insert("tw-06".into(), mk_snap("tw-06", 18.0, 80.0, 0));
    snaps.insert("tw-07".into(), mk_snap("tw-07", 17.0, 75.0, 0));
    for i in 1..=6 {
        let id = format!("cross-{i}");
        snaps.insert(id.clone(), mk_snap(&id, 13.0 - (i as f64) * 0.2, 60.0, 0));
    }
    snaps.insert("hk-ip3-prob".into(), mk_snap("hk-ip3-prob", 16.0, 70.0, 0));
    snaps.insert("degraded-peer".into(), mk_snap("degraded-peer", 15.0, 65.0, 0));
    snaps.insert("instab-tier1".into(), mk_snap("instab-tier1", 16.5, 70.0, 2));

    let mut scores: HashMap<String, f64> = HashMap::new();
    scores.insert("tw-06".into(), 613.2);
    scores.insert("tw-07".into(), 590.0);
    scores.insert("cross-1".into(), 450.0);
    scores.insert("cross-2".into(), 440.0);
    scores.insert("cross-3".into(), 430.0);
    scores.insert("cross-4".into(), 420.0);
    scores.insert("cross-5".into(), 410.0);
    scores.insert("cross-6".into(), 400.0);
    scores.insert("hk-ip3-prob".into(), 563.3);
    scores.insert("degraded-peer".into(), 520.0);
    scores.insert("instab-tier1".into(), 580.0);

    // Put `hk-ip3-prob` into probation (1 Failed -> 2 consecutive FullHealthy) and `degraded-peer`
    // into runtime Degraded.
    let t0 = Instant::now();
    let mut pool = NodeHealthPool::new();
    pool.record_probe_result("hk-ip3-prob", RuntimeDualHealth::Failed, None, t0);
    pool.record_probe_result(
        "hk-ip3-prob",
        RuntimeDualHealth::FullHealthy,
        Some(160.0),
        t0 + Duration::from_secs(65),
    );
    pool.record_probe_result(
        "hk-ip3-prob",
        RuntimeDualHealth::FullHealthy,
        Some(155.0),
        t0 + Duration::from_secs(130),
    );
    let now = t0 + Duration::from_secs(135);
    assert_eq!(pool.get("hk-ip3-prob").unwrap().probation_remaining, 1);
    assert!(!pool.is_in_cooldown("hk-ip3-prob", now));
    pool.record_probe_result("degraded-peer", RuntimeDualHealth::Degraded, Some(140.0), now);

    let mut topology = CompiledRoutingTopology::default();
    for n in &nodes {
        topology.node_names.insert(n.id.clone(), n.name.clone());
        topology
            .bindings
            .insert(n.id.clone(), CompiledDialerBinding::GlobalPreAccel);
    }

    // Upstream strategy_rank order: descending score.
    let ranked_bucketed = vec![
        ("tw-06".to_string(), 0u8),
        ("tw-07".to_string(), 0u8),
        ("hk-ip3-prob".to_string(), 0u8),
        ("degraded-peer".to_string(), 0u8),
        ("cross-1".to_string(), 0u8),
        ("cross-2".to_string(), 0u8),
        ("cross-3".to_string(), 0u8),
        ("cross-4".to_string(), 0u8),
        ("cross-5".to_string(), 0u8),
        ("cross-6".to_string(), 0u8),
        ("instab-tier1".to_string(), 0u8),
    ];
    let trigger = WatchdogFailoverTrigger::SilentDropStorm {
        dropped_count: 6,
        prev_established: 8,
        distinct_procs: 3,
        strikes_in_window: 2,
    };

    // 1. Shortlist cap = 6: first 4 diversification seats preserved, tail 2 seats anchor top-score
    //    full-strength `tw-06` (613.2) and `tw-07` (590.0) so they are NEVER truncated out!
    let top6 = prioritize_with_topology_and_pool_and_scores(
        ranked_bucketed.clone(),
        &active,
        &nodes,
        &snaps,
        &[],
        trigger,
        true,
        6,
        &topology,
        &[],
        Some(&pool),
        now,
        Some(&scores),
    );
    assert_eq!(top6.len(), 6);
    assert_eq!(
        top6,
        vec!["cross-1", "cross-2", "cross-3", "cross-4", "tw-06", "tw-07"]
    );

    // 2. Full ordering verifies soft-observation (`probation` & `Degraded`) strictly follow all
    //    healthy full-strength nodes (including same-host `tw-06`/`tw-07`) yet remain ahead of
    //    `instability_tier == 1`.
    let full = prioritize_with_topology_and_pool_and_scores(
        ranked_bucketed.clone(),
        &active,
        &nodes,
        &snaps,
        &[],
        trigger,
        true,
        12,
        &topology,
        &[],
        Some(&pool),
        now,
        Some(&scores),
    );
    let pos = |id: &str| full.iter().position(|x| x == id).unwrap();
    assert!(pos("tw-06") < pos("hk-ip3-prob"));
    assert!(pos("tw-07") < pos("hk-ip3-prob"));
    assert!(pos("tw-07") < pos("degraded-peer"));
    assert!(pos("hk-ip3-prob") < pos("instab-tier1"));
    assert!(pos("degraded-peer") < pos("instab-tier1"));

    // 3. Single-evicted anchor when Top-2 is already occupying tail seat #5 (index 5):
    //    replacing tail seat MUST NOT evict the already-present Top-2 anchor!
    let mut scores_single_evict = scores.clone();
    scores_single_evict.insert("cross-6".into(), 605.0); // already at index 5 in sorted order
    let top6_single = prioritize_with_topology_and_pool_and_scores(
        ranked_bucketed.clone(),
        &active,
        &nodes,
        &snaps,
        &[],
        trigger,
        true,
        6,
        &topology,
        &[],
        Some(&pool),
        now,
        Some(&scores_single_evict),
    );
    assert_eq!(top6_single.len(), 6);
    assert!(top6_single.contains(&"tw-06".to_string()));
    assert!(top6_single.contains(&"cross-6".to_string()));
    assert_eq!(
        top6_single.iter().collect::<HashSet<_>>().len(),
        6,
        "anchored shortlist must never contain duplicates"
    );

    // 4. Trace attribution explains probation & Degraded soft-observation demotion accurately.
    let group = MultiGroup {
        id: "grp-1629".into(),
        name: "台湾多选组".into(),
        mode: MultiGroupMode::StickyBest,
        member_node_ids: nodes.iter().map(|n| n.id.clone()).collect(),
        active_node_id: Some("tw-05".into()),
        ..Default::default()
    };
    let effective_ids: HashSet<String> = nodes.iter().map(|n| n.id.clone()).collect();
    let ranked_map: HashMap<String, u8> = ranked_bucketed.into_iter().collect();
    let shortlisted_all: HashSet<String> = full.iter().cloned().collect();
    let trace_ctx = WatchdogTraceContext {
        trigger,
        preaccel_active: true,
        enabled_relays: &[],
        topology: &topology,
        groups: &[group.clone()],
        effective_node_ids: &effective_ids,
        ranked_buckets: &ranked_map,
        shortlisted_candidate_ids: &shortlisted_all,
        recent_failover_departures: None,
    };
    let traces = build_watchdog_candidate_traces_with_context(
        &group,
        &nodes,
        &snaps,
        &pool,
        now,
        "tw-05",
        &HashSet::new(),
        &[(("tw-06".into(), "台湾 06".into()), DualProbeHealth::FullHealthy(112))],
        None,
        Some("tw-06"),
        Some(&trace_ctx),
    );
    let prob_trace = traces.iter().find(|t| t.node_id == "hk-ip3-prob").unwrap();
    assert!(
        prob_trace.reason.contains("恢复观察期"),
        "probation node trace should cite 恢复观察期, got: {}",
        prob_trace.reason
    );
    let deg_trace = traces.iter().find(|t| t.node_id == "degraded-peer").unwrap();
    assert!(
        deg_trace.reason.contains("半残降权"),
        "degraded node trace should cite 半残降权, got: {}",
        deg_trace.reason
    );
}

#[test]
fn incident_1812_storm_diversify_gates_low_score_and_unstable_chains_while_preserving_escape_fallback() {
    use catcloud_core::core_adapter::config_compiler::{
        CompiledDialerBinding, CompiledRoutingTopology,
    };
    use catcloud_core::models::ChainDialerTarget;
    use super::policy::prioritize_with_topology_and_pool_and_scores;

    let mk_direct = |id: &str, name: &str, sub: &str, host: &str| ProxyNode {
        id: id.to_string(),
        name: name.to_string(),
        sub_id: sub.to_string(),
        protocol: "trojan".to_string(),
        server: host.to_string(),
        port: 443,
        enabled: true,
        multiplier: 1.0,
        preaccel_eligible: true,
        ..Default::default()
    };
    let mk_chain = |id: &str, name: &str, sub: &str, host: &str, front_id: &str| ProxyNode {
        id: id.to_string(),
        name: name.to_string(),
        sub_id: sub.to_string(),
        protocol: "socks5".to_string(),
        server: host.to_string(),
        port: 1080,
        enabled: true,
        multiplier: 1.0,
        preaccel_eligible: false,
        chain_dialer: Some(ChainDialerTarget::Node {
            node_id: front_id.to_string(),
        }),
        ..Default::default()
    };
    let mk_snap = |id: &str, up: Option<f64>, down: Option<f64>, upload_ok: Option<bool>, instab: u32| {
        let mut s = ProbeSnapshot {
            node_id: id.to_string(),
            ok: true,
            latency_ms: Some(100.0),
            google_clean: Some(true),
            up_mbps: up,
            down_mbps: down,
            recent_instability_count: instab,
            ..Default::default()
        };
        if let Some(ok) = upload_ok {
            s.per_probe_ok.insert("builtin_upload".to_string(), ok);
        }
        s
    };

    let active = mk_direct("tw-05", "台湾 05", "sub-ys", "2xp.example.test");
    let tw06 = mk_direct("tw-06", "台湾 06", "sub-ys", "2xp.example.test");
    let tw_diff_host = mk_direct("tw-diff-host", "台湾 异主机", "sub-ys", "alt-tw.example.test");
    let front_ok = mk_direct("front-ok", "前置-独立", "sub-front-ok", "front-ok.example.test");

    let home_fast = mk_chain("home-fast", "台湾真家宽", "sub-home-ok", "home-ok.example.test", "front-ok");
    let hk_ip4_low = mk_chain("hk-ip4-low", "HK-iP4", "sub-home-a", "hk4.example.test", "front-ok");
    let hk_ip3_low = mk_chain("hk-ip3-low", "HK-iP3", "sub-home-b", "hk3.example.test", "front-ok");
    let chain_slow_up = mk_chain("chain-slow-up", "慢传链式", "sub-home-c", "slow.example.test", "front-ok");
    let chain_untested = mk_chain("chain-untested", "未测链式", "sub-home-d", "untested.example.test", "front-ok");
    let chain_recent_instab = mk_chain(
        "chain-recent-instab",
        "单次失稳链式",
        "sub-home-e",
        "instab-c.example.test",
        "front-ok",
    );
    let chain_4h_storm = mk_chain(
        "chain-4h-storm",
        "3h风暴链式",
        "sub-home-f",
        "storm4h.example.test",
        "front-ok",
    );
    let nonchain_low = mk_direct("nonchain-low", "低分跨订阅", "sub-cheap", "cheap.example.test");

    let nodes = vec![
        active.clone(),
        tw06,
        tw_diff_host,
        front_ok,
        home_fast,
        hk_ip4_low,
        hk_ip3_low,
        chain_slow_up,
        chain_untested,
        chain_recent_instab,
        chain_4h_storm,
        nonchain_low,
    ];

    let mut snaps = HashMap::new();
    snaps.insert("tw-05".into(), mk_snap("tw-05", Some(30.0), Some(120.0), Some(true), 0));
    snaps.insert("tw-06".into(), mk_snap("tw-06", Some(30.0), Some(120.0), Some(true), 0));
    snaps.insert(
        "tw-diff-host".into(),
        mk_snap("tw-diff-host", Some(30.0), Some(120.0), Some(true), 0),
    );
    snaps.insert("home-fast".into(), mk_snap("home-fast", Some(25.0), Some(100.0), Some(true), 0));
    snaps.insert("hk-ip4-low".into(), mk_snap("hk-ip4-low", Some(15.0), Some(50.0), Some(true), 0));
    snaps.insert("hk-ip3-low".into(), mk_snap("hk-ip3-low", Some(12.0), Some(40.0), Some(true), 0));
    snaps.insert("chain-slow-up".into(), mk_snap("chain-slow-up", Some(8.5), Some(60.0), Some(true), 0));
    snaps.insert("chain-untested".into(), mk_snap("chain-untested", None, None, None, 0));
    snaps.insert(
        "chain-recent-instab".into(),
        mk_snap("chain-recent-instab", Some(26.0), Some(90.0), Some(true), 1),
    );
    snaps.insert(
        "chain-4h-storm".into(),
        mk_snap("chain-4h-storm", Some(26.0), Some(90.0), Some(true), 0),
    );
    snaps.insert("nonchain-low".into(), mk_snap("nonchain-low", Some(12.0), Some(40.0), Some(true), 0));

    let mut scores = HashMap::new();
    scores.insert("tw-06".into(), 1029.1);
    scores.insert("tw-diff-host".into(), 960.0);
    scores.insert("home-fast".into(), 850.0); // 88.5% >= 70% of 960
    scores.insert("hk-ip4-low".into(), 601.2); // 62.6% < 70% of 960
    scores.insert("hk-ip3-low".into(), 463.0); // 48.2% < 70% of 960
    scores.insert("chain-slow-up".into(), 880.0); // up=8.5 < 10.0
    scores.insert("chain-untested".into(), 870.0); // untested upload with tested non-chain peer
    scores.insert("chain-recent-instab".into(), 900.0); // recent_instability_count=1
    scores.insert("chain-4h-storm".into(), 890.0); // 3h in-memory storm within 4h window
    scores.insert("nonchain-low".into(), 500.0); // 52.1% < 55% of 960

    let t0 = Instant::now();
    let mut pool = NodeHealthPool::new();
    pool.record_session_storm_failure("chain-4h-storm", t0);
    // 3 hours later: 15m storm cooldown & 2h runtime_instability_tier expired, probe reset cleared
    // penalty/last_health, yet 4h sliding storm count is still 1 -> must NOT jump ahead on storm diversify!
    let now = t0 + Duration::from_secs(3 * 60 * 60);
    pool.reset_node_at("chain-4h-storm", now);
    assert_eq!(pool.runtime_instability_tier("chain-4h-storm", now), 0);
    assert!(!pool.is_in_cooldown("chain-4h-storm", now));

    let mut topology = CompiledRoutingTopology::default();
    for n in &nodes {
        topology.node_names.insert(n.id.clone(), n.name.clone());
        let binding = if n.chain_dialer.is_some() {
            CompiledDialerBinding::ChainNode {
                node_id: "front-ok".to_string(),
                proxy_name: "前置-独立".to_string(),
            }
        } else {
            CompiledDialerBinding::GlobalPreAccel
        };
        topology.bindings.insert(n.id.clone(), binding);
    }

    let ranked_bucketed = vec![
        ("tw-06".to_string(), 0u8),
        ("tw-diff-host".to_string(), 0u8),
        ("chain-recent-instab".to_string(), 0u8),
        ("chain-4h-storm".to_string(), 0u8),
        ("chain-slow-up".to_string(), 0u8),
        ("chain-untested".to_string(), 0u8),
        ("home-fast".to_string(), 0u8),
        ("hk-ip4-low".to_string(), 0u8),
        ("nonchain-low".to_string(), 0u8),
        ("hk-ip3-low".to_string(), 0u8),
    ];
    let storm = WatchdogFailoverTrigger::RepeatedSessionStorm {
        burst_count: 10,
        window_secs: 10,
        strikes_in_window: 2,
    };

    // 1. Full ordering:
    //    - same-sub different-host direct `tw-diff-host` wins first (tier 0, non-chain)
    //    - independent healthy chain `home-fast` follows (tier 0, chained fallback)
    //    - healthy verified-independent soft-demoted peers (`chain-slow-up`, `hk-ip4-low`,
    //      `nonchain-low`, `hk-ip3-low`) rank strictly AHEAD of confirmed same-fault-domain
    //      `tw-06` (tier 2 vs tier 4) so fault escape never prefers the failing physical host
    //    - genuinely unstable peers (`chain-recent-instab`, `chain-4h-storm`) stay strictly BEHIND
    //      `tw-06` (tier 6 vs tier 4) and are preserved for escape fallback.
    let full = prioritize_with_topology_and_pool_and_scores(
        ranked_bucketed.clone(),
        &active,
        &nodes,
        &snaps,
        &[],
        storm,
        true,
        12,
        &topology,
        &[],
        Some(&pool),
        now,
        Some(&scores),
    );
    let pos = |id: &str| full.iter().position(|x| x == id).unwrap();
    assert_eq!(full[0], "tw-diff-host");
    assert_eq!(full[1], "home-fast");
    for soft_independent in ["chain-slow-up", "hk-ip4-low", "nonchain-low", "hk-ip3-low"] {
        assert!(
            pos("home-fast") < pos(soft_independent) && pos(soft_independent) < pos("tw-06"),
            "healthy soft-demoted independent {soft_independent} must rank after home-fast and before same-host tw-06, full={full:?}"
        );
    }
    for hard_unstable in ["chain-recent-instab", "chain-4h-storm"] {
        assert!(
            pos("tw-06") < pos(hard_unstable),
            "unstable {hard_unstable} must stay behind full-strength tw-06, full={full:?}"
        );
    }
    assert!(
        full.contains(&"chain-untested".to_string()),
        "untested chain must remain preserved in fallback tail, full={full:?}"
    );

    // 2. When the entire same-host cluster (and `home-fast`) is unavailable, demoted chains remain
    //    available as last-resort escape candidates (NEVER deleted).
    let escape_only = prioritize_with_topology_and_pool_and_scores(
        vec![
            ("hk-ip4-low".to_string(), 0u8),
            ("hk-ip3-low".to_string(), 0u8),
        ],
        &active,
        &nodes,
        &snaps,
        &[],
        storm,
        true,
        6,
        &topology,
        &[],
        Some(&pool),
        now,
        Some(&scores),
    );
    assert_eq!(escape_only, vec!["hk-ip4-low", "hk-ip3-low"]);

    // 3. Trace attribution explains chain score / chain throughput / recent-instability / cross-sub
    //    score demotions when non-same-host `tw-diff-host` provides the healthy benchmark and wins.
    let group_members: Vec<String> = vec![
        "tw-05",
        "tw-diff-host",
        "tw-06",
        "hk-ip4-low",
        "chain-slow-up",
        "chain-recent-instab",
        "nonchain-low",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let group = MultiGroup {
        id: "grp-1812".into(),
        name: "台湾多选组".into(),
        mode: MultiGroupMode::StickyBest,
        member_node_ids: group_members.clone(),
        active_node_id: Some("tw-05".into()),
        ..Default::default()
    };
    let effective_ids: HashSet<String> = group_members.iter().cloned().collect();
    let ranked_map: HashMap<String, u8> =
        group_members.iter().map(|id| (id.clone(), 0u8)).collect();
    let shortlisted_ids: HashSet<String> = group_members.iter().cloned().collect();
    let trace_ctx = WatchdogTraceContext {
        trigger: storm,
        preaccel_active: true,
        enabled_relays: &[],
        topology: &topology,
        groups: &[group.clone()],
        effective_node_ids: &effective_ids,
        ranked_buckets: &ranked_map,
        shortlisted_candidate_ids: &shortlisted_ids,
        recent_failover_departures: None,
    };
    let traces = build_watchdog_candidate_traces_with_context(
        &group,
        &nodes,
        &snaps,
        &pool,
        now,
        "tw-05",
        &HashSet::new(),
        &[(("tw-diff-host".into(), "台湾 异主机".into()), DualProbeHealth::FullHealthy(105))],
        None,
        Some("tw-diff-host"),
        Some(&trace_ctx),
    );
    let reason_of = |id: &str| traces.iter().find(|t| t.node_id == id).unwrap().reason.clone();
    assert!(
        reason_of("hk-ip4-low").contains("链式节点综合分显著低于同安全层最高分"),
        "expected chain low-score reason, got: {}",
        reason_of("hk-ip4-low")
    );
    assert!(
        reason_of("chain-slow-up").contains("链式节点未满足高吞吐上传/下载实测门槛"),
        "expected chain throughput reason, got: {}",
        reason_of("chain-slow-up")
    );
    assert!(
        reason_of("chain-recent-instab").contains("近期存在失稳/断流"),
        "expected recent instability reason, got: {}",
        reason_of("chain-recent-instab")
    );
    assert!(
        reason_of("nonchain-low").contains("非同主机备选综合分显著低于同安全层最高分"),
        "expected non-same-host low-score reason, got: {}",
        reason_of("nonchain-low")
    );
}

#[test]
fn pseudo_cross_sub_chain_penalized_via_first_route_entry() {
    use catcloud_core::core_adapter::config_compiler::{
        CompiledDialerBinding, CompiledRoutingTopology,
    };
    use catcloud_core::models::ChainDialerTarget;
    use super::policy::prioritize_with_topology_and_pool_and_scores;

    let mk_node = |id: &str, sub: &str, host: &str, dialer: Option<ChainDialerTarget>| ProxyNode {
        id: id.to_string(),
        name: id.to_string(),
        sub_id: sub.to_string(),
        protocol: "trojan".to_string(),
        server: host.to_string(),
        port: 443,
        enabled: true,
        multiplier: 1.0,
        preaccel_eligible: dialer.is_none(),
        chain_dialer: dialer,
        ..Default::default()
    };
    let mk_fast_snap = |id: &str| {
        let mut s = ProbeSnapshot {
            node_id: id.to_string(),
            ok: true,
            latency_ms: Some(90.0),
            google_clean: Some(true),
            up_mbps: Some(25.0),
            down_mbps: Some(100.0),
            ..Default::default()
        };
        s.per_probe_ok.insert("builtin_upload".to_string(), true);
        s
    };

    let active = mk_node("active-tw05", "sub-ys", "2XP.Example.Test", None);
    let front_same_host = mk_node("front-same-host", "sub-other", "  2xp.example.test  ", None);
    let front_same_sub = mk_node("front-same-sub", "sub-ys", "alt-host.example.test", None);
    let front_truly_diff = mk_node("front-truly-diff", "sub-diff", "diff-host.example.test", None);

    // All three landing chains look cross-sub & cross-host on their own fields, yet traverse
    // different real front entries.
    let chain_same_host = mk_node(
        "chain-same-host",
        "sub-home-1",
        "home1.example.test",
        Some(ChainDialerTarget::Node {
            node_id: "front-same-host".to_string(),
        }),
    );
    let chain_same_sub = mk_node(
        "chain-same-sub",
        "sub-home-2",
        "home2.example.test",
        Some(ChainDialerTarget::Group {
            group_id: "grp-front-sub".to_string(),
        }),
    );
    let chain_truly_diff = mk_node(
        "chain-truly-diff",
        "sub-home-3",
        "home3.example.test",
        Some(ChainDialerTarget::Node {
            node_id: "front-truly-diff".to_string(),
        }),
    );

    let front_group = MultiGroup {
        id: "grp-front-sub".into(),
        name: "前置分组".into(),
        member_node_ids: vec!["front-same-sub".into()],
        active_node_id: Some("front-same-sub".into()),
        ..Default::default()
    };

    let nodes = vec![
        active.clone(),
        front_same_host,
        front_same_sub,
        front_truly_diff,
        chain_same_host.clone(),
        chain_same_sub,
        chain_truly_diff,
    ];
    let mut snaps = HashMap::new();
    let mut scores = HashMap::new();
    for id in [
        "active-tw05",
        "front-same-host",
        "chain-same-host",
        "chain-same-sub",
        "chain-truly-diff",
    ] {
        snaps.insert(id.to_string(), mk_fast_snap(id));
        scores.insert(id.to_string(), 900.0);
    }

    let mut topology = CompiledRoutingTopology::default();
    for n in &nodes {
        topology.node_names.insert(n.id.clone(), n.name.clone());
    }
    topology
        .bindings
        .insert("active-tw05".into(), CompiledDialerBinding::GlobalPreAccel);
    topology.bindings.insert(
        "front-same-host".into(),
        CompiledDialerBinding::GlobalPreAccel,
    );
    topology.bindings.insert(
        "front-same-sub".into(),
        CompiledDialerBinding::GlobalPreAccel,
    );
    topology.bindings.insert(
        "front-truly-diff".into(),
        CompiledDialerBinding::GlobalPreAccel,
    );
    topology.bindings.insert(
        "chain-same-host".into(),
        CompiledDialerBinding::ChainNode {
            node_id: "front-same-host".into(),
            proxy_name: "front-same-host".into(),
        },
    );
    topology.bindings.insert(
        "chain-same-sub".into(),
        CompiledDialerBinding::ChainGroup {
            group_id: "grp-front-sub".into(),
            group_name: "前置分组".into(),
            is_select_group: true,
        },
    );
    topology.bindings.insert(
        "chain-truly-diff".into(),
        CompiledDialerBinding::ChainNode {
            node_id: "front-truly-diff".into(),
            proxy_name: "front-truly-diff".into(),
        },
    );
    topology
        .group_members
        .insert("grp-front-sub".into(), vec!["front-same-sub".into()]);

    let storm = WatchdogFailoverTrigger::RepeatedSessionStorm {
        burst_count: 8,
        window_secs: 10,
        strikes_in_window: 2,
    };
    let ordered = prioritize_with_topology_and_pool_and_scores(
        vec![
            ("chain-same-host".into(), 0u8),
            ("chain-same-sub".into(), 0u8),
            ("chain-truly-diff".into(), 0u8),
        ],
        &active,
        &nodes,
        &snaps,
        &[],
        storm,
        true,
        6,
        &topology,
        std::slice::from_ref(&front_group),
        None,
        Instant::now(),
        Some(&scores),
    );
    assert_eq!(
        ordered,
        vec!["chain-truly-diff", "chain-same-sub", "chain-same-host"]
    );

    // Reverse direction: when the failing active node itself is a chain (`chain-same-host`), a
    // direct node on the same entry host (`active-tw05`) is also detected as same-host via
    // `active_entry` and ranks behind `chain-truly-diff`.
    let reverse = prioritize_with_topology_and_pool_and_scores(
        vec![
            ("active-tw05".into(), 0u8),
            ("chain-truly-diff".into(), 0u8),
        ],
        &chain_same_host,
        &nodes,
        &snaps,
        &[],
        storm,
        true,
        6,
        &topology,
        std::slice::from_ref(&front_group),
        None,
        Instant::now(),
        Some(&scores),
    );
    assert_eq!(reverse, vec!["chain-truly-diff", "active-tw05"]);

    // Empty `sub_id` on manual custom nodes must NOT be falsely treated as `same_sub`.
    let manual_active = mk_node("m-act", "", "m1.example.test", None);
    let manual_peer = mk_node("m-peer", "", "m2.example.test", None);
    let sub_peer = mk_node("s-peer", "sub-real", "m3.example.test", None);
    let manual_nodes = vec![manual_active.clone(), manual_peer, sub_peer];
    let mut manual_snaps = HashMap::new();
    manual_snaps.insert("m-peer".into(), mk_fast_snap("m-peer"));
    manual_snaps.insert("s-peer".into(), mk_fast_snap("s-peer"));
    let manual_ordered = prioritize_with_topology_and_pool_and_scores(
        vec![("m-peer".into(), 0u8), ("s-peer".into(), 0u8)],
        &manual_active,
        &manual_nodes,
        &manual_snaps,
        &[],
        storm,
        false,
        6,
        &CompiledRoutingTopology::default(),
        &[],
        None,
        Instant::now(),
        None,
    );
    // Both have `same_sub == false && same_host == false` (penalty 0), preserving upstream order.
    assert_eq!(manual_ordered, vec!["m-peer", "s-peer"]);
}

#[test]
fn scoreless_synthetic_prioritization_remains_backward_compatible() {
    use catcloud_core::core_adapter::config_compiler::{
        CompiledDialerBinding, CompiledRoutingTopology,
    };
    use catcloud_core::models::ChainDialerTarget;
    use super::policy::{
        prioritize_with_topology_and_pool, prioritize_with_topology_and_pool_and_scores,
    };

    let mk_node = |id: &str, sub: &str, host: &str, chain: bool| ProxyNode {
        id: id.to_string(),
        name: id.to_string(),
        sub_id: sub.to_string(),
        protocol: "trojan".to_string(),
        server: host.to_string(),
        port: 443,
        enabled: true,
        multiplier: 1.0,
        preaccel_eligible: !chain,
        chain_dialer: chain.then(|| ChainDialerTarget::Node {
            node_id: "front-x".to_string(),
        }),
        ..Default::default()
    };

    let active = mk_node("active", "sub-a", "a.example.test", false);
    let front_x = mk_node("front-x", "sub-fx", "fx.example.test", false);
    let mut nodes = vec![
        active.clone(),
        front_x,
        mk_node("top-same-1", "sub-a", "a.example.test", false),
        mk_node("top-same-2", "sub-a", "a.example.test", false),
        mk_node("untested-chain", "sub-chain", "ch.example.test", true),
    ];
    for i in 1..=6 {
        nodes.push(mk_node(
            &format!("cross-{i}"),
            &format!("sub-x-{i}"),
            &format!("x{i}.example.test"),
            false,
        ));
    }

    // Synthetic snaps with NO `builtin_upload` tested anywhere and NO `score_map`:
    // - `untested-chain` is NOT falsely blocked (no tested healthy non-chain in stratum, no score_map)
    // - Top-2 anchor falls back to upstream `strategy_rank` order (`top-same-1`, `top-same-2`).
    let mut snaps = HashMap::new();
    for n in &nodes {
        snaps.insert(
            n.id.clone(),
            ProbeSnapshot {
                node_id: n.id.clone(),
                ok: true,
                google_clean: Some(true),
                ..Default::default()
            },
        );
    }

    let mut topology = CompiledRoutingTopology::default();
    for n in &nodes {
        topology.node_names.insert(n.id.clone(), n.name.clone());
        let b = if n.chain_dialer.is_some() {
            CompiledDialerBinding::ChainNode {
                node_id: "front-x".into(),
                proxy_name: "front-x".into(),
            }
        } else {
            CompiledDialerBinding::GlobalPreAccel
        };
        topology.bindings.insert(n.id.clone(), b);
    }

    let ranked = vec![
        ("top-same-1".to_string(), 0u8),
        ("top-same-2".to_string(), 0u8),
        ("untested-chain".to_string(), 0u8),
        ("cross-1".to_string(), 0u8),
        ("cross-2".to_string(), 0u8),
        ("cross-3".to_string(), 0u8),
        ("cross-4".to_string(), 0u8),
        ("cross-5".to_string(), 0u8),
        ("cross-6".to_string(), 0u8),
    ];
    let storm = WatchdogFailoverTrigger::RepeatedSessionStorm {
        burst_count: 8,
        window_secs: 10,
        strikes_in_window: 2,
    };

    let ordered_none = prioritize_with_topology_and_pool(
        ranked.clone(),
        &active,
        &nodes,
        &snaps,
        &[],
        storm,
        true,
        6,
        &topology,
        &[],
        None,
        Instant::now(),
    );
    assert_eq!(ordered_none.len(), 6);
    // Without score_map, top-score anchoring must NOT use `orig_idx` to pull same-host entries
    // back ahead of diversified cross-subscription direct standbys (`cross-1..=6`), and chained
    // fallback (`untested-chain`) sits strictly after independent healthy direct peers.
    assert_eq!(
        ordered_none,
        vec![
            "cross-1",
            "cross-2",
            "cross-3",
            "cross-4",
            "cross-5",
            "cross-6",
        ]
    );
    // With full capacity, `untested-chain` is still NOT falsely demoted behind same-host peers.
    let ordered_none_full = prioritize_with_topology_and_pool(
        ranked.clone(),
        &active,
        &nodes,
        &snaps,
        &[],
        storm,
        true,
        9,
        &topology,
        &[],
        None,
        Instant::now(),
    );
    assert_eq!(
        ordered_none_full,
        vec![
            "cross-1",
            "cross-2",
            "cross-3",
            "cross-4",
            "cross-5",
            "cross-6",
            "untested-chain",
            "top-same-1",
            "top-same-2",
        ]
    );

    // Negative-only finite score map (e.g. latency-only formula scores) must NOT falsely trigger
    // positive-ratio demotion, while strictly higher-scored non-chained same-stratum entries
    // (`top-same-1/2` at -5/-8 vs tail `cross-5/6` at -26/-29) claim the 2 trailing top-score
    // anchors and chained `untested-chain` is skipped by the Top-2 anchor filter when direct
    // peers lead the shortlist.
    let neg_scores: HashMap<String, f64> = ranked
        .iter()
        .enumerate()
        .map(|(i, (id, _))| (id.clone(), -5.0 - (i as f64) * 3.0))
        .collect();
    let ordered_neg = prioritize_with_topology_and_pool_and_scores(
        ranked,
        &active,
        &nodes,
        &snaps,
        &[],
        storm,
        true,
        6,
        &topology,
        &[],
        None,
        Instant::now(),
        Some(&neg_scores),
    );
    assert_eq!(
        ordered_neg,
        vec![
            "cross-1",
            "cross-2",
            "cross-3",
            "cross-4",
            "top-same-1",
            "top-same-2",
        ]
    );
}

#[test]
fn nan_score_candidate_is_fail_closed_and_latency_fallback_demotes_4000ms_outlier() {
    use catcloud_core::core_adapter::config_compiler::{
        CompiledDialerBinding, CompiledRoutingTopology,
    };
    use super::policy::prioritize_with_topology_and_pool_and_scores;

    let mk_node = |id: &str, sub: &str, host: &str| ProxyNode {
        id: id.to_string(),
        name: id.to_string(),
        sub_id: sub.to_string(),
        server: host.to_string(),
        port: 443,
        protocol: "vless".to_string(),
        enabled: true,
        ..Default::default()
    };
    let mk_snap = |id: &str, latency_ms: f64, up: Option<f64>| {
        let mut s = ProbeSnapshot {
            node_id: id.to_string(),
            ok: true,
            latency_ms: Some(latency_ms),
            up_mbps: up,
            down_mbps: up.map(|u| u * 2.0),
            ..Default::default()
        };
        if up.is_some() {
            s.per_probe_ok.insert("builtin_upload".into(), true);
        }
        s
    };

    let active = mk_node("active", "sub-a", "entry-a.example.com");
    let same_sub_fast = mk_node("same-sub-fast", "sub-a", "entry-a2.example.com");
    let cross_nan = mk_node("cross-nan", "sub-b", "entry-b.example.com");
    let cross_slow = mk_node("cross-4000ms", "sub-c", "entry-c.example.com");
    let nodes = vec![
        active.clone(),
        same_sub_fast.clone(),
        cross_nan.clone(),
        cross_slow.clone(),
    ];
    let mut topology = CompiledRoutingTopology::default();
    for n in &nodes {
        topology.node_names.insert(n.id.clone(), n.name.clone());
        topology
            .bindings
            .insert(n.id.clone(), CompiledDialerBinding::GlobalPreAccel);
    }

    let storm = WatchdogFailoverTrigger::RepeatedSessionStorm {
        burst_count: 8,
        window_secs: 10,
        strikes_in_window: 2,
    };

    // Part 1: Positive scores present, `cross-nan` omitted from score_map (simulating NaN filter)
    // must fail-closed instead of jumping ahead of healthy `same-sub-fast`.
    let mut snaps_pos = HashMap::new();
    snaps_pos.insert("same-sub-fast".into(), mk_snap("same-sub-fast", 40.0, Some(25.0)));
    snaps_pos.insert("cross-nan".into(), mk_snap("cross-nan", 45.0, Some(20.0)));
    let mut scores_pos = HashMap::new();
    scores_pos.insert("same-sub-fast".to_string(), 500.0);
    // `cross-nan` intentionally absent to mirror `runner.rs` filtering out non-finite scores.
    let res_nan = prioritize_with_topology_and_pool_and_scores(
        vec![("cross-nan".into(), 0), ("same-sub-fast".into(), 0)],
        &active,
        &nodes,
        &snaps_pos,
        &[],
        storm,
        true,
        6,
        &topology,
        &[],
        None,
        Instant::now(),
        Some(&scores_pos),
    );
    assert_eq!(res_nan[0], "same-sub-fast");

    // Part 2: Latency-only all-negative scores -> 4000ms cross-sub outlier must be demoted behind
    // 35ms same-sub healthy standby via latency ratio fallback.
    let mut snaps_lat = HashMap::new();
    snaps_lat.insert("same-sub-fast".into(), mk_snap("same-sub-fast", 35.0, None));
    snaps_lat.insert("cross-4000ms".into(), mk_snap("cross-4000ms", 4000.0, None));
    let mut scores_neg = HashMap::new();
    scores_neg.insert("same-sub-fast".to_string(), -3.1);
    scores_neg.insert("cross-4000ms".to_string(), -395.0);
    let res_lat = prioritize_with_topology_and_pool_and_scores(
        vec![("cross-4000ms".into(), 0), ("same-sub-fast".into(), 0)],
        &active,
        &nodes,
        &snaps_lat,
        &[],
        storm,
        true,
        6,
        &topology,
        &[],
        None,
        Instant::now(),
        Some(&scores_neg),
    );
    assert_eq!(res_lat[0], "same-sub-fast");
}

#[test]
fn independent_fault_domain_floor_seat_rescues_demoted_chain_when_same_host_fills_top6() {
    use catcloud_core::core_adapter::config_compiler::{
        CompiledDialerBinding, CompiledRoutingTopology,
    };
    use catcloud_core::models::ChainDialerTarget;
    use super::policy::prioritize_with_topology_and_pool_and_scores;

    let mk_direct = |id: &str, sub: &str, host: &str| ProxyNode {
        id: id.to_string(),
        name: id.to_string(),
        sub_id: sub.to_string(),
        protocol: "trojan".to_string(),
        server: host.to_string(),
        port: 443,
        enabled: true,
        multiplier: 1.0,
        preaccel_eligible: true,
        ..Default::default()
    };
    let mk_chain = |id: &str, sub: &str, host: &str, front_id: &str| ProxyNode {
        id: id.to_string(),
        name: id.to_string(),
        sub_id: sub.to_string(),
        protocol: "socks5".to_string(),
        server: host.to_string(),
        port: 1080,
        enabled: true,
        multiplier: 1.0,
        preaccel_eligible: false,
        chain_dialer: Some(ChainDialerTarget::Node {
            node_id: front_id.to_string(),
        }),
        ..Default::default()
    };
    let mk_snap = |id: &str, up: Option<f64>, down: Option<f64>, upload_ok: Option<bool>| {
        let mut s = ProbeSnapshot {
            node_id: id.to_string(),
            ok: true,
            latency_ms: Some(95.0),
            google_clean: Some(true),
            up_mbps: up,
            down_mbps: down,
            ..Default::default()
        };
        if let Some(ok) = upload_ok {
            s.per_probe_ok.insert("builtin_upload".to_string(), ok);
        }
        s
    };

    let active = mk_direct("tw-00", "sub-ys", "2xp.example.test");
    let front_ok = mk_direct("front-ok", "sub-front-ok", "front-ok.example.test");
    let chain_escape = mk_chain("chain-escape", "sub-home", "home.example.test", "front-ok");
    let chain_dead_up = mk_chain("chain-dead-up", "sub-home-dead", "dead.example.test", "front-ok");
    let chain_unknown = mk_chain(
        "chain-unknown",
        "sub-home-unk",
        "unk.example.test",
        "missing-front",
    );

    let mut nodes = vec![active.clone(), front_ok];
    let mut snaps = HashMap::new();
    let mut scores = HashMap::new();
    let mut topology = CompiledRoutingTopology::default();
    topology
        .bindings
        .insert(active.id.clone(), CompiledDialerBinding::GlobalPreAccel);
    topology
        .bindings
        .insert("front-ok".to_string(), CompiledDialerBinding::GlobalPreAccel);

    let mut ranked_with_escape = Vec::new();
    for i in 1..=6 {
        let id = format!("tw-0{i}");
        nodes.push(mk_direct(&id, "sub-ys", "2xp.example.test"));
        snaps.insert(id.clone(), mk_snap(&id, Some(30.0), Some(120.0), Some(true)));
        scores.insert(id.clone(), 1000.0 - ((i - 1) as f64) * 10.0);
        topology
            .bindings
            .insert(id.clone(), CompiledDialerBinding::GlobalPreAccel);
        ranked_with_escape.push((id, 0u8));
    }

    // `chain-escape`: independent fault domain (`front-ok.example.test`), healthy `upload_tier = 0`
    // (8.5 >= 5.0 Mbps), yet demoted to `provider_penalty = 3` (8.5 < 10.0 Mbps & 620 < 70%).
    nodes.push(chain_escape);
    snaps.insert(
        "chain-escape".into(),
        mk_snap("chain-escape", Some(8.5), Some(50.0), Some(true)),
    );
    scores.insert("chain-escape".into(), 620.0);
    topology.bindings.insert(
        "chain-escape".into(),
        CompiledDialerBinding::ChainNode {
            node_id: "front-ok".into(),
            proxy_name: "front-ok".into(),
        },
    );

    // `chain-unknown`: unresolved front (`Unknown` domain) must NEVER take the independent floor seat.
    nodes.push(chain_unknown);
    snaps.insert(
        "chain-unknown".into(),
        mk_snap("chain-unknown", Some(8.5), Some(50.0), Some(true)),
    );
    scores.insert("chain-unknown".into(), 880.0);
    topology.bindings.insert(
        "chain-unknown".into(),
        CompiledDialerBinding::Unresolved {
            reason: "missing front".into(),
        },
    );

    // `chain-dead-up`: confirmed failed upload (`upload_tier = 2`) must NEVER take the floor seat.
    nodes.push(chain_dead_up);
    snaps.insert(
        "chain-dead-up".into(),
        mk_snap("chain-dead-up", None, Some(40.0), Some(false)),
    );
    scores.insert("chain-dead-up".into(), 890.0);
    topology.bindings.insert(
        "chain-dead-up".into(),
        CompiledDialerBinding::ChainNode {
            node_id: "front-ok".into(),
            proxy_name: "front-ok".into(),
        },
    );

    ranked_with_escape.push(("chain-escape".into(), 0u8));
    ranked_with_escape.push(("chain-unknown".into(), 0u8));
    ranked_with_escape.push(("chain-dead-up".into(), 0u8));

    let storm = WatchdogFailoverTrigger::RepeatedSessionStorm {
        burst_count: 10,
        window_secs: 10,
        strikes_in_window: 2,
    };

    // 1. Healthy verified-independent `chain-escape` (`upload_tier == 0`, soft-demoted only for
    //    chain throughput/score) now directly ranks AHEAD of same-host `tw-01..=05` (tier 2 vs tier 4),
    //    preventing fault escape from picking the failing physical host first.
    let top6 = prioritize_with_topology_and_pool_and_scores(
        ranked_with_escape.clone(),
        &active,
        &nodes,
        &snaps,
        &[],
        storm,
        true,
        6,
        &topology,
        &[],
        None,
        Instant::now(),
        Some(&scores),
    );
    assert_eq!(
        top6,
        vec!["chain-escape", "tw-01", "tw-02", "tw-03", "tw-04", "tw-05"]
    );

    // 1b. When the only independent peer is untested (`upload_tier == 1` behind tested same-host
    //     peers `upload_tier == 0`), the trailing emergency independent floor seat still rescues
    //     it into seat #6 while keeping `chain-unknown` and `chain-dead-up` excluded.
    let mut snaps_untested_escape = snaps.clone();
    snaps_untested_escape.insert(
        "chain-escape".into(),
        mk_snap("chain-escape", None, None, None),
    );
    let top6_floor_rescued = prioritize_with_topology_and_pool_and_scores(
        ranked_with_escape.clone(),
        &active,
        &nodes,
        &snaps_untested_escape,
        &[],
        storm,
        true,
        6,
        &topology,
        &[],
        None,
        Instant::now(),
        Some(&scores),
    );
    assert_eq!(
        top6_floor_rescued,
        vec!["tw-01", "tw-02", "tw-03", "tw-04", "tw-05", "chain-escape"]
    );

    // 2. Without `chain-escape`, neither `chain-unknown` (`Unknown` domain) nor `chain-dead-up`
    //    (`upload_tier == 2`) qualifies for the independent floor seat.
    let ranked_without_escape: Vec<(String, u8)> = ranked_with_escape
        .iter()
        .filter(|(id, _)| id != "chain-escape")
        .cloned()
        .collect();
    let top6_no_valid = prioritize_with_topology_and_pool_and_scores(
        ranked_without_escape,
        &active,
        &nodes,
        &snaps,
        &[],
        storm,
        true,
        6,
        &topology,
        &[],
        None,
        Instant::now(),
        Some(&scores),
    );
    assert_eq!(
        top6_no_valid,
        vec!["tw-01", "tw-02", "tw-03", "tw-04", "tw-05", "tw-06"]
    );

    // 3. Non-diversifying `SustainedDegraded` trigger leaves all 6 seats untouched.
    let top6_degraded = prioritize_with_topology_and_pool_and_scores(
        ranked_with_escape,
        &active,
        &nodes,
        &snaps,
        &[],
        WatchdogFailoverTrigger::SustainedDegraded {
            degraded_rounds: 4,
            failed_source: "Google",
        },
        true,
        6,
        &topology,
        &[],
        None,
        Instant::now(),
        Some(&scores),
    );
    assert_eq!(
        top6_degraded,
        vec!["tw-01", "tw-02", "tw-03", "tw-04", "tw-05", "tw-06"]
    );
}

#[test]
fn shared_non_select_front_group_and_unknown_front_prevent_false_cross_domain_bonus() {
    use catcloud_core::core_adapter::config_compiler::{
        CompiledDialerBinding, CompiledRoutingTopology,
    };
    use catcloud_core::models::ChainDialerTarget;
    use super::policy::prioritize_with_topology_and_pool_and_scores;

    let mk_node = |id: &str, sub: &str, host: &str, dialer: Option<ChainDialerTarget>| ProxyNode {
        id: id.to_string(),
        name: id.to_string(),
        sub_id: sub.to_string(),
        protocol: "trojan".to_string(),
        server: host.to_string(),
        port: 443,
        enabled: true,
        multiplier: 1.0,
        preaccel_eligible: dialer.is_none(),
        chain_dialer: dialer,
        ..Default::default()
    };
    let mk_fast_snap = |id: &str| {
        let mut s = ProbeSnapshot {
            node_id: id.to_string(),
            ok: true,
            latency_ms: Some(90.0),
            google_clean: Some(true),
            up_mbps: Some(25.0),
            down_mbps: Some(100.0),
            ..Default::default()
        };
        s.per_probe_ok.insert("builtin_upload".to_string(), true);
        s
    };

    let active = mk_node(
        "exit-a",
        "sub-exit-a",
        "a.landing.test",
        Some(ChainDialerTarget::Group {
            group_id: "grp-lb".into(),
        }),
    );
    let exit_b = mk_node(
        "exit-b",
        "sub-exit-b",
        "b.landing.test",
        Some(ChainDialerTarget::Group {
            group_id: "grp-lb".into(),
        }),
    );
    let front_c = mk_node("front-c", "sub-front-c", "fc.example.test", None);
    let same_sub_diff_front = mk_node(
        "same-sub-diff-front",
        "sub-exit-a",
        "c.landing.test",
        Some(ChainDialerTarget::Node {
            node_id: "front-c".into(),
        }),
    );
    let unknown_front = mk_node(
        "unknown-front",
        "sub-unk",
        "u.landing.test",
        Some(ChainDialerTarget::Node {
            node_id: "missing-node".into(),
        }),
    );
    let truly_diff = mk_node("truly-diff", "sub-other", "d.example.test", None);

    let nodes = vec![
        active.clone(),
        exit_b,
        front_c,
        same_sub_diff_front,
        unknown_front,
        truly_diff,
    ];
    let mut snaps = HashMap::new();
    let mut scores = HashMap::new();
    for id in [
        "exit-a",
        "exit-b",
        "same-sub-diff-front",
        "unknown-front",
        "truly-diff",
    ] {
        snaps.insert(id.to_string(), mk_fast_snap(id));
        scores.insert(id.to_string(), 900.0);
    }

    let mut topology = CompiledRoutingTopology::default();
    topology.bindings.insert(
        "exit-a".into(),
        CompiledDialerBinding::ChainGroup {
            group_id: "grp-lb".into(),
            group_name: "前置LB".into(),
            is_select_group: false,
        },
    );
    topology.bindings.insert(
        "exit-b".into(),
        CompiledDialerBinding::ChainGroup {
            group_id: "grp-lb".into(),
            group_name: "前置LB".into(),
            is_select_group: false,
        },
    );
    topology
        .bindings
        .insert("front-c".into(), CompiledDialerBinding::GlobalPreAccel);
    topology.bindings.insert(
        "same-sub-diff-front".into(),
        CompiledDialerBinding::ChainNode {
            node_id: "front-c".into(),
            proxy_name: "front-c".into(),
        },
    );
    topology.bindings.insert(
        "unknown-front".into(),
        CompiledDialerBinding::Unresolved {
            reason: "missing front".into(),
        },
    );
    topology
        .bindings
        .insert("truly-diff".into(), CompiledDialerBinding::GlobalPreAccel);

    let storm = WatchdogFailoverTrigger::RepeatedSessionStorm {
        burst_count: 8,
        window_secs: 10,
        strikes_in_window: 2,
    };
    let ordered = prioritize_with_topology_and_pool_and_scores(
        vec![
            ("exit-b".into(), 0u8),
            ("unknown-front".into(), 0u8),
            ("same-sub-diff-front".into(), 0u8),
            ("truly-diff".into(), 0u8),
        ],
        &active,
        &nodes,
        &snaps,
        &[],
        storm,
        true,
        6,
        &topology,
        &[],
        None,
        Instant::now(),
        Some(&scores),
    );
    // `truly-diff` (penalty=0) MUST beat `unknown-front` (Unknown -> penalty>=1) and
    // `same-sub-diff-front` (same sub -> penalty=1), while `exit-b` shares non-select front group
    // `grp-lb` (same fault domain -> penalty=2) and MUST rank last.
    assert_eq!(
        ordered,
        vec!["truly-diff", "unknown-front", "same-sub-diff-front", "exit-b"]
    );

    // A `select` front group with no known active member also shares fault domain by `group_id`.
    let mut empty_sel_topology = topology.clone();
    empty_sel_topology.bindings.insert(
        "exit-a".into(),
        CompiledDialerBinding::ChainGroup {
            group_id: "grp-empty-sel".into(),
            group_name: "空前置Select".into(),
            is_select_group: true,
        },
    );
    empty_sel_topology.bindings.insert(
        "exit-b".into(),
        CompiledDialerBinding::ChainGroup {
            group_id: "grp-empty-sel".into(),
            group_name: "空前置Select".into(),
            is_select_group: true,
        },
    );
    let ordered_empty_sel = prioritize_with_topology_and_pool_and_scores(
        vec![
            ("exit-b".into(), 0u8),
            ("unknown-front".into(), 0u8),
            ("truly-diff".into(), 0u8),
        ],
        &active,
        &nodes,
        &snaps,
        &[],
        storm,
        true,
        6,
        &empty_sel_topology,
        &[],
        None,
        Instant::now(),
        Some(&scores),
    );
    assert_eq!(
        ordered_empty_sel,
        vec!["truly-diff", "unknown-front", "exit-b"]
    );
}

#[test]
fn top_score_anchor_never_crosses_upload_tier_to_evict_verified_fast_standbys() {
    use catcloud_core::core_adapter::config_compiler::{
        CompiledDialerBinding, CompiledRoutingTopology,
    };
    use super::policy::prioritize_with_topology_and_pool_and_scores;

    let mk_node = |id: &str, sub: &str, host: &str| ProxyNode {
        id: id.to_string(),
        name: id.to_string(),
        sub_id: sub.to_string(),
        protocol: "trojan".to_string(),
        server: host.to_string(),
        port: 443,
        enabled: true,
        multiplier: 1.0,
        preaccel_eligible: true,
        ..Default::default()
    };

    let active = mk_node("tw-05", "sub-ys", "2xp.example.test");
    let mut nodes = vec![active.clone()];
    let mut snaps = HashMap::new();
    let mut scores = HashMap::new();
    let mut topology = CompiledRoutingTopology::default();
    topology
        .bindings
        .insert(active.id.clone(), CompiledDialerBinding::GlobalPreAccel);

    let mut ranked = Vec::new();
    for i in 1..=6 {
        let id = format!("cross-{i}");
        nodes.push(mk_node(
            &id,
            &format!("sub-other-{i}"),
            &format!("c{i}.example.test"),
        ));
        let mut s = ProbeSnapshot {
            node_id: id.clone(),
            ok: true,
            latency_ms: Some(100.0),
            google_clean: Some(true),
            up_mbps: Some(20.0),
            down_mbps: Some(80.0),
            ..Default::default()
        };
        s.per_probe_ok.insert("builtin_upload".to_string(), true);
        snaps.insert(id.clone(), s);
        scores.insert(id.clone(), 750.0 - ((i - 1) as f64) * 10.0);
        topology
            .bindings
            .insert(id.clone(), CompiledDialerBinding::GlobalPreAccel);
        ranked.push((id, 0u8));
    }

    for (id, score) in [("untested-hi-1", 980.0), ("untested-hi-2", 960.0)] {
        nodes.push(mk_node(id, "sub-ys", "2xp.example.test"));
        snaps.insert(
            id.to_string(),
            ProbeSnapshot {
                node_id: id.to_string(),
                ok: true,
                latency_ms: Some(70.0),
                google_clean: Some(true),
                ..Default::default()
            },
        );
        scores.insert(id.to_string(), score);
        topology
            .bindings
            .insert(id.to_string(), CompiledDialerBinding::GlobalPreAccel);
        ranked.push((id.to_string(), 0u8));
    }

    let storm = WatchdogFailoverTrigger::RepeatedSessionStorm {
        burst_count: 8,
        window_secs: 10,
        strikes_in_window: 2,
    };

    // 1. Top candidates are verified >= 5 Mbps (`upload_tier = 0`): untested high-score peers
    //    (`upload_tier = 1`) MUST NOT cross upload tier via Top-2 anchor to evict them.
    let top6 = prioritize_with_topology_and_pool_and_scores(
        ranked.clone(),
        &active,
        &nodes,
        &snaps,
        &[],
        storm,
        true,
        6,
        &topology,
        &[],
        None,
        Instant::now(),
        Some(&scores),
    );
    assert_eq!(
        top6,
        vec!["cross-1", "cross-2", "cross-3", "cross-4", "cross-5", "cross-6"]
    );

    // 2. When every candidate is untested (`top_key.upload_tier == 1`), Top-2 anchoring still works.
    let mut all_untested_snaps = snaps.clone();
    for i in 1..=6 {
        let id = format!("cross-{i}");
        if let Some(s) = all_untested_snaps.get_mut(&id) {
            s.per_probe_ok.clear();
            s.up_mbps = None;
        }
    }
    let top6_all_untested = prioritize_with_topology_and_pool_and_scores(
        ranked,
        &active,
        &nodes,
        &all_untested_snaps,
        &[],
        storm,
        true,
        6,
        &topology,
        &[],
        None,
        Instant::now(),
        Some(&scores),
    );
    assert_eq!(
        top6_all_untested,
        vec![
            "cross-1",
            "cross-2",
            "cross-3",
            "cross-4",
            "untested-hi-1",
            "untested-hi-2",
        ]
    );
}

#[test]
fn failed_upload_high_score_outlier_does_not_skew_stratum_best_score_benchmark() {
    use catcloud_core::core_adapter::config_compiler::{
        CompiledDialerBinding, CompiledRoutingTopology,
    };
    use catcloud_core::models::ChainDialerTarget;
    use super::policy::prioritize_with_topology_and_pool_and_scores;

    let mk_direct = |id: &str, sub: &str, host: &str| ProxyNode {
        id: id.to_string(),
        name: id.to_string(),
        sub_id: sub.to_string(),
        protocol: "trojan".to_string(),
        server: host.to_string(),
        port: 443,
        enabled: true,
        multiplier: 1.0,
        preaccel_eligible: true,
        ..Default::default()
    };
    let mk_snap = |id: &str, up: Option<f64>, down: Option<f64>, upload_ok: bool| {
        let mut s = ProbeSnapshot {
            node_id: id.to_string(),
            ok: true,
            latency_ms: Some(90.0),
            google_clean: Some(true),
            up_mbps: up,
            down_mbps: down,
            ..Default::default()
        };
        s.per_probe_ok.insert("builtin_upload".to_string(), upload_ok);
        s
    };

    let active = mk_direct("tw-05", "sub-ys", "2xp.example.test");
    let tw06 = mk_direct("tw-06", "sub-ys", "2xp.example.test");
    let outlier_fail_upload = mk_direct("outlier-fail-upload", "sub-out-1", "out1.example.test");
    let outlier_probation = mk_direct("outlier-probation", "sub-out-2", "out2.example.test");
    let front_ok = mk_direct("front-ok", "sub-front", "front.example.test");
    let chain_good = ProxyNode {
        id: "chain-good".into(),
        name: "chain-good".into(),
        sub_id: "sub-home".into(),
        protocol: "socks5".into(),
        server: "home.example.test".into(),
        port: 1080,
        enabled: true,
        multiplier: 1.0,
        preaccel_eligible: false,
        chain_dialer: Some(ChainDialerTarget::Node {
            node_id: "front-ok".into(),
        }),
        ..Default::default()
    };

    let nodes = vec![
        active.clone(),
        tw06,
        outlier_fail_upload,
        outlier_probation,
        front_ok,
        chain_good,
    ];
    let mut snaps = HashMap::new();
    snaps.insert("tw-05".into(), mk_snap("tw-05", Some(25.0), Some(100.0), true));
    snaps.insert("tw-06".into(), mk_snap("tw-06", Some(25.0), Some(100.0), true));
    snaps.insert(
        "outlier-fail-upload".into(),
        mk_snap("outlier-fail-upload", None, Some(200.0), false),
    );
    snaps.insert(
        "outlier-probation".into(),
        mk_snap("outlier-probation", Some(25.0), Some(150.0), true),
    );
    snaps.insert(
        "chain-good".into(),
        mk_snap("chain-good", Some(20.0), Some(80.0), true),
    );

    // `outlier-fail-upload` (2200) and `outlier-probation` (2100) have inflated scores, whereas
    // the true healthy full-strength benchmark is `tw-06` (1000). `chain-good` (760) is 76% of
    // 1000 (>= 70%) and MUST NOT be falsely demoted against 2200 (34.5%).
    let mut scores = HashMap::new();
    scores.insert("tw-06".into(), 1000.0);
    scores.insert("outlier-fail-upload".into(), 2200.0);
    scores.insert("outlier-probation".into(), 2100.0);
    scores.insert("chain-good".into(), 760.0);

    let t0 = Instant::now();
    let mut pool = NodeHealthPool::new();
    pool.record_probe_result("outlier-probation", RuntimeDualHealth::Failed, None, t0);
    pool.record_probe_result(
        "outlier-probation",
        RuntimeDualHealth::FullHealthy,
        Some(110.0),
        t0 + Duration::from_secs(65),
    );
    pool.record_probe_result(
        "outlier-probation",
        RuntimeDualHealth::FullHealthy,
        Some(105.0),
        t0 + Duration::from_secs(130),
    );
    let now = t0 + Duration::from_secs(135);
    assert_eq!(pool.get("outlier-probation").unwrap().probation_remaining, 1);

    let mut topology = CompiledRoutingTopology::default();
    for id in [
        "tw-05",
        "tw-06",
        "outlier-fail-upload",
        "outlier-probation",
        "front-ok",
    ] {
        topology
            .bindings
            .insert(id.to_string(), CompiledDialerBinding::GlobalPreAccel);
    }
    topology.bindings.insert(
        "chain-good".into(),
        CompiledDialerBinding::ChainNode {
            node_id: "front-ok".into(),
            proxy_name: "front-ok".into(),
        },
    );

    let ordered = prioritize_with_topology_and_pool_and_scores(
        vec![
            ("outlier-fail-upload".into(), 0u8),
            ("outlier-probation".into(), 0u8),
            ("tw-06".into(), 0u8),
            ("chain-good".into(), 0u8),
        ],
        &active,
        &nodes,
        &snaps,
        &[],
        WatchdogFailoverTrigger::RepeatedSessionStorm {
            burst_count: 10,
            window_secs: 10,
            strikes_in_window: 2,
        },
        true,
        6,
        &topology,
        &[],
        Some(&pool),
        now,
        Some(&scores),
    );
    assert_eq!(ordered[0], "chain-good");
    assert_eq!(ordered[1], "tw-06");
}

#[test]
fn local_chain_clones_sub_id_ignores_virtual_sub_while_respecting_entry_sub() {
    use catcloud_core::core_adapter::config_compiler::{
        CompiledDialerBinding, CompiledRoutingTopology,
    };
    use catcloud_core::models::{ChainDialerTarget, LOCAL_CHAIN_CLONES_SUB_ID};
    use super::policy::prioritize_with_topology_and_pool_and_scores;

    let mk_node = |id: &str, sub: &str, host: &str, dialer: Option<ChainDialerTarget>| ProxyNode {
        id: id.to_string(),
        name: id.to_string(),
        sub_id: sub.to_string(),
        protocol: "trojan".to_string(),
        server: host.to_string(),
        port: 443,
        enabled: true,
        multiplier: 1.0,
        preaccel_eligible: dialer.is_none(),
        chain_dialer: dialer,
        ..Default::default()
    };
    let mk_fast_snap = |id: &str| {
        let mut s = ProbeSnapshot {
            node_id: id.to_string(),
            ok: true,
            latency_ms: Some(90.0),
            google_clean: Some(true),
            up_mbps: Some(25.0),
            down_mbps: Some(100.0),
            ..Default::default()
        };
        s.per_probe_ok.insert("builtin_upload".to_string(), true);
        s
    };

    let front_a1 = mk_node("front-a1", "sub-airport-a", "a1.example.test", None);
    let front_a2 = mk_node("front-a2", "sub-airport-a", "a2.example.test", None);
    let front_b = mk_node("front-b", "sub-airport-b", "b1.example.test", None);

    let clone_active = mk_node(
        "clone-active",
        LOCAL_CHAIN_CLONES_SUB_ID,
        "landing-a.test",
        Some(ChainDialerTarget::Node {
            node_id: "front-a1".into(),
        }),
    );
    let clone_diff_front = mk_node(
        "clone-diff-front",
        LOCAL_CHAIN_CLONES_SUB_ID,
        "landing-b.test",
        Some(ChainDialerTarget::Node {
            node_id: "front-b".into(),
        }),
    );
    let clone_same_front_sub = mk_node(
        "clone-same-front-sub",
        LOCAL_CHAIN_CLONES_SUB_ID,
        "landing-c.test",
        Some(ChainDialerTarget::Node {
            node_id: "front-a2".into(),
        }),
    );
    let clone_same_front_host = mk_node(
        "clone-same-front-host",
        LOCAL_CHAIN_CLONES_SUB_ID,
        "landing-d.test",
        Some(ChainDialerTarget::Node {
            node_id: "front-a1".into(),
        }),
    );
    let direct_other = mk_node("direct-other", "sub-airport-c", "c1.example.test", None);

    let nodes = vec![
        front_a1,
        front_a2,
        front_b,
        clone_active.clone(),
        clone_diff_front,
        clone_same_front_sub,
        clone_same_front_host,
        direct_other,
    ];
    let mut snaps = HashMap::new();
    let mut scores = HashMap::new();
    for id in [
        "clone-active",
        "clone-diff-front",
        "clone-same-front-sub",
        "clone-same-front-host",
        "direct-other",
    ] {
        snaps.insert(id.to_string(), mk_fast_snap(id));
        scores.insert(id.to_string(), 900.0);
    }

    let mut topology = CompiledRoutingTopology::default();
    for id in ["front-a1", "front-a2", "front-b", "direct-other"] {
        topology
            .bindings
            .insert(id.to_string(), CompiledDialerBinding::GlobalPreAccel);
    }
    for (nid, fid) in [
        ("clone-active", "front-a1"),
        ("clone-diff-front", "front-b"),
        ("clone-same-front-sub", "front-a2"),
        ("clone-same-front-host", "front-a1"),
    ] {
        topology.bindings.insert(
            nid.to_string(),
            CompiledDialerBinding::ChainNode {
                node_id: fid.to_string(),
                proxy_name: fid.to_string(),
            },
        );
    }

    let ordered = prioritize_with_topology_and_pool_and_scores(
        vec![
            ("clone-same-front-host".into(), 0u8),
            ("clone-same-front-sub".into(), 0u8),
            ("clone-diff-front".into(), 0u8),
            ("direct-other".into(), 0u8),
        ],
        &clone_active,
        &nodes,
        &snaps,
        &[],
        WatchdogFailoverTrigger::RepeatedSessionStorm {
            burst_count: 8,
            window_secs: 10,
            strikes_in_window: 2,
        },
        true,
        6,
        &topology,
        &[],
        None,
        Instant::now(),
        Some(&scores),
    );
    // Independent direct `direct-other` ranks ahead of chained fallbacks; among equal-score
    // chains, `clone-diff-front` ignores virtual `LOCAL_CHAIN_CLONES_SUB_ID` (`same_sub=false`)
    // and wins the secondary `same_sub` tie-break over `clone-same-front-sub` (`entry_sub ==
    // "sub-airport-a"`), while `clone-same-front-host` matches `entry_host == "a1.example.test"`
    // (same physical fault domain -> `provider_penalty = 3`) and ranks last.
    assert_eq!(
        ordered,
        vec![
            "direct-other",
            "clone-diff-front",
            "clone-same-front-sub",
            "clone-same-front-host",
        ]
    );
}

#[test]
fn persisted_24h_instability_same_host_node_excluded_from_top2_anchor() {
    use catcloud_core::core_adapter::config_compiler::{
        CompiledDialerBinding, CompiledRoutingTopology,
    };
    use super::policy::prioritize_with_topology_and_pool_and_scores;

    let mk_node = |id: &str, sub: &str, host: &str| ProxyNode {
        id: id.to_string(),
        name: id.to_string(),
        sub_id: sub.to_string(),
        protocol: "trojan".to_string(),
        server: host.to_string(),
        port: 443,
        enabled: true,
        multiplier: 1.0,
        preaccel_eligible: true,
        ..Default::default()
    };
    let mk_snap = |id: &str, instab: u32, storm_24h: u32| {
        let mut s = ProbeSnapshot {
            node_id: id.to_string(),
            ok: true,
            latency_ms: Some(95.0),
            google_clean: Some(true),
            up_mbps: Some(22.0),
            down_mbps: Some(90.0),
            recent_instability_count: instab,
            recent_storm_count: storm_24h,
            ..Default::default()
        };
        s.per_probe_ok.insert("builtin_upload".to_string(), true);
        s
    };

    let active = mk_node("tw-05", "sub-ys", "2xp.example.test");
    let mut nodes = vec![active.clone()];
    let mut snaps = HashMap::new();
    let mut scores = HashMap::new();
    let mut topology = CompiledRoutingTopology::default();
    topology
        .bindings
        .insert(active.id.clone(), CompiledDialerBinding::GlobalPreAccel);

    let mut ranked = Vec::new();
    for i in 1..=6 {
        let id = format!("cross-{i}");
        nodes.push(mk_node(
            &id,
            &format!("sub-other-{i}"),
            &format!("c{i}.example.test"),
        ));
        snaps.insert(id.clone(), mk_snap(&id, 0, 0));
        scores.insert(id.clone(), 750.0 - ((i - 1) as f64) * 10.0);
        topology
            .bindings
            .insert(id.clone(), CompiledDialerBinding::GlobalPreAccel);
        ranked.push((id, 0u8));
    }

    // Both `tw-instab-1` (`recent_instability_count = 1`) and `tw-storm-24h` (`recent_storm_count = 1`)
    // remain in `node_instability_tier == 0`, yet persisted 24h instability MUST exclude them from
    // Top-2 anchoring so only clean `tw-clean` is anchored into the shortlist.
    for (id, score, instab, storm_24h) in [
        ("tw-instab-1", 990.0, 1u32, 0u32),
        ("tw-storm-24h", 970.0, 0u32, 1u32),
        ("tw-clean", 920.0, 0u32, 0u32),
    ] {
        nodes.push(mk_node(id, "sub-ys", "2xp.example.test"));
        snaps.insert(id.to_string(), mk_snap(id, instab, storm_24h));
        scores.insert(id.to_string(), score);
        topology
            .bindings
            .insert(id.to_string(), CompiledDialerBinding::GlobalPreAccel);
        ranked.push((id.to_string(), 0u8));
    }

    let top6 = prioritize_with_topology_and_pool_and_scores(
        ranked,
        &active,
        &nodes,
        &snaps,
        &[],
        WatchdogFailoverTrigger::RepeatedSessionStorm {
            burst_count: 8,
            window_secs: 10,
            strikes_in_window: 2,
        },
        true,
        6,
        &topology,
        &[],
        None,
        Instant::now(),
        Some(&scores),
    );
    assert_eq!(
        top6,
        vec!["cross-1", "cross-2", "cross-3", "cross-4", "cross-5", "tw-clean"]
    );
    assert!(!top6.contains(&"tw-instab-1".to_string()));
    assert!(!top6.contains(&"tw-storm-24h".to_string()));
}

#[test]
fn stale_throughput_failure_and_pass_degrade_to_untested_without_crushing_chain() {
    use catcloud_core::core_adapter::config_compiler::{
        CompiledDialerBinding, CompiledRoutingTopology,
    };
    use catcloud_core::models::ChainDialerTarget;
    use super::policy::{
        WATCHDOG_UPLOAD_THROUGHPUT_MAX_AGE_SECS, prioritize_with_topology_and_pool_and_scores,
    };

    let now_utc = chrono::Utc::now();
    let fresh_ts = (now_utc - chrono::Duration::seconds(60)).to_rfc3339();
    let stale_ts = (now_utc
        - chrono::Duration::seconds(WATCHDOG_UPLOAD_THROUGHPUT_MAX_AGE_SECS + 3600))
    .to_rfc3339();

    let mk_snap_ts = |id: &str,
                      up: Option<f64>,
                      down: Option<f64>,
                      upload_ok: bool,
                      up_ts: &str,
                      down_ts: Option<&str>| {
        let mut s = ProbeSnapshot {
            node_id: id.to_string(),
            tested_at: fresh_ts.clone(),
            ok: true,
            latency_ms: Some(90.0),
            google_clean: Some(true),
            up_mbps: up,
            down_mbps: down,
            ..Default::default()
        };
        s.per_probe_ok.insert("builtin_upload".to_string(), upload_ok);
        s.per_probe_tested_at
            .insert("builtin_upload".to_string(), up_ts.to_string());
        if let Some(dts) = down_ts {
            s.per_probe_tested_at
                .insert("builtin_download".to_string(), dts.to_string());
        }
        s
    };

    let stale_fail = mk_snap_ts(
        "chain-stale-fail",
        Some(0.5),
        Some(2.0),
        false,
        &stale_ts,
        Some(&stale_ts),
    );
    let stale_pass = mk_snap_ts(
        "tw-stale-pass",
        Some(40.0),
        Some(120.0),
        true,
        &stale_ts,
        Some(&stale_ts),
    );
    let fresh_fail = mk_snap_ts(
        "chain-fresh-fail",
        None,
        Some(40.0),
        false,
        &fresh_ts,
        Some(&fresh_ts),
    );
    let fresh_pass = mk_snap_ts(
        "tw-01",
        Some(30.0),
        Some(120.0),
        true,
        &fresh_ts,
        Some(&fresh_ts),
    );

    // 1. Both stale failure and stale pass degrade to untested (`upload_tier == 1`).
    assert_eq!(sustained_upload_tier(Some(&stale_fail)), 1);
    assert_eq!(sustained_upload_tier(Some(&stale_pass)), 1);
    assert_eq!(sustained_upload_tier(Some(&fresh_fail)), 2);
    assert_eq!(sustained_upload_tier(Some(&fresh_pass)), 0);

    let mk_direct = |id: &str, sub: &str, host: &str| ProxyNode {
        id: id.to_string(),
        name: id.to_string(),
        sub_id: sub.to_string(),
        protocol: "trojan".to_string(),
        server: host.to_string(),
        port: 443,
        enabled: true,
        multiplier: 1.0,
        preaccel_eligible: true,
        ..Default::default()
    };
    let mk_chain = |id: &str, sub: &str, host: &str, front_id: &str| ProxyNode {
        id: id.to_string(),
        name: id.to_string(),
        sub_id: sub.to_string(),
        protocol: "socks5".to_string(),
        server: host.to_string(),
        port: 1080,
        enabled: true,
        multiplier: 1.0,
        preaccel_eligible: false,
        chain_dialer: Some(ChainDialerTarget::Node {
            node_id: front_id.to_string(),
        }),
        ..Default::default()
    };

    let active = mk_direct("tw-00", "sub-ys", "2xp.example.test");
    let front_ok = mk_direct("front-ok", "sub-front-ok", "front-ok.example.test");
    let tw_stale_pass = mk_direct("tw-stale-pass", "sub-ys", "2xp.example.test");
    let chain_stale_fail = mk_chain(
        "chain-stale-fail",
        "sub-home-1",
        "home1.example.test",
        "front-ok",
    );
    let chain_fresh_fail = mk_chain(
        "chain-fresh-fail",
        "sub-home-2",
        "home2.example.test",
        "front-ok",
    );

    let mut nodes = vec![
        active.clone(),
        front_ok,
        tw_stale_pass,
        chain_stale_fail,
        chain_fresh_fail,
    ];
    let mut snaps = HashMap::new();
    snaps.insert("tw-stale-pass".into(), stale_pass);
    snaps.insert("chain-stale-fail".into(), stale_fail);
    snaps.insert("chain-fresh-fail".into(), fresh_fail);

    let mut scores = HashMap::new();
    scores.insert("tw-stale-pass".into(), 900.0);
    scores.insert("chain-stale-fail".into(), 800.0);
    scores.insert("chain-fresh-fail".into(), 850.0);

    let mut topology = CompiledRoutingTopology::default();
    for id in ["tw-00", "front-ok", "tw-stale-pass"] {
        topology
            .bindings
            .insert(id.to_string(), CompiledDialerBinding::GlobalPreAccel);
    }
    for id in ["chain-stale-fail", "chain-fresh-fail"] {
        topology.bindings.insert(
            id.to_string(),
            CompiledDialerBinding::ChainNode {
                node_id: "front-ok".into(),
                proxy_name: "front-ok".into(),
            },
        );
    }

    let storm = WatchdogFailoverTrigger::RepeatedSessionStorm {
        burst_count: 10,
        window_secs: 10,
        strikes_in_window: 2,
    };

    // 2. Stale non-chain pass does NOT set `has_tested_healthy_non_chain`, and stale chain failure
    //    degrades to untested rather than hard-demoting the independent-domain chain.
    let pair_ordered = prioritize_with_topology_and_pool_and_scores(
        vec![
            ("tw-stale-pass".into(), 0u8),
            ("chain-stale-fail".into(), 0u8),
        ],
        &active,
        &nodes,
        &snaps,
        &[],
        storm,
        true,
        6,
        &topology,
        &[],
        None,
        Instant::now(),
        Some(&scores),
    );
    assert_eq!(pair_ordered, vec!["chain-stale-fail", "tw-stale-pass"]);

    // 3. Even when 6 same-host peers hold fresh passing upload probes, `chain-stale-fail`
    //    degrades to `upload_tier == 1 < 2` and still qualifies for the trailing independent
    //    floor seat, whereas `chain-fresh-fail` (`upload_tier == 2`) stays excluded.
    let mut ranked_top6 = Vec::new();
    for i in 1..=6 {
        let id = format!("tw-0{i}");
        nodes.push(mk_direct(&id, "sub-ys", "2xp.example.test"));
        snaps.insert(
            id.clone(),
            mk_snap_ts(&id, Some(30.0), Some(120.0), true, &fresh_ts, Some(&fresh_ts)),
        );
        scores.insert(id.clone(), 1000.0 - ((i - 1) as f64) * 10.0);
        topology
            .bindings
            .insert(id.clone(), CompiledDialerBinding::GlobalPreAccel);
        ranked_top6.push((id, 0u8));
    }
    let mut with_both_chains = ranked_top6.clone();
    with_both_chains.push(("chain-stale-fail".into(), 0u8));
    with_both_chains.push(("chain-fresh-fail".into(), 0u8));

    let top6_rescued = prioritize_with_topology_and_pool_and_scores(
        with_both_chains,
        &active,
        &nodes,
        &snaps,
        &[],
        storm,
        true,
        6,
        &topology,
        &[],
        None,
        Instant::now(),
        Some(&scores),
    );
    assert_eq!(
        top6_rescued,
        vec!["tw-01", "tw-02", "tw-03", "tw-04", "tw-05", "chain-stale-fail"]
    );

    let mut with_only_fresh_fail = ranked_top6;
    with_only_fresh_fail.push(("chain-fresh-fail".into(), 0u8));
    let top6_fresh_fail_blocked = prioritize_with_topology_and_pool_and_scores(
        with_only_fresh_fail,
        &active,
        &nodes,
        &snaps,
        &[],
        storm,
        true,
        6,
        &topology,
        &[],
        None,
        Instant::now(),
        Some(&scores),
    );
    assert_eq!(
        top6_fresh_fail_blocked,
        vec!["tw-01", "tw-02", "tw-03", "tw-04", "tw-05", "tw-06"]
    );
}

#[test]
fn overlapping_non_select_front_groups_share_fault_domain_and_floor_seat_rescues_independent_chain() {
    use catcloud_core::core_adapter::config_compiler::{
        CompiledDialerBinding, CompiledRoutingTopology,
    };
    use catcloud_core::models::ChainDialerTarget;
    use super::policy::prioritize_with_topology_and_pool_and_scores;

    let mk_direct = |id: &str, sub: &str, host: &str| ProxyNode {
        id: id.to_string(),
        name: id.to_string(),
        sub_id: sub.to_string(),
        protocol: "trojan".to_string(),
        server: host.to_string(),
        port: 443,
        enabled: true,
        multiplier: 1.0,
        preaccel_eligible: true,
        ..Default::default()
    };
    let mk_chain = |id: &str, sub: &str, host: &str, dialer: ChainDialerTarget| ProxyNode {
        id: id.to_string(),
        name: id.to_string(),
        sub_id: sub.to_string(),
        protocol: "socks5".to_string(),
        server: host.to_string(),
        port: 1080,
        enabled: true,
        multiplier: 1.0,
        preaccel_eligible: false,
        chain_dialer: Some(dialer),
        ..Default::default()
    };
    let mk_snap = |id: &str, up: f64, down: f64| {
        let mut s = ProbeSnapshot {
            node_id: id.to_string(),
            ok: true,
            latency_ms: Some(90.0),
            google_clean: Some(true),
            up_mbps: Some(up),
            down_mbps: Some(down),
            ..Default::default()
        };
        s.per_probe_ok.insert("builtin_upload".to_string(), true);
        s
    };

    // Upstream physical front nodes:
    // - `grp-front-a` uses `front-shared` (`shared-entry.example.test`) + `front-only-a`.
    // - `grp-front-b` (different group name & ID!) uses `front-only-b` + `front-shared-clone`
    //   (`  SHARED-ENTRY.Example.Test  ` — same physical host after normalization!).
    // - `front-indep` is a truly independent physical entry host (`indep-entry.example.test`).
    let front_shared = mk_direct("front-shared", "sub-up-shared", "shared-entry.example.test");
    let front_only_a = mk_direct("front-only-a", "sub-up-a", "only-a.example.test");
    let front_only_b = mk_direct("front-only-b", "sub-up-b", "only-b.example.test");
    let front_shared_clone = mk_direct(
        "front-shared-clone",
        "sub-up-other",
        "  SHARED-ENTRY.Example.Test  ",
    );
    let front_indep = mk_direct("front-indep", "sub-up-indep", "indep-entry.example.test");

    let active = mk_chain(
        "exit-active",
        "sub-exit-a",
        "exit-a.landing.test",
        ChainDialerTarget::Group {
            group_id: "grp-front-a".into(),
        },
    );
    let direct_indep = mk_direct("direct-indep", "sub-direct-indep", "direct-indep.example.test");
    let exit_dyn = mk_chain(
        "exit-dyn",
        "sub-dyn-hi",
        "dyn-hi.landing.test",
        ChainDialerTarget::Group {
            group_id: "grp-front-dyn".into(),
        },
    );
    let exit_dyn_demoted = mk_chain(
        "exit-dyn-demoted",
        "sub-dyn-low",
        "dyn-low.landing.test",
        ChainDialerTarget::Group {
            group_id: "grp-front-dyn".into(),
        },
    );
    let chain_indep_escape = mk_chain(
        "chain-indep-escape",
        "sub-home-escape",
        "home-escape.landing.test",
        ChainDialerTarget::Node {
            node_id: "front-indep".into(),
        },
    );

    let mut nodes = vec![
        front_shared,
        front_only_a,
        front_only_b,
        front_shared_clone,
        front_indep,
        active.clone(),
        direct_indep,
        exit_dyn,
        exit_dyn_demoted,
        chain_indep_escape,
    ];
    let mut snaps = HashMap::new();
    let mut scores = HashMap::new();
    let mut topology = CompiledRoutingTopology::default();

    for id in [
        "front-shared",
        "front-only-a",
        "front-only-b",
        "front-shared-clone",
        "front-indep",
        "direct-indep",
    ] {
        topology
            .bindings
            .insert(id.to_string(), CompiledDialerBinding::GlobalPreAccel);
    }
    topology.bindings.insert(
        "exit-active".into(),
        CompiledDialerBinding::ChainGroup {
            group_id: "grp-front-a".into(),
            group_name: "前置组A".into(),
            is_select_group: false,
        },
    );
    topology.bindings.insert(
        "exit-dyn".into(),
        CompiledDialerBinding::ChainGroup {
            group_id: "grp-front-dyn".into(),
            group_name: "动态未知前置组".into(),
            is_select_group: false,
        },
    );
    topology.bindings.insert(
        "exit-dyn-demoted".into(),
        CompiledDialerBinding::ChainGroup {
            group_id: "grp-front-dyn".into(),
            group_name: "动态未知前置组".into(),
            is_select_group: false,
        },
    );
    topology.bindings.insert(
        "chain-indep-escape".into(),
        CompiledDialerBinding::ChainNode {
            node_id: "front-indep".into(),
            proxy_name: "front-indep".into(),
        },
    );
    topology.group_members.insert(
        "grp-front-a".into(),
        vec!["front-shared".into(), "front-only-a".into()],
    );
    topology.group_members.insert(
        "grp-front-b".into(),
        vec!["front-only-b".into(), "front-shared-clone".into()],
    );
    // `grp-front-dyn` intentionally has no static members (dynamic/unverified group).

    snaps.insert("exit-active".into(), mk_snap("exit-active", 25.0, 100.0));
    snaps.insert("direct-indep".into(), mk_snap("direct-indep", 25.0, 100.0));
    scores.insert("direct-indep".into(), 960.0);
    snaps.insert("exit-dyn".into(), mk_snap("exit-dyn", 25.0, 100.0));
    scores.insert("exit-dyn".into(), 960.0);
    // Demoted to `provider_penalty = 3` (8.5 < 10.0 Mbps & 620 < 70%), yet `upload_tier == 0`
    // (>= 5.0 Mbps) and truly independent physical entry host `indep-entry.example.test`.
    snaps.insert(
        "chain-indep-escape".into(),
        mk_snap("chain-indep-escape", 8.5, 50.0),
    );
    scores.insert("chain-indep-escape".into(), 620.0);
    snaps.insert(
        "exit-dyn-demoted".into(),
        mk_snap("exit-dyn-demoted", 8.5, 50.0),
    );
    scores.insert("exit-dyn-demoted".into(), 620.0);

    let mut six_overlapping = Vec::new();
    for i in 1..=6 {
        let id = format!("exit-b-{i}");
        nodes.push(mk_chain(
            &id,
            &format!("sub-exit-b-{i}"),
            &format!("exit-b-{i}.landing.test"),
            ChainDialerTarget::Group {
                group_id: "grp-front-b".into(),
            },
        ));
        snaps.insert(id.clone(), mk_snap(&id, 25.0, 100.0));
        scores.insert(id.clone(), 980.0 - ((i - 1) as f64) * 10.0);
        topology.bindings.insert(
            id.clone(),
            CompiledDialerBinding::ChainGroup {
                group_id: "grp-front-b".into(),
                group_name: "前置组B".into(),
                is_select_group: false,
            },
        );
        six_overlapping.push((id, 0u8));
    }

    let storm = WatchdogFailoverTrigger::RepeatedSessionStorm {
        burst_count: 10,
        window_secs: 10,
        strikes_in_window: 2,
    };

    // 1. Different-named non-select front groups (`grp-front-a` vs `grp-front-b`) whose member
    //    sets share physical host `shared-entry.example.test` are treated as the SAME fault domain
    //    (`base_provider_penalty = 2`), ranking behind both verified independent `direct-indep`
    //    (`penalty = 0`) and unverified dynamic group `exit-dyn` (`penalty = 1`).
    let triad = prioritize_with_topology_and_pool_and_scores(
        vec![
            ("exit-b-1".into(), 0u8),
            ("exit-dyn".into(), 0u8),
            ("direct-indep".into(), 0u8),
        ],
        &active,
        &nodes,
        &snaps,
        &[],
        storm,
        true,
        6,
        &topology,
        &[],
        None,
        Instant::now(),
        Some(&scores),
    );
    assert_eq!(triad, vec!["direct-indep", "exit-dyn", "exit-b-1"]);

    // 2. Healthy verified-independent `chain-indep-escape` (`upload_tier == 0`, soft-demoted only
    //    for chain throughput/score) now directly beats overlapping same-fault-domain `exit-b-1..=5`
    //    at seat #0, while unverified `exit-dyn-demoted` stays strictly behind `exit-b-1..=5`.
    let mut with_escape = six_overlapping.clone();
    with_escape.push(("exit-dyn-demoted".into(), 0u8));
    with_escape.push(("chain-indep-escape".into(), 0u8));
    let rescued = prioritize_with_topology_and_pool_and_scores(
        with_escape,
        &active,
        &nodes,
        &snaps,
        &[],
        storm,
        true,
        6,
        &topology,
        &[],
        None,
        Instant::now(),
        Some(&scores),
    );
    assert_eq!(
        rescued,
        vec![
            "chain-indep-escape",
            "exit-b-1",
            "exit-b-2",
            "exit-b-3",
            "exit-b-4",
            "exit-b-5",
        ]
    );

    // 3. With unverified `exit-dyn` (`penalty = 1, tier = 1`) + verified-independent soft-demoted
    //    `chain-indep-escape` (`penalty = 2, tier = 2`) + overlapping `exit-b-1..=5` (`tier = 4`),
    //    `exit-dyn` ranks #1, `chain-indep-escape` ranks #2 ahead of same-fault-domain `exit-b-*`.
    let mut mixed_unverified_and_overlap = vec![("exit-dyn".into(), 0u8)];
    mixed_unverified_and_overlap.extend(six_overlapping[..5].iter().cloned());
    mixed_unverified_and_overlap.push(("chain-indep-escape".into(), 0u8));
    let rescued_with_unverified = prioritize_with_topology_and_pool_and_scores(
        mixed_unverified_and_overlap,
        &active,
        &nodes,
        &snaps,
        &[],
        storm,
        true,
        6,
        &topology,
        &[],
        None,
        Instant::now(),
        Some(&scores),
    );
    assert_eq!(
        rescued_with_unverified,
        vec![
            "exit-dyn",
            "chain-indep-escape",
            "exit-b-1",
            "exit-b-2",
            "exit-b-3",
            "exit-b-4",
        ]
    );

    // 4. Without a verified-independent candidate, unverified `exit-dyn-demoted` cannot claim the
    //    emergency independent floor seat.
    let mut only_unverified_tail = six_overlapping;
    only_unverified_tail.push(("exit-dyn-demoted".into(), 0u8));
    let no_false_rescue = prioritize_with_topology_and_pool_and_scores(
        only_unverified_tail,
        &active,
        &nodes,
        &snaps,
        &[],
        storm,
        true,
        6,
        &topology,
        &[],
        None,
        Instant::now(),
        Some(&scores),
    );
    assert_eq!(
        no_false_rescue,
        vec![
            "exit-b-1", "exit-b-2", "exit-b-3", "exit-b-4", "exit-b-5", "exit-b-6",
        ]
    );
}

#[test]
fn select_front_group_without_active_node_uses_all_enabled_members_not_first() {
    use catcloud_core::core_adapter::config_compiler::{
        CompiledDialerBinding, CompiledRoutingTopology,
    };
    use catcloud_core::models::ChainDialerTarget;
    use super::policy::prioritize_with_topology_and_pool_and_scores;

    let mk_node =
        |id: &str, sub: &str, host: &str, enabled: bool, dialer: Option<ChainDialerTarget>| {
            ProxyNode {
                id: id.to_string(),
                name: id.to_string(),
                sub_id: sub.to_string(),
                protocol: "trojan".to_string(),
                server: host.to_string(),
                port: 443,
                enabled,
                multiplier: 1.0,
                preaccel_eligible: dialer.is_none(),
                chain_dialer: dialer,
                ..Default::default()
            }
        };
    let mk_fast_snap = |id: &str| {
        let mut s = ProbeSnapshot {
            node_id: id.to_string(),
            ok: true,
            latency_ms: Some(90.0),
            google_clean: Some(true),
            up_mbps: Some(25.0),
            down_mbps: Some(100.0),
            ..Default::default()
        };
        s.per_probe_ok.insert("builtin_upload".to_string(), true);
        s
    };

    let active = mk_node("tw-active", "sub-ys", "shared-second.example.test", true, None);
    let active_disabled_host = mk_node(
        "tw-active-dis",
        "sub-ys",
        "disabled-conflict.example.test",
        true,
        None,
    );
    // First member of `grp-sel` is on an independent host, second member collides with `active`,
    // and third member is disabled so it must NOT pollute the enabled-member host set.
    let front_first = mk_node("front-first", "sub-f1", "first-diff.example.test", true, None);
    let front_second = mk_node(
        "front-second",
        "sub-f2",
        "shared-second.example.test",
        true,
        None,
    );
    let front_disabled = mk_node(
        "front-disabled",
        "sub-f3",
        "disabled-conflict.example.test",
        false,
        None,
    );

    let chain_sel = mk_node(
        "chain-sel",
        "sub-home",
        "home.landing.test",
        true,
        Some(ChainDialerTarget::Group {
            group_id: "grp-sel".into(),
        }),
    );
    let same_sub_diff_host =
        mk_node("same-sub-diff-host", "sub-ys", "alt-host.example.test", true, None);
    let truly_indep = mk_node("truly-indep", "sub-other", "indep.example.test", true, None);

    let nodes = vec![
        active.clone(),
        active_disabled_host.clone(),
        front_first,
        front_second,
        front_disabled,
        chain_sel,
        same_sub_diff_host,
        truly_indep,
    ];
    let mut snaps = HashMap::new();
    let mut scores = HashMap::new();
    for id in ["chain-sel", "same-sub-diff-host", "truly-indep"] {
        snaps.insert(id.to_string(), mk_fast_snap(id));
        scores.insert(id.to_string(), 900.0);
    }

    let mut topology = CompiledRoutingTopology::default();
    for id in [
        "tw-active",
        "tw-active-dis",
        "front-first",
        "front-second",
        "same-sub-diff-host",
        "truly-indep",
    ] {
        topology
            .bindings
            .insert(id.to_string(), CompiledDialerBinding::GlobalPreAccel);
    }
    topology.bindings.insert(
        "chain-sel".into(),
        CompiledDialerBinding::ChainGroup {
            group_id: "grp-sel".into(),
            group_name: "手动前置组".into(),
            is_select_group: true,
        },
    );
    topology.group_members.insert(
        "grp-sel".into(),
        vec![
            "front-first".into(),
            "front-second".into(),
            "front-disabled".into(),
        ],
    );

    let storm = WatchdogFailoverTrigger::RepeatedSessionStorm {
        burst_count: 8,
        window_secs: 10,
        strikes_in_window: 2,
    };

    // 1. `select` front group with `active_node_id = None` MUST evaluate the union of all enabled
    //    static members (`front-first` + `front-second`), catching the host overlap on
    //    `shared-second.example.test` instead of pretending `members.first()` is active.
    let grp_no_active = MultiGroup {
        id: "grp-sel".into(),
        name: "手动前置组".into(),
        mode: MultiGroupMode::Manual,
        member_node_ids: vec![
            "front-first".into(),
            "front-second".into(),
            "front-disabled".into(),
        ],
        active_node_id: None,
        ..Default::default()
    };
    let ordered_no_active = prioritize_with_topology_and_pool_and_scores(
        vec![
            ("chain-sel".into(), 0u8),
            ("same-sub-diff-host".into(), 0u8),
            ("truly-indep".into(), 0u8),
        ],
        &active,
        &nodes,
        &snaps,
        &[],
        storm,
        true,
        6,
        &topology,
        std::slice::from_ref(&grp_no_active),
        None,
        Instant::now(),
        Some(&scores),
    );
    assert_eq!(
        ordered_no_active,
        vec!["truly-indep", "same-sub-diff-host", "chain-sel"]
    );

    // 2. When `active_node_id` explicitly points to an enabled in-group member (`front-first`),
    //    only that confirmed active member's host (`first-diff.example.test`) is used -> truly
    //    independent (`penalty = 0`).
    //    - Under `Manual` front mode (no automatic front failover), independent direct standbys
    //      still rank ahead of chained fallback `chain-sel`, while `chain-sel` strictly beats a
    //      same-fault-domain direct peer (`same-host-direct`), proving `grp_with_active` cleared
    //      the fault-domain overlap.
    //    - Upgrading the same 2-active-front group to auto-failover (`StickyBest`) earns Stage 49
    //      multi-front pooled parity with `truly-indep` (same 900.0 cross-sub score) and beats
    //      `same-sub-diff-host` (5% same-sub tiebreak penalty).
    let mut grp_with_active = grp_no_active.clone();
    grp_with_active.active_node_id = Some("front-first".into());
    let ordered_with_active = prioritize_with_topology_and_pool_and_scores(
        vec![
            ("chain-sel".into(), 0u8),
            ("same-sub-diff-host".into(), 0u8),
            ("truly-indep".into(), 0u8),
        ],
        &active,
        &nodes,
        &snaps,
        &[],
        storm,
        true,
        6,
        &topology,
        std::slice::from_ref(&grp_with_active),
        None,
        Instant::now(),
        Some(&scores),
    );
    assert_eq!(
        ordered_with_active,
        vec!["truly-indep", "same-sub-diff-host", "chain-sel"]
    );
    let mut grp_sticky_with_active = grp_with_active.clone();
    grp_sticky_with_active.mode = MultiGroupMode::StickyBest;
    let ordered_sticky_with_active = prioritize_with_topology_and_pool_and_scores(
        vec![
            ("chain-sel".into(), 0u8),
            ("same-sub-diff-host".into(), 0u8),
            ("truly-indep".into(), 0u8),
        ],
        &active,
        &nodes,
        &snaps,
        &[],
        storm,
        true,
        6,
        &topology,
        std::slice::from_ref(&grp_sticky_with_active),
        None,
        Instant::now(),
        Some(&scores),
    );
    assert_eq!(
        ordered_sticky_with_active,
        vec!["chain-sel", "truly-indep", "same-sub-diff-host"]
    );
    let mut nodes_with_same_host = nodes.clone();
    let same_host_direct =
        mk_node("same-host-direct", "sub-ys", "shared-second.example.test", true, None);
    let same_host_dis =
        mk_node("same-host-dis", "sub-ys", "disabled-conflict.example.test", true, None);
    nodes_with_same_host.push(same_host_direct);
    nodes_with_same_host.push(same_host_dis);
    let mut snaps_with_same_host = snaps.clone();
    snaps_with_same_host.insert("same-host-direct".into(), mk_fast_snap("same-host-direct"));
    snaps_with_same_host.insert("same-host-dis".into(), mk_fast_snap("same-host-dis"));
    let mut scores_with_same_host = scores.clone();
    scores_with_same_host.insert("same-host-direct".into(), 900.0);
    scores_with_same_host.insert("same-host-dis".into(), 900.0);
    let mut topo_with_same_host = topology.clone();
    topo_with_same_host
        .bindings
        .insert("same-host-direct".into(), CompiledDialerBinding::GlobalPreAccel);
    topo_with_same_host
        .bindings
        .insert("same-host-dis".into(), CompiledDialerBinding::GlobalPreAccel);
    let contrast_no_active = prioritize_with_topology_and_pool_and_scores(
        vec![("chain-sel".into(), 0u8), ("same-host-direct".into(), 0u8)],
        &active,
        &nodes_with_same_host,
        &snaps_with_same_host,
        &[],
        storm,
        true,
        6,
        &topo_with_same_host,
        std::slice::from_ref(&grp_no_active),
        None,
        Instant::now(),
        Some(&scores_with_same_host),
    );
    assert_eq!(
        contrast_no_active,
        vec!["same-host-direct", "chain-sel"],
        "without active_node_id, chain-sel shares fault domain with active so direct peer leads"
    );
    let contrast_with_active = prioritize_with_topology_and_pool_and_scores(
        vec![("same-host-direct".into(), 0u8), ("chain-sel".into(), 0u8)],
        &active,
        &nodes_with_same_host,
        &snaps_with_same_host,
        &[],
        storm,
        true,
        6,
        &topo_with_same_host,
        std::slice::from_ref(&grp_with_active),
        None,
        Instant::now(),
        Some(&scores_with_same_host),
    );
    assert_eq!(
        contrast_with_active,
        vec!["chain-sel", "same-host-direct"],
        "with active_node_id pointing to front-first, independent chain-sel beats same-host-direct"
    );

    // 3. When `active_node_id` points to a disabled member (`front-disabled`), it is NOT treated
    //    as an active member and falls back to the full enabled-member union -> still detects
    //    overlap with `front-second`.
    let mut grp_disabled_active = grp_no_active.clone();
    grp_disabled_active.active_node_id = Some("front-disabled".into());
    let ordered_disabled_active = prioritize_with_topology_and_pool_and_scores(
        vec![
            ("chain-sel".into(), 0u8),
            ("same-sub-diff-host".into(), 0u8),
            ("truly-indep".into(), 0u8),
        ],
        &active,
        &nodes,
        &snaps,
        &[],
        storm,
        true,
        6,
        &topology,
        std::slice::from_ref(&grp_disabled_active),
        None,
        Instant::now(),
        Some(&scores),
    );
    assert_eq!(
        ordered_disabled_active,
        vec!["truly-indep", "same-sub-diff-host", "chain-sel"]
    );

    // 4. Disabled member `front-disabled` (`disabled-conflict.example.test`) is skipped from the
    //    enabled-member union, so an active node on `disabled-conflict.example.test` does not
    //    falsely collide with `chain-sel`: independent direct `same-sub-diff-host` leads chained
    //    `chain-sel`, and `chain-sel` strictly beats same-host `same-host-dis`.
    let ordered_ignores_disabled = prioritize_with_topology_and_pool_and_scores(
        vec![
            ("same-sub-diff-host".into(), 0u8),
            ("chain-sel".into(), 0u8),
            ("same-host-dis".into(), 0u8),
        ],
        &active_disabled_host,
        &nodes_with_same_host,
        &snaps_with_same_host,
        &[],
        storm,
        true,
        6,
        &topo_with_same_host,
        std::slice::from_ref(&grp_no_active),
        None,
        Instant::now(),
        Some(&scores_with_same_host),
    );
    assert_eq!(
        ordered_ignores_disabled,
        vec!["same-sub-diff-host", "chain-sel", "same-host-dis"]
    );
}

#[test]
fn persisted_instability_high_score_node_excluded_from_stratum_healthy_benchmarks() {
    use catcloud_core::core_adapter::config_compiler::{
        CompiledDialerBinding, CompiledRoutingTopology,
    };
    use catcloud_core::models::ChainDialerTarget;
    use super::policy::prioritize_with_topology_and_pool_and_scores;

    let mk_direct = |id: &str, sub: &str, host: &str| ProxyNode {
        id: id.to_string(),
        name: id.to_string(),
        sub_id: sub.to_string(),
        protocol: "trojan".to_string(),
        server: host.to_string(),
        port: 443,
        enabled: true,
        multiplier: 1.0,
        preaccel_eligible: true,
        ..Default::default()
    };
    let mk_chain = |id: &str, sub: &str, host: &str, front_id: &str| ProxyNode {
        id: id.to_string(),
        name: id.to_string(),
        sub_id: sub.to_string(),
        protocol: "socks5".to_string(),
        server: host.to_string(),
        port: 1080,
        enabled: true,
        multiplier: 1.0,
        preaccel_eligible: false,
        chain_dialer: Some(ChainDialerTarget::Node {
            node_id: front_id.to_string(),
        }),
        ..Default::default()
    };
    let mk_snap = |id: &str,
                   up: Option<f64>,
                   down: Option<f64>,
                   upload_ok: Option<bool>,
                   instab: u32,
                   storm_24h: u32| {
        let mut s = ProbeSnapshot {
            node_id: id.to_string(),
            ok: true,
            latency_ms: Some(90.0),
            google_clean: Some(true),
            up_mbps: up,
            down_mbps: down,
            recent_instability_count: instab,
            recent_storm_count: storm_24h,
            ..Default::default()
        };
        if let Some(ok) = upload_ok {
            s.per_probe_ok.insert("builtin_upload".to_string(), ok);
        }
        s
    };

    let active = mk_direct("tw-05", "sub-ys", "2xp.example.test");
    let tw_clean = mk_direct("tw-clean", "sub-ys", "2xp.example.test");
    let instab_outlier = mk_direct("instab-outlier", "sub-out", "out.example.test");
    let tw_instab_tested = mk_direct("tw-instab-tested", "sub-ys", "2xp.example.test");
    let tw_untested_clean = mk_direct("tw-untested-clean", "sub-ys", "2xp.example.test");
    // Part 3 tests `effective_best_score()` fallback using a non-same-fault-domain peer (`alt-fail`).
    let tw_fail_up = mk_direct("tw-fail-up", "sub-ys", "alt-fail.example.test");
    let cross_low_fail_up = mk_direct("cross-low-fail-up", "sub-low", "low.example.test");
    let front_ok = mk_direct("front-ok", "sub-front", "front-ok.example.test");
    let chain_good = mk_chain("chain-good", "sub-home-1", "home1.example.test", "front-ok");
    let chain_untested = mk_chain(
        "chain-untested",
        "sub-home-2",
        "home2.example.test",
        "front-ok",
    );

    let nodes = vec![
        active.clone(),
        tw_clean,
        instab_outlier,
        tw_instab_tested,
        tw_untested_clean,
        tw_fail_up,
        cross_low_fail_up,
        front_ok,
        chain_good,
        chain_untested,
    ];
    let mut topology = CompiledRoutingTopology::default();
    for id in [
        "tw-05",
        "tw-clean",
        "instab-outlier",
        "tw-instab-tested",
        "tw-untested-clean",
        "tw-fail-up",
        "cross-low-fail-up",
        "front-ok",
    ] {
        topology
            .bindings
            .insert(id.to_string(), CompiledDialerBinding::GlobalPreAccel);
    }
    for id in ["chain-good", "chain-untested"] {
        topology.bindings.insert(
            id.to_string(),
            CompiledDialerBinding::ChainNode {
                node_id: "front-ok".into(),
                proxy_name: "front-ok".into(),
            },
        );
    }

    let storm = WatchdogFailoverTrigger::RepeatedSessionStorm {
        burst_count: 10,
        window_secs: 10,
        strikes_in_window: 2,
    };

    // Part 1: High-score node with persisted 24h instability (`recent_instability_count = 1`,
    // still inside `instability_tier == 0`) must NOT inflate `best_healthy_score` from 1000 to
    // 2200 and falsely demote `chain-good` (760 >= 70% of 1000, < 70% of 2200).
    let mut snaps_p1 = HashMap::new();
    snaps_p1.insert(
        "tw-clean".into(),
        mk_snap("tw-clean", Some(25.0), Some(100.0), Some(true), 0, 0),
    );
    snaps_p1.insert(
        "instab-outlier".into(),
        mk_snap("instab-outlier", Some(30.0), Some(140.0), Some(true), 1, 0),
    );
    snaps_p1.insert(
        "chain-good".into(),
        mk_snap("chain-good", Some(20.0), Some(80.0), Some(true), 0, 0),
    );
    let mut scores_p1 = HashMap::new();
    scores_p1.insert("tw-clean".into(), 1000.0);
    scores_p1.insert("instab-outlier".into(), 2200.0);
    scores_p1.insert("chain-good".into(), 760.0);

    let ordered_p1 = prioritize_with_topology_and_pool_and_scores(
        vec![
            ("instab-outlier".into(), 0u8),
            ("tw-clean".into(), 0u8),
            ("chain-good".into(), 0u8),
        ],
        &active,
        &nodes,
        &snaps_p1,
        &[],
        storm,
        true,
        6,
        &topology,
        &[],
        None,
        Instant::now(),
        Some(&scores_p1),
    );
    assert_eq!(ordered_p1, vec!["chain-good", "tw-clean", "instab-outlier"]);

    // Part 2: Upload-tested non-chain node carrying persisted instability (`recent_storm_count = 1`)
    // must NOT flip `has_tested_healthy_non_chain = true`, so an untested independent chain is not
    // falsely blocked behind an untested same-host peer.
    let mut snaps_p2 = HashMap::new();
    snaps_p2.insert(
        "tw-instab-tested".into(),
        mk_snap("tw-instab-tested", Some(30.0), Some(120.0), Some(true), 0, 1),
    );
    snaps_p2.insert(
        "tw-untested-clean".into(),
        mk_snap("tw-untested-clean", None, None, None, 0, 0),
    );
    snaps_p2.insert(
        "chain-untested".into(),
        mk_snap("chain-untested", None, None, None, 0, 0),
    );
    let mut scores_p2 = HashMap::new();
    scores_p2.insert("tw-instab-tested".into(), 950.0);
    scores_p2.insert("tw-untested-clean".into(), 900.0);
    scores_p2.insert("chain-untested".into(), 800.0);

    let ordered_p2 = prioritize_with_topology_and_pool_and_scores(
        vec![
            ("tw-instab-tested".into(), 0u8),
            ("tw-untested-clean".into(), 0u8),
            ("chain-untested".into(), 0u8),
        ],
        &active,
        &nodes,
        &snaps_p2,
        &[],
        storm,
        true,
        6,
        &topology,
        &[],
        None,
        Instant::now(),
        Some(&scores_p2),
    );
    assert_eq!(
        ordered_p2,
        vec!["tw-instab-tested", "chain-untested", "tw-untested-clean"]
    );

    // Part 3: When NO healthy benchmark peer exists in the stratum (all `upload_tier == 2`),
    // `effective_best_score()` still falls back to `best_score` so low-score outliers are demoted.
    let mut snaps_p3 = HashMap::new();
    snaps_p3.insert(
        "tw-fail-up".into(),
        mk_snap("tw-fail-up", None, Some(100.0), Some(false), 0, 0),
    );
    snaps_p3.insert(
        "cross-low-fail-up".into(),
        mk_snap("cross-low-fail-up", None, Some(60.0), Some(false), 0, 0),
    );
    let mut scores_p3 = HashMap::new();
    scores_p3.insert("tw-fail-up".into(), 1000.0);
    scores_p3.insert("cross-low-fail-up".into(), 400.0);

    let ordered_p3 = prioritize_with_topology_and_pool_and_scores(
        vec![
            ("cross-low-fail-up".into(), 0u8),
            ("tw-fail-up".into(), 0u8),
        ],
        &active,
        &nodes,
        &snaps_p3,
        &[],
        storm,
        true,
        6,
        &topology,
        &[],
        None,
        Instant::now(),
        Some(&scores_p3),
    );
    assert_eq!(ordered_p3, vec!["tw-fail-up", "cross-low-fail-up"]);
}

#[test]
fn all_negative_score_stratum_fails_closed_for_nan_candidates() {
    use catcloud_core::core_adapter::config_compiler::{
        CompiledDialerBinding, CompiledRoutingTopology,
    };
    use catcloud_core::models::ChainDialerTarget;
    use super::policy::prioritize_with_topology_and_pool_and_scores;

    let mk_direct = |id: &str, sub: &str, host: &str| ProxyNode {
        id: id.to_string(),
        name: id.to_string(),
        sub_id: sub.to_string(),
        protocol: "vless".to_string(),
        server: host.to_string(),
        port: 443,
        enabled: true,
        multiplier: 1.0,
        preaccel_eligible: true,
        ..Default::default()
    };
    let mk_snap = |id: &str, latency_ms: f64| {
        let mut s = ProbeSnapshot {
            node_id: id.to_string(),
            ok: true,
            latency_ms: Some(latency_ms),
            google_clean: Some(true),
            up_mbps: Some(25.0),
            down_mbps: Some(100.0),
            ..Default::default()
        };
        s.per_probe_ok.insert("builtin_upload".to_string(), true);
        s
    };

    let active = mk_direct("active", "sub-a", "entry-a.example.com");
    let same_host_neg = mk_direct("same-host-neg", "sub-a", "entry-a.example.com");
    let cross_nonchain_nan = mk_direct("cross-nonchain-nan", "sub-b", "entry-b.example.com");
    let cross_finite_neg = mk_direct("cross-finite-neg", "sub-d", "entry-d.example.com");
    let front_indep = mk_direct("front-indep", "sub-front", "front-indep.example.com");
    let cross_chain_nan = ProxyNode {
        id: "cross-chain-nan".into(),
        name: "cross-chain-nan".into(),
        sub_id: "sub-c".into(),
        protocol: "socks5".into(),
        server: "landing-c.example.com".into(),
        port: 1080,
        enabled: true,
        multiplier: 1.0,
        preaccel_eligible: false,
        chain_dialer: Some(ChainDialerTarget::Node {
            node_id: "front-indep".into(),
        }),
        ..Default::default()
    };

    let nodes = vec![
        active.clone(),
        same_host_neg,
        cross_nonchain_nan,
        cross_finite_neg,
        front_indep,
        cross_chain_nan,
    ];
    let mut snaps = HashMap::new();
    // Both NaN candidates have low latency (40ms / 42ms vs 50ms) so `latency_severely_worse()`
    // would have falsely let them pass if NaN fail-closed were restricted to positive strata.
    snaps.insert("same-host-neg".into(), mk_snap("same-host-neg", 50.0));
    snaps.insert("cross-nonchain-nan".into(), mk_snap("cross-nonchain-nan", 40.0));
    snaps.insert("cross-chain-nan".into(), mk_snap("cross-chain-nan", 42.0));
    snaps.insert("cross-finite-neg".into(), mk_snap("cross-finite-neg", 55.0));

    let mut scores_neg = HashMap::new();
    scores_neg.insert("same-host-neg".into(), -12.0);
    scores_neg.insert("cross-finite-neg".into(), -18.0);
    // Test both explicit `f64::NAN` and omitted-from-map non-finite candidates in an all-negative
    // stratum (`best_pos_score == None`).
    scores_neg.insert("cross-chain-nan".into(), f64::NAN);

    let mut topology = CompiledRoutingTopology::default();
    for id in [
        "active",
        "same-host-neg",
        "cross-nonchain-nan",
        "cross-finite-neg",
        "front-indep",
    ] {
        topology
            .bindings
            .insert(id.to_string(), CompiledDialerBinding::GlobalPreAccel);
    }
    topology.bindings.insert(
        "cross-chain-nan".into(),
        CompiledDialerBinding::ChainNode {
            node_id: "front-indep".into(),
            proxy_name: "front-indep".into(),
        },
    );

    let storm = WatchdogFailoverTrigger::RepeatedSessionStorm {
        burst_count: 8,
        window_secs: 10,
        strikes_in_window: 2,
    };

    let ordered = prioritize_with_topology_and_pool_and_scores(
        vec![
            ("cross-nonchain-nan".into(), 0u8),
            ("cross-chain-nan".into(), 0u8),
            ("same-host-neg".into(), 0u8),
            ("cross-finite-neg".into(), 0u8),
        ],
        &active,
        &nodes,
        &snaps,
        &[],
        storm,
        true,
        6,
        &topology,
        &[],
        None,
        Instant::now(),
        Some(&scores_neg),
    );
    assert_eq!(
        ordered,
        vec![
            "cross-finite-neg",
            "same-host-neg",
            "cross-nonchain-nan",
            "cross-chain-nan",
        ]
    );
}

#[test]
fn v0327_first_silent_drop_accelerated_trigger_covers_live_failure_probation_and_guards() {
    use super::policy::{
        is_severe_first_silent_drop, resolve_first_silent_drop_accelerated_trigger,
    };
    use super::silent_drop::SilentDropHit;
    use crate::commands::TopologyVersion;

    let base_hit = SilentDropHit {
        group_id: "grp-tw".to_string(),
        node_id: "n-ss-chain".to_string(),
        route_fingerprint: "fp-ss-chain".to_string(),
        uses_domestic_preaccel: false,
        routing_version: TopologyVersion::default(),
        sampled_at: Instant::now(),
        dropped_count: 6,
        prev_established: 6,
        distinct_procs: 2,
        distinct_hosts: 3,
        new_conn_count: 2,
        correlated_new_conn_count: 2,
        strikes_in_window: 1,
        long_window_strikes: 1,
        confirmed_for_failover: false,
        chain_front_dropped_count: 6,
        chain_front_prev_established: 6,
        escalated_from_chain_front: false,
        relay_reviewed: false,
    };

    // 1. Tonight's incident: 153s after switch-in, 6/6 app + 6/6 bound chain-front wipe.
    assert!(is_severe_first_silent_drop(
        &base_hit,
        Some(Duration::from_secs(153))
    ));
    // Even outside probation (e.g. 20m later), 100% app + 100% bound chain-front (>=2) wipe is severe.
    assert!(is_severe_first_silent_drop(
        &base_hit,
        Some(Duration::from_secs(1200))
    ));
    // Moderate 50% drop without bound chain-front wipe outside probation is NOT severe.
    let moderate_direct = SilentDropHit {
        dropped_count: 5,
        prev_established: 10,
        chain_front_dropped_count: 0,
        chain_front_prev_established: 0,
        ..base_hit.clone()
    };
    assert!(!is_severe_first_silent_drop(
        &moderate_direct,
        Some(Duration::from_secs(1200))
    ));
    // Within probation (25..=300s), >=80% drop even on a non-chain node IS severe; <25s or >300s is not.
    let heavy_probation = SilentDropHit {
        dropped_count: 8,
        prev_established: 10,
        chain_front_dropped_count: 0,
        chain_front_prev_established: 0,
        ..base_hit.clone()
    };
    assert!(!is_severe_first_silent_drop(
        &heavy_probation,
        Some(Duration::from_secs(24))
    ));
    assert!(is_severe_first_silent_drop(
        &heavy_probation,
        Some(Duration::from_secs(25))
    ));
    assert!(is_severe_first_silent_drop(
        &heavy_probation,
        Some(Duration::from_secs(300))
    ));
    assert!(!is_severe_first_silent_drop(
        &heavy_probation,
        Some(Duration::from_secs(301))
    ));

    // 2. Branch A: live dual-204 already failing (TotalFailure or Degraded) right after 1st silent drop
    //    triggers immediate recovery even without fast_standby_ready.
    let (trig_fail, is_fast_skip_fail) = resolve_first_silent_drop_accelerated_trigger(
        None,
        Some(&moderate_direct),
        "n-ss-chain",
        "fp-ss-chain",
        DualProbeHealth::TotalFailure,
        true,
        None,
        false,
        false,
    )
    .expect("live TotalFailure after 1st silent drop must accelerate");
    assert!(!is_fast_skip_fail);
    assert!(matches!(
        trig_fail,
        WatchdogFailoverTrigger::SilentDropStorm {
            strikes_in_window: 1,
            ..
        }
    ));

    let (_, is_fast_skip_deg) = resolve_first_silent_drop_accelerated_trigger(
        None,
        Some(&moderate_direct),
        "n-ss-chain",
        "fp-ss-chain",
        DualProbeHealth::Degraded {
            passed_delay_ms: 140,
            failed_source: "cloudflare",
        },
        true,
        None,
        false,
        false,
    )
    .expect("live Degraded after 1st silent drop must accelerate");
    assert!(!is_fast_skip_deg);

    // 3. Branch B: live dual-204 flickered FullHealthy, severe 1st strike + fast standby + budget -> fast skip.
    let (_, is_fast_skip_ok) = resolve_first_silent_drop_accelerated_trigger(
        None,
        Some(&base_hit),
        "n-ss-chain",
        "fp-ss-chain",
        DualProbeHealth::FullHealthy(98),
        true,
        Some(Duration::from_secs(153)),
        true,
        true,
    )
    .expect("severe 1st strike with fast clean standby must skip 15m observation");
    assert!(is_fast_skip_ok);

    // 4. Guards: no standby, exhausted escape budget, active cooldown, drifted fingerprint, or
    //    confirmed 2-strike hit must all return None.
    assert!(resolve_first_silent_drop_accelerated_trigger(
        None,
        Some(&base_hit),
        "n-ss-chain",
        "fp-ss-chain",
        DualProbeHealth::FullHealthy(98),
        true,
        Some(Duration::from_secs(153)),
        false,
        true,
    )
    .is_none());
    assert!(resolve_first_silent_drop_accelerated_trigger(
        None,
        Some(&base_hit),
        "n-ss-chain",
        "fp-ss-chain",
        DualProbeHealth::FullHealthy(98),
        true,
        Some(Duration::from_secs(153)),
        true,
        false,
    )
    .is_none());
    assert!(resolve_first_silent_drop_accelerated_trigger(
        None,
        Some(&base_hit),
        "n-ss-chain",
        "fp-ss-chain",
        DualProbeHealth::TotalFailure,
        false,
        Some(Duration::from_secs(153)),
        true,
        true,
    )
    .is_none());
    assert!(resolve_first_silent_drop_accelerated_trigger(
        None,
        Some(&base_hit),
        "n-ss-chain",
        "fp-drifted",
        DualProbeHealth::TotalFailure,
        true,
        Some(Duration::from_secs(153)),
        true,
        true,
    )
    .is_none());
    let confirmed_hit = SilentDropHit {
        confirmed_for_failover: true,
        strikes_in_window: 2,
        ..base_hit
    };
    assert!(resolve_first_silent_drop_accelerated_trigger(
        None,
        Some(&confirmed_hit),
        "n-ss-chain",
        "fp-ss-chain",
        DualProbeHealth::TotalFailure,
        true,
        Some(Duration::from_secs(153)),
        true,
        true,
    )
    .is_none());
}

#[test]
fn chronic_degradation_rescues_corroborated_slow_exit_and_enforces_graceful_strict_zero_reject() {
    use crate::watchdog::policy::{
        active_receipt_is_chronically_slow, candidate_passes_chronic_live_contrast,
        evaluate_pre_switch_gate_for_trigger_with_strict,
        resolve_chronic_degradation_override_trigger,
        resolve_effective_watchdog_switch_close_policy,
        trigger_allows_strict_circuit_break_reject,
    };
    use crate::watchdog::probes::DualProbeReceipt;

    // 1. Reproduce TW06 chronic degradation (1320ms/1420ms both slow, EWMA 1100ms, +80.8% score lag).
    let slow_receipt = DualProbeReceipt {
        health: DualProbeHealth::FullHealthy(1370),
        primary_ms: Some(1320),
        secondary_ms: Some(1420),
    };
    assert!(active_receipt_is_chronically_slow(slow_receipt, Some(1100.0)));

    // Single-origin skew (100ms + 1900ms = 1000ms avg) MUST be rejected by per-origin guard.
    let skewed_receipt = DualProbeReceipt {
        health: DualProbeHealth::FullHealthy(1000),
        primary_ms: Some(100),
        secondary_ms: Some(1900),
    };
    assert!(!active_receipt_is_chronically_slow(skewed_receipt, Some(1000.0)));

    // Stable 400ms EU/US baseline MUST never qualify.
    let eu_baseline = DualProbeReceipt {
        health: DualProbeHealth::FullHealthy(410),
        primary_ms: Some(400),
        secondary_ms: Some(420),
    };
    assert!(!active_receipt_is_chronically_slow(eu_baseline, Some(405.0)));

    // Non-quiescent uplink (narrow-pipe upload / 45s tail) MUST veto trigger.
    assert!(
        resolve_chronic_degradation_override_trigger(
            None,
            &MultiGroupMode::StickyBest,
            false,
            true,
            true,
            false, // uplink NOT quiescent
            slow_receipt,
            Some(1100.0),
            3,
            true,
            Some(161.94),
            Some(292.84),
            20.0,
        )
        .is_none()
    );

    // Without corroboration, round 2 holds and round 3 triggers; WITH corroboration, round 2 triggers.
    assert!(
        resolve_chronic_degradation_override_trigger(
            None,
            &MultiGroupMode::StickyBest,
            false,
            true,
            true,
            true,
            slow_receipt,
            Some(1100.0),
            2,
            false,
            Some(161.94),
            Some(292.84),
            20.0,
        )
        .is_none()
    );
    let trigger = resolve_chronic_degradation_override_trigger(
        None,
        &MultiGroupMode::StickyBest,
        false,
        true,
        true,
        true,
        slow_receipt,
        Some(1100.0),
        2,
        true,
        Some(161.94),
        Some(292.84),
        20.0,
    )
    .expect("corroborated chronic degradation with +80.8% score lag must trigger");
    assert_eq!(
        trigger,
        WatchdogFailoverTrigger::ChronicDegradedHysteresis {
            active_delay_ms: 1370,
            degraded_rounds: 2,
            score_gain_pct_x10: 808,
        }
    );

    // Must ALWAYS preserve existing live connections even under ForceCloseOld.
    assert_eq!(
        resolve_effective_watchdog_switch_close_policy(trigger, &SwitchMode::ForceCloseOld, false),
        (Some(false), true)
    );
    // Must NEVER trigger StrictCircuitBreak -> REJECT even when candidates are empty.
    assert!(!trigger_allows_strict_circuit_break_reject(trigger, true));
    assert!(!trigger_allows_strict_circuit_break_reject(trigger, false));
    // Must strictly reject Inconclusive AccountGuard verification.
    assert_eq!(
        evaluate_pre_switch_gate_for_trigger_with_strict(
            trigger,
            false,
            &PreSwitchVerifyOutcome::Inconclusive {
                reason: "probe_timeout".to_string()
            },
        ),
        PreSwitchGateAction::RejectInconclusiveStrict
    );

    // Stage D live contrast: fast standby (65/75ms) passes; common-mode slow standby (1120/1180ms)
    // or single-origin skewed standby (90/650ms) is rejected.
    let fast_standby = DualProbeReceipt {
        health: DualProbeHealth::FullHealthy(70),
        primary_ms: Some(65),
        secondary_ms: Some(75),
    };
    assert_eq!(candidate_passes_chronic_live_contrast(1370, fast_standby), Some(70));

    let common_mode_slow = DualProbeReceipt {
        health: DualProbeHealth::FullHealthy(1150),
        primary_ms: Some(1120),
        secondary_ms: Some(1180),
    };
    assert!(candidate_passes_chronic_live_contrast(1370, common_mode_slow).is_none());

    let skewed_standby = DualProbeReceipt {
        health: DualProbeHealth::FullHealthy(370),
        primary_ms: Some(90),
        secondary_ms: Some(650),
    };
    assert!(candidate_passes_chronic_live_contrast(1370, skewed_standby).is_none());
}

#[test]
fn storm_substorm_drip_counter_tracks_900s_drips_without_altering_storm_alerts() {
    let mut tracker = SessionStormTracker::new();
    let t0 = Instant::now();
    // 3 intermittent dial timeouts over 6 minutes: far below 6/10s & 8/180s storm thresholds,
    // so SessionStormAlert MUST remain None while substorm corroboration counts all 3 drips.
    for offset_secs in [0u64, 150, 320] {
        let now = t0 + Duration::from_secs(offset_secs);
        let (storm_alert, _, _) = tracker.observe_log_with_signals(
            "warning",
            "[TCP] dial 台湾多选组 (match Match/) 127.0.0.1:50000 --> daily-cloudcode-pa.googleapis.com:443 error: context deadline exceeded",
            now,
        );
        assert!(storm_alert.is_none());
    }
    assert_eq!(
        tracker.recent_substorm_error_count(
            "台湾多选组",
            Duration::from_secs(900),
            t0 + Duration::from_secs(330),
        ),
        3
    );
    // Resetting after switch MUST clear substorm drips so new node starts clean.
    tracker.reset_group_after_switch("台湾多选组", t0 + Duration::from_secs(331));
    assert_eq!(
        tracker.recent_substorm_error_count(
            "台湾多选组",
            Duration::from_secs(900),
            t0 + Duration::from_secs(332),
        ),
        0
    );
}

#[test]
fn v0328_task1_manual_mode_cooldown_bypass_policy_and_single_mode_independent_watchdog() {
    use super::policy::{
        group_allows_disconnect_cooldown_bypass, group_required_consecutive_failures,
        resolve_chronic_degradation_override_trigger,
        resolve_effective_watchdog_cooldown_elapsed_with_policy,
    };
    use super::probes::DualProbeReceipt;
    use super::runner::{partition_watchdog_groups_for_tick, watchdog_failover_env_allows_group};
    use catcloud_core::core_adapter::config_compiler::CompiledRoutingTopology;
    use catcloud_core::models::{AppConfig, DynamicFilterSpec, RouteTargetMode, TriggerRule};

    // 1. `MultiGroupMode::Manual`:
    //    - never enters `failover_groups` (routed to `readonly_groups`),
    //    - never expands full node pool even with residual `dynamic_filter`,
    //    - blocked from chronic degradation override.
    let mut manual_group = MultiGroup {
        id: "grp-manual".into(),
        name: "手动固定".into(),
        mode: MultiGroupMode::Manual,
        member_node_ids: vec!["n1".into(), "n2".into()],
        active_node_id: Some("n1".into()),
        dynamic_filter: Some(DynamicFilterSpec {
            region_codes: vec!["TW".into()],
            ..Default::default()
        }),
        independent_routing: true,
        ..Default::default()
    };
    let indep_auto = MultiGroup {
        id: "grp-indep".into(),
        name: "独立分流自动组".into(),
        mode: MultiGroupMode::StickyBest,
        member_node_ids: vec!["n1".into(), "n2".into()],
        active_node_id: Some("n1".into()),
        independent_routing: true,
        ..Default::default()
    };
    let non_indep_auto = MultiGroup {
        id: "grp-normal".into(),
        name: "普通组".into(),
        mode: MultiGroupMode::StickyBest,
        member_node_ids: vec!["n1".into(), "n2".into()],
        active_node_id: Some("n1".into()),
        independent_routing: false,
        ..Default::default()
    };
    let mk_node = |id: &str| ProxyNode {
        id: id.into(),
        name: id.into(),
        enabled: true,
        ..Default::default()
    };
    let mk_sum = |id: &str| NodeSummary {
        id: id.into(),
        sub_id: "sub-1".into(),
        name: id.into(),
        region_code: "TW".into(),
        enabled: true,
        protocol: "vless".into(),
        server: format!("{id}.example.invalid"),
        port: 443,
        multiplier: 1.0,
        is_443_native: true,
        entry_is_cn: Some(false),
        entry_direct_verified: false,
        preaccel_eligible: true,
        preaccel_override: None,
        affinity_relay_ids: Vec::new(),
        chain_dialer: None,
        legacy_dialer_proxy: None,
        raw_ip_version: None,
    };
    let nodes = vec![mk_node("n1"), mk_node("n2"), mk_node("n3")];
    let summaries = vec![mk_sum("n1"), mk_sum("n2"), mk_sum("n3")];
    // Residual `dynamic_filter` + empty `member_node_ids` must NOT expand Manual group to full pool!
    let mut manual_empty_members = manual_group.clone();
    manual_empty_members.member_node_ids.clear();
    assert!(
        collect_enabled_group_member_ids(&manual_empty_members, &nodes).is_empty(),
        "Manual mode must never expand full node pool when member_node_ids is empty"
    );
    assert_eq!(
        collect_enabled_group_member_ids(&manual_group, &nodes),
        vec!["n1".to_string(), "n2".to_string()]
    );

    let slow_receipt = DualProbeReceipt {
        health: DualProbeHealth::FullHealthy(1400),
        primary_ms: Some(1350),
        secondary_ms: Some(1450),
    };
    assert!(
        resolve_chronic_degradation_override_trigger(
            None,
            &MultiGroupMode::Manual,
            false,
            true,
            true,
            true,
            slow_receipt,
            Some(1200.0),
            3,
            true,
            Some(100.0),
            Some(400.0),
            20.0,
        )
        .is_none()
    );

    // 2. `RouteTargetMode::Single` keeps independent_routing non-Manual groups in `failover_groups`,
    //    strictly keeps `primary_gid == None`, and excludes non-independent groups.
    let mut cfg_single = AppConfig::default();
    cfg_single.route_mode = RouteTargetMode::Single;
    cfg_single.active_group_id = Some("grp-normal".into());
    let topo = CompiledRoutingTopology::default();
    let (primary_gid, failover_groups, readonly_groups) = partition_watchdog_groups_for_tick(
        &cfg_single,
        &[
            manual_group.clone(),
            indep_auto.clone(),
            non_indep_auto.clone(),
        ],
        &summaries,
        &topo,
    );
    assert!(primary_gid.is_none(), "Single mode MUST keep primary_gid == None");
    assert_eq!(
        failover_groups.iter().map(|g| g.id.as_str()).collect::<Vec<_>>(),
        vec!["grp-indep"]
    );
    assert_eq!(
        readonly_groups.iter().map(|g| g.id.as_str()).collect::<Vec<_>>(),
        vec!["grp-manual"]
    );
    assert!(watchdog_failover_env_allows_group(
        RouteTargetMode::Single,
        &indep_auto,
        false
    ));
    assert!(!watchdog_failover_env_allows_group(
        RouteTargetMode::Single,
        &non_indep_auto,
        false
    ));
    assert!(watchdog_failover_env_allows_group(
        RouteTargetMode::Single,
        &non_indep_auto,
        true
    ));

    // 3. `bypass_cooldown_on_disconnect == false` & `consecutive_failures` policy:
    //    - Empty `trigger_rules` preserves legacy defaults (`allow_bypass = true`, fallback = 2).
    //    - Explicit `bypass_cooldown_on_disconnect = false` strictly blocks emergency cooldown bypass.
    let mut g_rules = indep_auto.clone();
    assert!(group_allows_disconnect_cooldown_bypass(&g_rules));
    assert_eq!(group_required_consecutive_failures(&g_rules, 2), 2);

    g_rules.trigger_rules = vec![TriggerRule {
        expr: "ok == false".into(),
        consecutive_failures: 3,
        bypass_cooldown_on_disconnect: false,
    }];
    assert!(!group_allows_disconnect_cooldown_bypass(&g_rules));
    assert_eq!(group_required_consecutive_failures(&g_rules, 2), 3);

    g_rules.trigger_rules.push(TriggerRule {
        expr: "latency_ms > 2000".into(),
        consecutive_failures: 1,
        bypass_cooldown_on_disconnect: false,
    });
    assert_eq!(group_required_consecutive_failures(&g_rules, 2), 1);

    // When `allow_disconnect_bypass == false` and `!cooldown_elapsed`, emergency TotalFailure /
    // silent drop / storm / bad-backup escape MUST NOT bypass cooldown!
    let now_cd = Instant::now();
    let (eff_false, escaped_false) = resolve_effective_watchdog_cooldown_elapsed_with_policy(
        false,
        false,
        Some(Duration::from_secs(60)),
        DualProbeHealth::TotalFailure,
        true,
        true,
        0,
        None,
        now_cd,
        false,
    );
    assert_eq!((eff_false, escaped_false), (false, false));

    // Contrast: with `allow_disconnect_bypass == true`, emergency TotalFailure still bypasses.
    let (eff_true, escaped_true) = resolve_effective_watchdog_cooldown_elapsed_with_policy(
        false,
        false,
        Some(Duration::from_secs(60)),
        DualProbeHealth::TotalFailure,
        true,
        true,
        0,
        None,
        now_cd,
        true,
    );
    assert!(eff_true && escaped_true);
    manual_group.trigger_rules = vec![TriggerRule {
        expr: "ok == false".into(),
        consecutive_failures: 2,
        bypass_cooldown_on_disconnect: true,
    }];
    assert!(group_allows_disconnect_cooldown_bypass(&manual_group));
}

#[test]
fn v0328_task2_benchmark_excludes_same_domain_and_departed_and_blocks_8m_ping_pong() {
    use super::policy::prioritize_with_topology_and_pool_and_scores_and_departures;
    use catcloud_core::core_adapter::config_compiler::{
        CompiledDialerBinding, CompiledRoutingTopology,
    };

    let mk_direct = |id: &str, sub: &str, host: &str| ProxyNode {
        id: id.into(),
        name: id.into(),
        sub_id: sub.into(),
        protocol: "trojan".into(),
        server: host.into(),
        port: 443,
        enabled: true,
        multiplier: 1.0,
        preaccel_eligible: true,
        ..Default::default()
    };
    let mk_snap = |id: &str, up: f64, down: f64| {
        let mut s = ProbeSnapshot {
            node_id: id.into(),
            ok: true,
            latency_ms: Some(90.0),
            google_clean: Some(true),
            up_mbps: Some(up),
            down_mbps: Some(down),
            ..Default::default()
        };
        s.per_probe_ok.insert("builtin_upload".into(), true);
        s
    };

    // Reproduce 12-24/25 double-host incident:
    // - Active fails on `2xp.fireduocc.com`.
    // - Same-host peer `tw-same-host` (score 1200) and 8m-recently-departed `hk-ip4` (score 1150)
    //   MUST NOT inflate `best_healthy_score` to crush healthy independent `jp-indep` (score 520).
    // - Even if `jp-indep` were soft-demoted against a higher-score same-sub-diff-host peer,
    //   `jp-indep` (tier 2) still ranks strictly AHEAD of 8m-departed `hk-ip4` (tier 3) and
    //   same-host `tw-same-host` (tier 4)!
    let active = mk_direct("tw-07", "sub-ys", "2xp.fireduocc.com");
    let tw_same = mk_direct("tw-same-host", "sub-ys", "2xp.fireduocc.com");
    let hk_ip4 = mk_direct("hk-ip4", "sub-hk", "hk4.example.invalid");
    let jp_indep = mk_direct("jp-indep", "sub-jp", "jp1.example.invalid");
    let nodes = vec![active.clone(), tw_same, hk_ip4, jp_indep];
    let mut snaps = HashMap::new();
    let mut topology = CompiledRoutingTopology::default();
    for n in &nodes {
        snaps.insert(n.id.clone(), mk_snap(&n.id, 20.0, 80.0));
        topology
            .bindings
            .insert(n.id.clone(), CompiledDialerBinding::GlobalPreAccel);
    }
    let scores = HashMap::from([
        ("tw-same-host".to_string(), 1200.0),
        ("hk-ip4".to_string(), 1150.0),
        ("jp-indep".to_string(), 520.0),
    ]);
    let departures = HashSet::from(["hk-ip4".to_string()]);
    let trigger = WatchdogFailoverTrigger::SilentDropStorm {
        dropped_count: 6,
        prev_established: 6,
        distinct_procs: 2,
        strikes_in_window: 1,
    };

    let ordered = prioritize_with_topology_and_pool_and_scores_and_departures(
        vec![
            ("tw-same-host".into(), 0u8),
            ("hk-ip4".into(), 0u8),
            ("jp-indep".into(), 0u8),
        ],
        &active,
        &nodes,
        &snaps,
        &[],
        trigger,
        true,
        6,
        &topology,
        &[],
        None,
        Instant::now(),
        Some(&scores),
        Some(&departures),
    );
    assert_eq!(
        ordered,
        vec!["jp-indep", "tw-same-host", "hk-ip4"],
        "healthy independent jp-indep must NOT be crushed by same-host or 8m-departed high scores, and 8m-departed hk-ip4 yields behind un-departed peers"
    );

    // P1-5: An 8m-recently-departed node with historical `upload_tier = 0` MUST strictly rank
    // AFTER a healthy un-departed standby even when that standby has `upload_tier = 1` (e.g.
    // untested upload), eliminating 8m ping-pong bounce-backs; meanwhile when ALL candidates are
    // recently departed, ordering gracefully falls back by `upload_tier` / `provider_and_departure_tier`.
    let mut snaps_tier1 = snaps.clone();
    if let Some(s) = snaps_tier1.get_mut("jp-indep") {
        s.up_mbps = None;
        s.per_probe_ok.remove("builtin_upload");
    }
    let ordered_tier1 = prioritize_with_topology_and_pool_and_scores_and_departures(
        vec![("hk-ip4".into(), 0u8), ("jp-indep".into(), 0u8)],
        &active,
        &nodes,
        &snaps_tier1,
        &[],
        trigger,
        true,
        6,
        &topology,
        &[],
        None,
        Instant::now(),
        Some(&scores),
        Some(&departures),
    );
    assert_eq!(
        ordered_tier1,
        vec!["jp-indep", "hk-ip4"],
        "healthy un-departed upload_tier=1 jp-indep must strictly beat 8m-departed upload_tier=0 hk-ip4"
    );

    // Slow/untested un-departed independent node still does NOT jump ahead of an un-departed
    // healthy fast peer on provider label alone (`provider_penalty` stays after `upload_tier`).
    let ordered_un_departed_tiers = prioritize_with_topology_and_pool_and_scores_and_departures(
        vec![("jp-indep".into(), 0u8), ("tw-same-host".into(), 0u8)],
        &active,
        &nodes,
        &snaps_tier1,
        &[],
        trigger,
        true,
        6,
        &topology,
        &[],
        None,
        Instant::now(),
        Some(&scores),
        None,
    );
    assert_eq!(
        ordered_un_departed_tiers,
        vec!["tw-same-host", "jp-indep"],
        "untested upload_tier=1 peer must not jump ahead of un-departed fast upload_tier=0 peer"
    );

    // All-departed fallback: no deadlock, independent hk-ip4 beats same-host tw-same-host.
    let all_departed = HashSet::from([
        "hk-ip4".to_string(),
        "tw-same-host".to_string(),
        "jp-indep".to_string(),
    ]);
    let ordered_all_dep = prioritize_with_topology_and_pool_and_scores_and_departures(
        vec![
            ("tw-same-host".into(), 0u8),
            ("hk-ip4".into(), 0u8),
            ("jp-indep".into(), 0u8),
        ],
        &active,
        &nodes,
        &snaps,
        &[],
        trigger,
        true,
        6,
        &topology,
        &[],
        None,
        Instant::now(),
        Some(&scores),
        Some(&all_departed),
    );
    assert_eq!(
        ordered_all_dep.last().map(String::as_str),
        Some("tw-same-host"),
        "when all peers are recently departed, independent peers still beat same-host fallback"
    );
}

#[test]
fn v0328_task3_fast_clean_standby_rejects_same_physical_host_shared_front_and_recent_departures() {
    use super::policy::has_verified_fast_clean_standby_with_topology;
    use catcloud_core::core_adapter::config_compiler::{
        CompiledDialerBinding, CompiledRoutingTopology,
    };
    use catcloud_core::models::ChainDialerTarget;

    let now_utc = chrono::Utc::now();
    let fresh_ts = (now_utc - chrono::Duration::minutes(2)).to_rfc3339();
    let mk_direct = |id: &str, sub: &str, host: &str| ProxyNode {
        id: id.into(),
        name: id.into(),
        sub_id: sub.into(),
        protocol: "trojan".into(),
        server: host.into(),
        port: 443,
        enabled: true,
        ..Default::default()
    };
    let mk_chain = |id: &str, sub: &str, host: &str, front_id: &str| ProxyNode {
        id: id.into(),
        name: id.into(),
        sub_id: sub.into(),
        protocol: "socks5".into(),
        server: host.into(),
        port: 1080,
        enabled: true,
        chain_dialer: Some(ChainDialerTarget::Node {
            node_id: front_id.into(),
        }),
        ..Default::default()
    };
    let mk_fast_snap = |id: &str| {
        let mut s = ProbeSnapshot {
            node_id: id.into(),
            tested_at: fresh_ts.clone(),
            ok: true,
            latency_ms: Some(80.0),
            google_clean: Some(true),
            up_mbps: Some(25.0),
            down_mbps: Some(100.0),
            ..Default::default()
        };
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

    // Active `tw-07` on `2xp.fireduocc.com`, clone `tw-07-copy` on DIFFERENT sub yet SAME physical host!
    let active = mk_direct("tw-07", "sub-a", "2xp.fireduocc.com");
    let same_host_clone = mk_direct("tw-07-copy", "sub-b", " 2XP.FIREDUOCC.COM ");
    let indep_departed = mk_direct("hk-departed", "sub-c", "hk4.example.invalid");
    let indep_clean = mk_direct("jp-clean", "sub-d", "jp1.example.invalid");
    let front_shared = mk_direct("front-shared", "sub-f", "shared-front.example.invalid");
    let chain_active = mk_chain("chain-a", "sub-c1", "land-a.example.invalid", "front-shared");
    let chain_same_front = mk_chain("chain-b", "sub-c2", "land-b.example.invalid", "front-shared");

    let all_nodes = vec![
        active.clone(),
        same_host_clone.clone(),
        indep_departed.clone(),
        indep_clean.clone(),
        front_shared.clone(),
        chain_active.clone(),
        chain_same_front.clone(),
    ];
    let mut snaps = HashMap::new();
    let mut topo = CompiledRoutingTopology::default();
    for n in &all_nodes {
        snaps.insert(n.id.clone(), mk_fast_snap(&n.id));
        let binding = if n.chain_dialer.is_some() {
            CompiledDialerBinding::ChainNode {
                node_id: "front-shared".into(),
                proxy_name: "front-shared".into(),
            }
        } else {
            CompiledDialerBinding::GlobalPreAccel
        };
        topo.bindings.insert(n.id.clone(), binding);
    }

    let mk_group = |members: &[&str], active_id: &str| MultiGroup {
        id: "grp-standby".into(),
        name: "台湾多选组".into(),
        mode: MultiGroupMode::StickyBest,
        member_node_ids: members.iter().map(|s| (*s).to_string()).collect(),
        active_node_id: Some(active_id.to_string()),
        ..Default::default()
    };

    let pool = NodeHealthPool::new();
    let empty_cd = HashSet::new();
    let recent_dep = HashSet::from(["hk-departed".to_string()]);
    let protected = vec!["google_clean".to_string()];
    let now_inst = Instant::now();

    // 1. Same physical host clone across different subscription -> MUST return false!
    let grp_clone = mk_group(&["tw-07", "tw-07-copy"], "tw-07");
    assert!(!has_verified_fast_clean_standby_with_topology(
        &grp_clone,
        &active.id,
        &[active.clone(), same_host_clone.clone()],
        &all_nodes,
        &snaps,
        &protected,
        60,
        &empty_cd,
        Some(&recent_dep),
        &pool,
        &topo,
        &[],
        now_inst,
        now_utc,
    ));

    // 2. Only standby is in 10m `recent_failover_departures` -> MUST return false!
    let grp_dep = mk_group(&["tw-07", "hk-departed"], "tw-07");
    assert!(!has_verified_fast_clean_standby_with_topology(
        &grp_dep,
        &active.id,
        &[active.clone(), indep_departed.clone()],
        &all_nodes,
        &snaps,
        &protected,
        60,
        &empty_cd,
        Some(&recent_dep),
        &pool,
        &topo,
        &[],
        now_inst,
        now_utc,
    ));

    // 3. Chain landing peers sharing physical entry `front-shared` -> MUST return false!
    let grp_chain = mk_group(&["chain-a", "chain-b"], "chain-a");
    assert!(!has_verified_fast_clean_standby_with_topology(
        &grp_chain,
        &chain_active.id,
        &[chain_active.clone(), chain_same_front.clone()],
        &all_nodes,
        &snaps,
        &protected,
        60,
        &empty_cd,
        None,
        &pool,
        &topo,
        &[],
        now_inst,
        now_utc,
    ));

    // 4. True independent fast clean standby `jp-clean` -> MUST return true!
    let grp_indep = mk_group(&["tw-07", "tw-07-copy", "hk-departed", "jp-clean"], "tw-07");
    let active_id = active.id.clone();
    assert!(has_verified_fast_clean_standby_with_topology(
        &grp_indep,
        &active_id,
        &[active.clone(), same_host_clone, indep_departed, indep_clean.clone()],
        &all_nodes,
        &snaps,
        &protected,
        60,
        &empty_cd,
        Some(&recent_dep),
        &pool,
        &topo,
        &[],
        now_inst,
        now_utc,
    ));

    // 5. P2-3: Unknown fault domains (missing active node in `all_nodes`, unknown active host,
    //    or unknown candidate entry host / unresolved chain front) MUST NOT pass as verified
    //    independent fast-clean standbys.
    assert!(
        !has_verified_fast_clean_standby_with_topology(
            &grp_indep,
            "missing-active-node",
            &[indep_clean.clone()],
            &[indep_clean.clone()],
            &snaps,
            &protected,
            60,
            &empty_cd,
            None,
            &pool,
            &topo,
            &[],
            now_inst,
            now_utc,
        ),
        "missing active_node in all_nodes must fail closed (never skip fault-domain check)"
    );

    let unknown_cand = mk_direct("sg-unknown", "sub-sg", "");
    let mut snaps_unknown = snaps.clone();
    snaps_unknown.insert("sg-unknown".into(), mk_fast_snap("sg-unknown"));
    let grp_unknown_cand = mk_group(&["tw-07", "sg-unknown"], "tw-07");
    let mut topo_unknown = topo.clone();
    topo_unknown
        .bindings
        .insert("sg-unknown".into(), CompiledDialerBinding::GlobalPreAccel);
    assert!(
        !has_verified_fast_clean_standby_with_topology(
            &grp_unknown_cand,
            &active_id,
            &[active.clone(), unknown_cand.clone()],
            &[active.clone(), unknown_cand],
            &snaps_unknown,
            &protected,
            60,
            &empty_cd,
            None,
            &pool,
            &topo_unknown,
            &[],
            now_inst,
            now_utc,
        ),
        "candidate with unknown physical entry domain must fail closed"
    );

    let unknown_active = mk_direct("tw-unknown", "sub-a", "");
    let grp_unknown_active = mk_group(&["tw-unknown", "jp-clean"], "tw-unknown");
    topo_unknown
        .bindings
        .insert("tw-unknown".into(), CompiledDialerBinding::GlobalPreAccel);
    assert!(
        !has_verified_fast_clean_standby_with_topology(
            &grp_unknown_active,
            "tw-unknown",
            &[unknown_active.clone(), indep_clean.clone()],
            &[unknown_active, indep_clean],
            &snaps,
            &protected,
            60,
            &empty_cd,
            None,
            &pool,
            &topo_unknown,
            &[],
            now_inst,
            now_utc,
        ),
        "active node with unknown physical entry domain must fail closed"
    );
}

#[test]
fn v0328_task4_storm_75m_long_window_triggers_on_third_19m_spaced_wave_while_preserving_15m_guard() {
    use super::policy::evaluate_storm_assisted_tick_with_context;

    let t0 = Instant::now();
    let mk_alert = |at: Instant| SessionStormAlert {
        group_name: "台湾多选组".to_string(),
        burst_count: 8,
        window_secs: 10,
        triggered_at: at,
        severe_session_create: false,
    };
    let mut strikes: VecDeque<Instant> = VecDeque::new();
    let mut consec_fail = 0u32;
    let mut consec_deg = 0u32;

    // Wave 1 (0m): 1/2 short, 1/3 long -> HoldStormFirstStrike.
    let a1 = mk_alert(t0);
    let d1 = evaluate_storm_assisted_tick_with_context(
        DualProbeHealth::FullHealthy(95),
        Some(&a1),
        &mut consec_fail,
        &mut consec_deg,
        2,
        true,
        false,
        &mut strikes,
        t0,
    );
    assert_eq!(
        d1,
        WatchdogTickDecision::HoldStormFirstStrike {
            burst_count: 8,
            window_secs: 10,
            strikes: 1,
        }
    );
    assert_eq!(strikes.len(), 1);

    // Wave 2 (+19m > 15m): 1/2 short, 2/3 long -> MUST still HoldStormFirstStrike (15m guard preserved!).
    let t2 = t0 + Duration::from_secs(19 * 60);
    let a2 = mk_alert(t2);
    let d2 = evaluate_storm_assisted_tick_with_context(
        DualProbeHealth::FullHealthy(95),
        Some(&a2),
        &mut consec_fail,
        &mut consec_deg,
        2,
        true,
        false,
        &mut strikes,
        t2,
    );
    assert_eq!(
        d2,
        WatchdogTickDecision::HoldStormFirstStrike {
            burst_count: 8,
            window_secs: 10,
            strikes: 1,
        }
    );
    assert_eq!(strikes.len(), 2);

    // Wave 3 (+38m <= 75m): 1/2 short, 3/3 long -> Trigger(RepeatedSessionStorm { strikes_in_window: 3 })!
    let t3 = t0 + Duration::from_secs(38 * 60);
    let a3 = mk_alert(t3);
    let d3 = evaluate_storm_assisted_tick_with_context(
        DualProbeHealth::FullHealthy(95),
        Some(&a3),
        &mut consec_fail,
        &mut consec_deg,
        2,
        true,
        false,
        &mut strikes,
        t3,
    );
    assert_eq!(
        d3,
        WatchdogTickDecision::Trigger(WatchdogFailoverTrigger::RepeatedSessionStorm {
            burst_count: 8,
            window_secs: 10,
            strikes_in_window: 3,
        })
    );

    // Separate timeline where wave 1 expires (>75m) before wave 3 arrives (0m -> 40m -> 78m): still holds!
    let mut exp_strikes: VecDeque<Instant> = VecDeque::new();
    let mut exp_fail = 0u32;
    let mut exp_deg = 0u32;
    let ea1 = mk_alert(t0);
    let _ = evaluate_storm_assisted_tick_with_context(
        DualProbeHealth::FullHealthy(95),
        Some(&ea1),
        &mut exp_fail,
        &mut exp_deg,
        2,
        true,
        false,
        &mut exp_strikes,
        t0,
    );
    let te2 = t0 + Duration::from_secs(40 * 60);
    let ea2 = mk_alert(te2);
    let _ = evaluate_storm_assisted_tick_with_context(
        DualProbeHealth::FullHealthy(95),
        Some(&ea2),
        &mut exp_fail,
        &mut exp_deg,
        2,
        true,
        false,
        &mut exp_strikes,
        te2,
    );
    let te3 = t0 + Duration::from_secs(78 * 60);
    let ea3 = mk_alert(te3);
    let d_exp = evaluate_storm_assisted_tick_with_context(
        DualProbeHealth::FullHealthy(95),
        Some(&ea3),
        &mut exp_fail,
        &mut exp_deg,
        2,
        true,
        false,
        &mut exp_strikes,
        te3,
    );
    assert_eq!(
        d_exp,
        WatchdogTickDecision::HoldStormFirstStrike {
            burst_count: 8,
            window_secs: 10,
            strikes: 1,
        }
    );
    assert_eq!(exp_strikes.len(), 2);
}

#[test]
fn web_captcha_candidate_never_outranks_fully_clean_peer_under_watchdog_prioritization() {
    let active = ProxyNode {
        id: "active-tw".to_string(),
        sub_id: "sub-a".to_string(),
        name: "TW Active".to_string(),
        server: "a.example.com".to_string(),
        port: 443,
        protocol: "anytls".to_string(),
        enabled: true,
        ..Default::default()
    };
    // Same subscription as active (higher provider_penalty = 1) & lower upload, yet fully clean.
    let clean_peer = ProxyNode {
        id: "clean-same-sub".to_string(),
        sub_id: "sub-a".to_string(),
        name: "TW Clean".to_string(),
        server: "b.example.com".to_string(),
        port: 443,
        protocol: "anytls".to_string(),
        enabled: true,
        ..Default::default()
    };
    // Cross-subscription (provider_penalty = 0) & much higher upload, but hitting Gemini web /sorry CAPTCHA.
    let captcha_cross_sub = ProxyNode {
        id: "captcha-cross-sub".to_string(),
        sub_id: "sub-b".to_string(),
        name: "TW HiNet".to_string(),
        server: "c.example.com".to_string(),
        port: 443,
        protocol: "ss".to_string(),
        enabled: true,
        ..Default::default()
    };
    let nodes = vec![active.clone(), clean_peer.clone(), captcha_cross_sub.clone()];
    let mut snaps = HashMap::new();
    let fresh_ts = chrono::Utc::now().to_rfc3339();
    let mut clean_snap = ProbeSnapshot {
        node_id: clean_peer.id.clone(),
        ok: true,
        up_mbps: Some(8.0),
        down_mbps: Some(12.0),
        latency_ms: Some(120.0),
        google_clean: Some(true),
        yt_gl: Some("TW".to_string()),
        ip_risk_level: Some("clean".to_string()),
        tested_at: fresh_ts.clone(),
        ..Default::default()
    };
    clean_snap.unlocked_sites.insert("gemini".to_string(), true);
    snaps.insert(clean_peer.id.clone(), clean_snap);

    let mut captcha_snap = ProbeSnapshot {
        node_id: captcha_cross_sub.id.clone(),
        ok: true,
        up_mbps: Some(40.0),
        down_mbps: Some(60.0),
        latency_ms: Some(60.0),
        google_clean: Some(true),
        yt_gl: Some("TW".to_string()),
        ip_risk_level: Some("clean".to_string()),
        tested_at: fresh_ts,
        ..Default::default()
    };
    captcha_snap.unlocked_sites.insert("gemini".to_string(), false);
    captcha_snap.per_probe_detail.insert(
        "builtin_unlock_gemini".to_string(),
        "semantic_gemini: unlocked=false, reason=gemini_or_antigravity_blocked, app=blocked(status=302,url=true,body=false), app_redirect_kind=sorry_captcha, cloudcode=ok(status=401), google_clean=true, yt_gl=TW, cf_loc=TW, ip_risk=clean, flags=[], asn=AS3462".to_string(),
    );
    snaps.insert(captcha_cross_sub.id.clone(), captcha_snap);

    // Even under RepeatedSessionStorm (which strongly favors cross-provider & high upload),
    // `web_captcha` sits in the outer safety stratum so fully clean ALWAYS beats web-CAPTCHA.
    let topo = catcloud_core::core_adapter::config_compiler::CompiledRoutingTopology::default();
    let prioritized = super::policy::prioritize_with_topology(
        vec![
            (captcha_cross_sub.id.clone(), 0),
            (clean_peer.id.clone(), 0),
        ],
        &active,
        &nodes,
        &snaps,
        &[],
        WatchdogFailoverTrigger::RepeatedSessionStorm {
            burst_count: 8,
            window_secs: 10,
            strikes_in_window: 2,
        },
        false,
        4,
        &topo,
        &[],
    );
    assert_eq!(
        prioritized,
        vec![clean_peer.id.clone(), captcha_cross_sub.id.clone()],
        "fully clean candidate MUST outrank cross-sub high-upload web-CAPTCHA peer"
    );
}

#[test]
fn stage48_b1_b2_normalized_host_fault_domain_chained_fallback_and_same_sub_5pct_tiebreak() {
    use catcloud_core::core_adapter::config_compiler::{
        CompiledDialerBinding, CompiledRoutingTopology,
    };
    use catcloud_core::models::ChainDialerTarget;
    use super::policy::{
        has_verified_fast_clean_standby_with_topology,
        prioritize_with_topology_and_pool_and_scores,
    };

    let now_utc = chrono::Utc::now();
    let fresh_ts = (now_utc - chrono::Duration::minutes(2)).to_rfc3339();
    let mk_direct = |id: &str, sub: &str, host: &str| ProxyNode {
        id: id.into(),
        name: id.into(),
        sub_id: sub.into(),
        protocol: "anytls".into(),
        server: host.into(),
        port: 443,
        enabled: true,
        multiplier: 1.0,
        preaccel_eligible: true,
        ..Default::default()
    };
    let mk_chain = |id: &str, sub: &str, host: &str, front_id: &str| ProxyNode {
        id: id.into(),
        name: id.into(),
        sub_id: sub.into(),
        protocol: "socks5".into(),
        server: host.into(),
        port: 1080,
        enabled: true,
        multiplier: 1.0,
        preaccel_eligible: false,
        chain_dialer: Some(ChainDialerTarget::Node {
            node_id: front_id.into(),
        }),
        ..Default::default()
    };
    let mk_fast_snap = |id: &str| {
        let mut s = ProbeSnapshot {
            node_id: id.into(),
            tested_at: fresh_ts.clone(),
            ok: true,
            latency_ms: Some(85.0),
            google_clean: Some(true),
            up_mbps: Some(25.0),
            down_mbps: Some(100.0),
            ..Default::default()
        };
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

    // 1. Host normalization: trailing dot, mixed case, and IPv6 bracket variants collide in
    //    the same physical fault domain (`provider_penalty = 3`) and rank behind an independent
    //    healthy chain.
    let active_fqdn = mk_direct("active-fqdn", "sub-a", " Edge-A.Example.Test. ");
    let same_host_fqdn = mk_direct("same-host-fqdn", "sub-b", "edge-a.example.test");
    let active_v6 = mk_direct("active-v6", "sub-a", "[2001:DB8::1]");
    let same_host_v6 = mk_direct("same-host-v6", "sub-b", "2001:db8::1");
    let same_sub_diff_host = mk_direct("same-sub-diff-host", "sub-a", "edge-b.example.test");
    let cross_sub_direct = mk_direct("cross-sub-direct", "sub-c", "edge-c.example.test");
    let soft_demoted_indep = mk_direct("soft-demoted-indep", "sub-d", "edge-d.example.test");
    let front_indep = mk_direct("front-indep", "sub-front", "front-indep.example.test");
    let front_alt = mk_direct("front-alt", "sub-front-alt", "front-alt.example.test");
    let indep_chain = mk_chain("indep-chain", "sub-chain", "land-a.example.test", "front-indep");
    let active_chain = mk_chain("active-chain", "sub-chain-0", "land-0.example.test", "front-alt");

    let nodes = vec![
        active_fqdn.clone(),
        same_host_fqdn.clone(),
        active_v6.clone(),
        same_host_v6.clone(),
        same_sub_diff_host.clone(),
        cross_sub_direct.clone(),
        soft_demoted_indep.clone(),
        front_indep.clone(),
        front_alt.clone(),
        indep_chain.clone(),
        active_chain.clone(),
    ];
    let mut snaps = HashMap::new();
    let mut topology = CompiledRoutingTopology::default();
    for n in &nodes {
        snaps.insert(n.id.clone(), mk_fast_snap(&n.id));
        topology.node_names.insert(n.id.clone(), n.name.clone());
        let b = match &n.chain_dialer {
            Some(ChainDialerTarget::Node { node_id }) => CompiledDialerBinding::ChainNode {
                node_id: node_id.clone(),
                proxy_name: node_id.clone(),
            },
            _ => CompiledDialerBinding::GlobalPreAccel,
        };
        topology.bindings.insert(n.id.clone(), b);
    }

    let storm = WatchdogFailoverTrigger::RepeatedSessionStorm {
        burst_count: 8,
        window_secs: 10,
        strikes_in_window: 2,
    };
    let v6_scores = HashMap::from([
        ("same-host-v6".to_string(), 960.0),
        ("indep-chain".to_string(), 900.0),
    ]);
    let ordered_v6 = prioritize_with_topology_and_pool_and_scores(
        vec![("same-host-v6".into(), 0), ("indep-chain".into(), 0)],
        &active_v6,
        &nodes,
        &snaps,
        &[],
        storm,
        true,
        6,
        &topology,
        &[],
        None,
        Instant::now(),
        Some(&v6_scores),
    );
    assert_eq!(
        ordered_v6,
        vec!["indep-chain", "same-host-v6"],
        "bracketed vs unbracketed IPv6 must normalize into the same physical fault domain"
    );

    // 2. Four-class ordering + secondary 5% `same_sub` tie-break:
    //    (a) Score gap > 5% (960 vs 820 = 14.6%): high-score same-sub different-host direct beats
    //        lower-score cross-sub direct; full order is:
    //        same-sub-diff-host > cross-sub-direct > indep-chain > soft-demoted-indep > same-host-fqdn.
    let scores_wide_gap = HashMap::from([
        ("same-sub-diff-host".to_string(), 960.0),
        ("cross-sub-direct".to_string(), 820.0),
        ("indep-chain".to_string(), 880.0),
        ("soft-demoted-indep".to_string(), 450.0), // < 55% of 960 -> soft demoted (tier 2)
        ("same-host-fqdn".to_string(), 990.0),
    ]);
    let ranked_wide = vec![
        ("same-host-fqdn".into(), 0u8),
        ("same-sub-diff-host".into(), 0u8),
        ("indep-chain".into(), 0u8),
        ("cross-sub-direct".into(), 0u8),
        ("soft-demoted-indep".into(), 0u8),
    ];
    let ordered_wide = prioritize_with_topology_and_pool_and_scores(
        ranked_wide.clone(),
        &active_fqdn,
        &nodes,
        &snaps,
        &[],
        storm,
        true,
        6,
        &topology,
        &[],
        None,
        Instant::now(),
        Some(&scores_wide_gap),
    );
    assert_eq!(
        ordered_wide,
        vec![
            "same-sub-diff-host",
            "cross-sub-direct",
            "indep-chain",
            "soft-demoted-indep",
            "same-host-fqdn",
        ]
    );

    //    (b) Score gap <= 5% (960 vs 920 = 4.17%): secondary `same_sub` tie-break lifts cross-sub
    //        direct ahead of same-sub different-host direct, while preserving chained fallback order.
    let mut scores_tight_gap = scores_wide_gap.clone();
    scores_tight_gap.insert("cross-sub-direct".to_string(), 920.0);
    let ordered_tight = prioritize_with_topology_and_pool_and_scores(
        ranked_wide.clone(),
        &active_fqdn,
        &nodes,
        &snaps,
        &[],
        storm,
        true,
        6,
        &topology,
        &[],
        None,
        Instant::now(),
        Some(&scores_tight_gap),
    );
    assert_eq!(
        ordered_tight,
        vec![
            "cross-sub-direct",
            "same-sub-diff-host",
            "indep-chain",
            "soft-demoted-indep",
            "same-host-fqdn",
        ]
    );

    //    (c) `diversify = false` (`SustainedDegraded`): all healthy direct peers stay strictly
    //        ahead of healthy chained landings (`is_chained == false < true`).
    let ordered_non_div = prioritize_with_topology_and_pool_and_scores(
        vec![
            ("indep-chain".into(), 0u8),
            ("same-sub-diff-host".into(), 0u8),
            ("cross-sub-direct".into(), 0u8),
        ],
        &active_fqdn,
        &nodes,
        &snaps,
        &[],
        WatchdogFailoverTrigger::SustainedDegraded {
            degraded_rounds: 3,
            failed_source: "Google",
        },
        true,
        6,
        &topology,
        &[],
        None,
        Instant::now(),
        Some(&scores_wide_gap),
    );
    assert_eq!(
        ordered_non_div,
        vec!["same-sub-diff-host", "cross-sub-direct", "indep-chain"]
    );

    // 3. Standby gate: mixed (non-all-chained) group skips bound chain `indep-chain` as fast
    //    clean standby, whereas an all-chained group still accepts an independent healthy chain.
    let pool = NodeHealthPool::new();
    let empty_cd = HashSet::new();
    let protected = vec!["google_clean".to_string()];
    let now_inst = Instant::now();
    let mixed_group = MultiGroup {
        id: "grp-mixed".into(),
        name: "混合组".into(),
        mode: MultiGroupMode::StickyBest,
        member_node_ids: vec!["active-fqdn".into(), "indep-chain".into()],
        active_node_id: Some("active-fqdn".into()),
        ..Default::default()
    };
    assert!(
        !has_verified_fast_clean_standby_with_topology(
            &mixed_group,
            "active-fqdn",
            &[active_fqdn.clone(), indep_chain.clone()],
            &nodes,
            &snaps,
            &protected,
            60,
            &empty_cd,
            None,
            &pool,
            &topology,
            &[],
            now_inst,
            now_utc,
        ),
        "mixed group must not treat a bound chain landing as a fast-clean direct standby"
    );
    let pure_chain_group = MultiGroup {
        id: "grp-pure-chain".into(),
        name: "纯链式组".into(),
        mode: MultiGroupMode::StickyBest,
        member_node_ids: vec!["active-chain".into(), "indep-chain".into()],
        active_node_id: Some("active-chain".into()),
        ..Default::default()
    };
    assert!(
        has_verified_fast_clean_standby_with_topology(
            &pure_chain_group,
            "active-chain",
            &[active_chain.clone(), indep_chain.clone()],
            &nodes,
            &snaps,
            &protected,
            60,
            &empty_cd,
            None,
            &pool,
            &topology,
            &[],
            now_inst,
            now_utc,
        ),
        "pure-chain group must still accept an independent healthy chain standby"
    );

    // 4. Trace attribution covers `web_captcha`, `is_chained`, 5% `same_sub` tie-break, and
    //    `ChronicDialDrip` labels accurately.
    let captcha_node = mk_direct("captcha-node", "sub-cap", "cap.example.test");
    let mut trace_nodes = nodes.clone();
    trace_nodes.push(captcha_node.clone());
    let mut trace_snaps = snaps.clone();
    let mut cap_snap = mk_fast_snap("captcha-node");
    cap_snap.unlocked_sites.insert("gemini".into(), false);
    cap_snap.per_probe_detail.insert(
        "builtin_unlock_gemini".into(),
        "semantic_gemini: unlocked=false, reason=gemini_or_antigravity_blocked, app=blocked(status=302,url=true,body=false), app_redirect_kind=sorry_captcha, cloudcode=ok(status=401), google_clean=true, yt_gl=TW, cf_loc=TW, ip_risk=clean, flags=[], asn=AS64512"
            .into(),
    );
    trace_snaps.insert("captcha-node".into(), cap_snap);
    let mut trace_topo = topology.clone();
    trace_topo
        .node_names
        .insert("captcha-node".into(), "captcha-node".into());
    trace_topo
        .bindings
        .insert("captcha-node".into(), CompiledDialerBinding::GlobalPreAccel);
    let member_ids: Vec<String> = vec![
        "active-fqdn".into(),
        "cross-sub-direct".into(),
        "same-sub-diff-host".into(),
        "indep-chain".into(),
        "same-host-fqdn".into(),
        "captcha-node".into(),
    ];
    let trace_group = MultiGroup {
        id: "grp-trace-b12".into(),
        name: "归因测试组".into(),
        mode: MultiGroupMode::StickyBest,
        member_node_ids: member_ids.clone(),
        active_node_id: Some("active-fqdn".into()),
        ..Default::default()
    };
    let eff_ids: HashSet<String> = member_ids.iter().cloned().collect();
    let ranked_map: HashMap<String, u8> = member_ids.iter().map(|id| (id.clone(), 0u8)).collect();
    let trace_ctx = WatchdogTraceContext {
        trigger: WatchdogFailoverTrigger::ChronicDialDrip {
            error_count: 18,
            distinct_minutes: 5,
            window_secs: 600,
        },
        preaccel_active: true,
        enabled_relays: &[],
        topology: &trace_topo,
        groups: &[trace_group.clone()],
        effective_node_ids: &eff_ids,
        ranked_buckets: &ranked_map,
        shortlisted_candidate_ids: &eff_ids,
        recent_failover_departures: None,
    };
    let traces = build_watchdog_candidate_traces_with_context(
        &trace_group,
        &trace_nodes,
        &trace_snaps,
        &pool,
        now_inst,
        "active-fqdn",
        &HashSet::new(),
        &[(
            ("cross-sub-direct".into(), "cross-sub-direct".into()),
            DualProbeHealth::FullHealthy(85),
        )],
        None,
        Some("cross-sub-direct"),
        Some(&trace_ctx),
    );
    let reason = |id: &str| traces.iter().find(|t| t.node_id == id).unwrap().reason.clone();
    assert!(
        reason("captcha-node").contains("风控验证码"),
        "expected web_captcha attribution, got: {}",
        reason("captcha-node")
    );
    assert!(
        reason("indep-chain").contains("链式落地节点仅作末位兜底"),
        "expected chained fallback attribution, got: {}",
        reason("indep-chain")
    );
    assert!(
        reason("same-sub-diff-host").contains("同订阅且分差在 5% 内")
            && reason("same-sub-diff-host").contains("慢性掉线避险"),
        "expected 5% same_sub tie-break attribution, got: {}",
        reason("same-sub-diff-host")
    );
    assert!(
        reason("same-host-fqdn").contains("同入口主机")
            && reason("same-host-fqdn").contains("慢性掉线避险"),
        "expected same-host ChronicDialDrip attribution, got: {}",
        reason("same-host-fqdn")
    );
}

#[test]
fn stage48_b3_chronic_dial_drip_trigger_policy_filter_and_10m_anti_pingpong() {
    use catcloud_core::core_adapter::config_compiler::{
        CompiledDialerBinding, CompiledRoutingTopology,
    };
    use super::policy::{
        evaluate_pre_switch_gate_for_trigger_with_strict,
        filter_chronic_drip_independent_candidates,
        prioritize_with_topology_and_pool_and_scores_and_departures,
    };

    let trigger = WatchdogFailoverTrigger::ChronicDialDrip {
        error_count: 20,
        distinct_minutes: 6,
        window_secs: 600,
    };
    // 1. Graceful connection preservation even under ForceCloseOld; never REJECT; strict clean gate.
    assert_eq!(
        resolve_effective_watchdog_switch_close_policy(trigger, &SwitchMode::ForceCloseOld, false),
        (Some(false), true)
    );
    assert!(!trigger_allows_strict_circuit_break_reject(trigger, true));
    assert!(!trigger_allows_strict_circuit_break_reject(trigger, false));
    assert_eq!(
        evaluate_pre_switch_gate_for_trigger_with_strict(
            trigger,
            false,
            &PreSwitchVerifyOutcome::Inconclusive {
                reason: "timeout".into(),
            },
        ),
        PreSwitchGateAction::RejectInconclusiveStrict
    );
    let trigger_reason = format_trigger_reason(trigger);
    assert!(
        trigger_reason.contains("慢性持续掉线")
            && trigger_reason.contains("跨 6 个独立分钟累计 20 次"),
        "unexpected ChronicDialDrip trigger reason: {trigger_reason}"
    );

    // 2. Hard fault-domain filter drops same-host (including normalized case/dot variants) and
    //    unknown-domain candidates while retaining both cross-sub and same-sub independent hosts.
    let mk_node = |id: &str, sub: &str, host: &str| ProxyNode {
        id: id.into(),
        name: id.into(),
        sub_id: sub.into(),
        protocol: "trojan".into(),
        server: host.into(),
        port: 443,
        enabled: true,
        ..Default::default()
    };
    let active = mk_node("active-tw", "sub-a", "2xp.example.test.");
    let same_host_variant = mk_node("same-host-variant", "sub-b", "2XP.EXAMPLE.TEST");
    let unknown_host = mk_node("unknown-host", "sub-c", "");
    let same_sub_indep = mk_node("same-sub-indep", "sub-a", "alt-a.example.test");
    let cross_sub_indep = mk_node("cross-sub-indep", "sub-d", "alt-d.example.test");
    let departed_fast = mk_node("departed-fast", "sub-e", "alt-e.example.test");
    let all_nodes = vec![
        active.clone(),
        same_host_variant,
        unknown_host,
        same_sub_indep,
        cross_sub_indep,
        departed_fast,
    ];
    let mut topo = CompiledRoutingTopology::default();
    let mut snaps = HashMap::new();
    for n in &all_nodes {
        topo.bindings
            .insert(n.id.clone(), CompiledDialerBinding::GlobalPreAccel);
        snaps.insert(
            n.id.clone(),
            ProbeSnapshot {
                node_id: n.id.clone(),
                ok: true,
                latency_ms: Some(80.0),
                google_clean: Some(true),
                up_mbps: Some(25.0),
                down_mbps: Some(100.0),
                ..Default::default()
            },
        );
    }

    let filtered = filter_chronic_drip_independent_candidates(
        vec![
            ("same-host-variant".into(), 0),
            ("unknown-host".into(), 0),
            ("same-sub-indep".into(), 0),
            ("cross-sub-indep".into(), 0),
            ("departed-fast".into(), 0),
        ],
        &active,
        &all_nodes,
        &topo,
        &[],
    );
    let filtered_ids: Vec<&str> = filtered.iter().map(|(id, _)| id.as_str()).collect();
    assert_eq!(
        filtered_ids,
        vec!["same-sub-indep", "cross-sub-indep", "departed-fast"],
        "chronic drip filter must drop same-host variants and unknown domains"
    );

    // 3. 10m anti-ping-pong departure shield pushes recently departed high-score peer behind
    //    un-departed independent standbys under ChronicDialDrip.
    let scores = HashMap::from([
        ("departed-fast".to_string(), 1100.0),
        ("same-sub-indep".to_string(), 850.0),
        ("cross-sub-indep".to_string(), 840.0),
    ]);
    let departures = HashSet::from(["departed-fast".to_string()]);
    let ordered = prioritize_with_topology_and_pool_and_scores_and_departures(
        filtered,
        &active,
        &all_nodes,
        &snaps,
        &[],
        trigger,
        true,
        3,
        &topo,
        &[],
        None,
        Instant::now(),
        Some(&scores),
        Some(&departures),
    );
    assert_eq!(
        ordered,
        vec!["cross-sub-indep", "same-sub-indep", "departed-fast"],
        "recently departed peer must yield behind un-departed peers (and tight <=5% gap prefers cross-sub)"
    );
}

#[test]
fn stage48_b4_global_relay_mitigation_retains_affinity_and_direct_storm_strikes() {
    use catcloud_core::core_adapter::config_compiler::{
        CompiledDialerBinding, CompiledRoutingTopology,
    };
    use catcloud_core::models::ChainDialerTarget;

    let mk_node = |id: &str, dialer: Option<ChainDialerTarget>| ProxyNode {
        id: id.into(),
        name: id.into(),
        sub_id: "sub-test".into(),
        protocol: "trojan".into(),
        server: format!("{id}.example.test"),
        port: 443,
        enabled: true,
        chain_dialer: dialer,
        ..Default::default()
    };

    let n_global_direct = mk_node("n-global-direct", None);
    let n_global_front = mk_node("n-global-front", None);
    let n_global_chain = mk_node(
        "n-global-chain",
        Some(ChainDialerTarget::Node {
            node_id: "n-global-front".into(),
        }),
    );
    let n_affinity = mk_node("n-affinity", None);
    let n_direct = mk_node("n-direct", None);
    let nodes = vec![
        n_global_direct,
        n_global_front,
        n_global_chain,
        n_affinity,
        n_direct,
    ];

    let mut topology = CompiledRoutingTopology::default();
    topology
        .bindings
        .insert("n-global-direct".into(), CompiledDialerBinding::GlobalPreAccel);
    topology
        .bindings
        .insert("n-global-front".into(), CompiledDialerBinding::GlobalPreAccel);
    topology.bindings.insert(
        "n-global-chain".into(),
        CompiledDialerBinding::ChainNode {
            node_id: "n-global-front".into(),
            proxy_name: "n-global-front".into(),
        },
    );
    topology.bindings.insert(
        "n-affinity".into(),
        CompiledDialerBinding::AffinityPreAccel("aff-1".into()),
    );
    topology
        .bindings
        .insert("n-direct".into(), CompiledDialerBinding::Direct);

    let now = Instant::now();
    let mut storm_strikes: HashMap<(String, String), VecDeque<Instant>> = HashMap::new();
    for (gid, nid) in [
        ("g-global-direct", "n-global-direct"),
        ("g-global-chain", "n-global-chain"),
        ("g-affinity", "n-affinity"),
        ("g-direct", "n-direct"),
    ] {
        storm_strikes.insert((gid.into(), nid.into()), VecDeque::from([now]));
    }

    super::runner::retain_storm_strikes_after_global_relay_mitigation(
        &mut storm_strikes,
        &topology,
        Some(&nodes),
        &[],
    );

    assert!(
        !storm_strikes.contains_key(&("g-global-direct".into(), "n-global-direct".into())),
        "global preaccel direct group strikes must be cleared on global relay mitigation"
    );
    assert!(
        !storm_strikes.contains_key(&("g-global-chain".into(), "n-global-chain".into())),
        "chain riding a global preaccel front must also be cleared on global relay mitigation"
    );
    assert!(
        storm_strikes.contains_key(&("g-affinity".into(), "n-affinity".into())),
        "affinity preaccel group strikes must NOT be cleared by global relay mitigation"
    );
    assert!(
        storm_strikes.contains_key(&("g-direct".into(), "n-direct".into())),
        "direct group strikes must NOT be cleared by global relay mitigation"
    );
}

#[test]
fn stage48_review_b_policy_preserves_runtime_tier_l1_freshness_and_monotone_tiebreak() {
    use catcloud_core::core_adapter::config_compiler::{
        CompiledDialerBinding, CompiledRoutingTopology,
    };
    use super::policy::{
        effective_tiebreak_score, prioritize_with_topology_and_pool_and_scores,
    };

    // 1. `effective_tiebreak_score` exact boundary continuity & strict weak ordering.
    assert_eq!(effective_tiebreak_score(100.0, true), 100.0);
    assert_eq!(effective_tiebreak_score(-42.0, true), -42.0);
    assert!((effective_tiebreak_score(95.0, false) - 100.0).abs() < 1e-12);
    assert!(effective_tiebreak_score(94.9, false) < effective_tiebreak_score(100.0, true));
    assert!((effective_tiebreak_score(0.95, false) - 1.0).abs() < 1e-12);
    assert!((effective_tiebreak_score(0.0, false) - 0.05).abs() < 1e-12);
    assert!((effective_tiebreak_score(-1.0, false) - (-0.95)).abs() < 1e-12);
    assert!((effective_tiebreak_score(-100.0, false) - (-95.0)).abs() < 1e-12);
    assert!(effective_tiebreak_score(-100.0, false) < effective_tiebreak_score(-94.0, true));

    // Verify strict monotonicity across breakpoints and transitivity across mixed (score, same_sub).
    let sample_scores = [-200.0, -100.0, -1.0001, -1.0, -0.5, 0.0, 0.95, 0.9501, 95.0, 100.0];
    for w in sample_scores.windows(2) {
        assert!(
            effective_tiebreak_score(w[0], false) < effective_tiebreak_score(w[1], false),
            "effective_tiebreak_score must be strictly increasing: {} vs {}",
            w[0],
            w[1]
        );
    }
    let mut mixed_items: Vec<(f64, bool)> = Vec::new();
    for &s in &[-100.0, -95.0, -1.0, -0.95, 0.0, 0.05, 0.95, 1.0, 95.0, 97.5, 100.0, 102.0] {
        mixed_items.push((s, true));
        mixed_items.push((s, false));
    }
    let cmp_item = |a: &(f64, bool), b: &(f64, bool)| {
        effective_tiebreak_score(b.0, b.1)
            .total_cmp(&effective_tiebreak_score(a.0, a.1))
            .then_with(|| a.1.cmp(&b.1))
    };
    for a in &mixed_items {
        for b in &mixed_items {
            assert_eq!(cmp_item(a, b), cmp_item(b, a).reverse());
            for c in &mixed_items {
                if cmp_item(a, b).is_le() && cmp_item(b, c).is_le() {
                    assert!(
                        cmp_item(a, c).is_le(),
                        "comparator must be transitive for {:?}, {:?}, {:?}",
                        a,
                        b,
                        c
                    );
                }
            }
        }
    }

    let mk_node = |id: &str, sub: &str, host: &str| ProxyNode {
        id: id.into(),
        name: id.into(),
        sub_id: sub.into(),
        protocol: "trojan".into(),
        server: host.into(),
        port: 443,
        enabled: true,
        preaccel_eligible: true,
        ..Default::default()
    };
    let active = mk_node("active", "sub-active", "active.example.test");
    let n_fresh_l1 = mk_node("n-fresh-l1", "sub-1", "h1.example.test");
    let n_stale_l1 = mk_node("n-stale-l1", "sub-2", "h2.example.test");
    let n_no_l1 = mk_node("n-no-l1", "sub-3", "h3.example.test");
    let n_l1_cool = mk_node("n-l1-cool", "sub-4", "h4.example.test");
    let nodes = vec![
        active.clone(),
        n_fresh_l1,
        n_stale_l1,
        n_no_l1,
        n_l1_cool,
    ];
    let mut topo = CompiledRoutingTopology::default();
    for n in &nodes {
        topo.node_names.insert(n.id.clone(), n.name.clone());
        topo.bindings
            .insert(n.id.clone(), CompiledDialerBinding::GlobalPreAccel);
    }

    let now_utc = chrono::Utc::now();
    let fresh_ts = (now_utc - chrono::Duration::hours(1)).to_rfc3339();
    let stale_ts = (now_utc - chrono::Duration::hours(30)).to_rfc3339();

    let mut snaps = HashMap::new();
    let mk_snap = |id: &str, google_clean: Option<bool>, l1_ts: Option<&str>| {
        let mut s = ProbeSnapshot {
            node_id: id.into(),
            ok: true,
            latency_ms: Some(80.0),
            up_mbps: Some(25.0),
            down_mbps: Some(100.0),
            google_clean,
            tested_at: fresh_ts.clone(),
            ..Default::default()
        };
        s.per_probe_ok.insert("builtin_upload".into(), true);
        s.per_probe_tested_at
            .insert("builtin_upload".into(), fresh_ts.clone());
        if let Some(ts) = l1_ts {
            s.per_probe_tested_at
                .insert("builtin_google_cn".into(), ts.to_string());
        }
        s
    };
    snaps.insert("active".into(), mk_snap("active", Some(true), Some(&fresh_ts)));
    snaps.insert(
        "n-fresh-l1".into(),
        mk_snap("n-fresh-l1", Some(true), Some(&fresh_ts)),
    );
    snaps.insert(
        "n-stale-l1".into(),
        mk_snap("n-stale-l1", Some(true), Some(&stale_ts)),
    );
    snaps.insert("n-no-l1".into(), mk_snap("n-no-l1", None, None));
    snaps.insert(
        "n-l1-cool".into(),
        mk_snap("n-l1-cool", Some(true), Some(&fresh_ts)),
    );

    let now = Instant::now();
    let mut pool = NodeHealthPool::new();
    pool.record_l1_stall_cooldown("n-l1-cool", now);

    // Higher raw scores given to l1-cool, no-l1, and stale-l1; fresh healthy L1 MUST NOT be inverted.
    let scores = HashMap::from([
        ("n-fresh-l1".to_string(), 800.0),
        ("n-stale-l1".to_string(), 900.0),
        ("n-no-l1".to_string(), 950.0),
        ("n-l1-cool".to_string(), 1000.0),
    ]);
    let storm = WatchdogFailoverTrigger::RepeatedSessionStorm {
        burst_count: 8,
        window_secs: 10,
        strikes_in_window: 2,
    };
    let ordered = prioritize_with_topology_and_pool_and_scores(
        vec![
            ("n-l1-cool".into(), 0),
            ("n-no-l1".into(), 0),
            ("n-stale-l1".into(), 0),
            ("n-fresh-l1".into(), 0),
        ],
        &active,
        &nodes,
        &snaps,
        &[],
        storm,
        true,
        4,
        &topo,
        &[],
        Some(&pool),
        now,
        Some(&scores),
    );
    assert_eq!(
        ordered,
        vec!["n-fresh-l1", "n-stale-l1", "n-no-l1", "n-l1-cool"],
        "watchdog prioritization must preserve upstream runtime_tier and l1_freshness_tier without inversion"
    );

    // 2. `explain_skipped_unprobed_reason` distinguishes `sc >= ss` (within 5%) vs `sc < ss`
    //    vs L1 freshness difference without false 5% same_sub attribution.
    let same_sub_lower = mk_node("same-sub-lower", "sub-active", "lower.example.test");
    let same_sub_stale = mk_node("same-sub-stale", "sub-active", "stale.example.test");
    let trace_nodes = vec![
        active.clone(),
        nodes[1].clone(),
        same_sub_lower,
        same_sub_stale,
    ];
    let mut trace_topo = topo.clone();
    for id in ["same-sub-lower", "same-sub-stale"] {
        trace_topo.node_names.insert(id.into(), id.into());
        trace_topo
            .bindings
            .insert(id.into(), CompiledDialerBinding::GlobalPreAccel);
    }
    let mut trace_snaps = HashMap::new();
    trace_snaps.insert("active".into(), mk_snap("active", Some(true), Some(&fresh_ts)));
    trace_snaps.insert(
        "n-fresh-l1".into(),
        mk_snap("n-fresh-l1", Some(true), Some(&fresh_ts)),
    );
    let mut lower_snap = mk_snap("same-sub-lower", Some(true), Some(&fresh_ts));
    lower_snap.up_mbps = Some(24.5); // strictly lower score than n-fresh-l1 (25.0), still within 5%
    trace_snaps.insert("same-sub-lower".into(), lower_snap);
    trace_snaps.insert(
        "same-sub-stale".into(),
        mk_snap("same-sub-stale", Some(true), Some(&stale_ts)),
    );
    let member_ids: Vec<String> = vec![
        "active".into(),
        "n-fresh-l1".into(),
        "same-sub-lower".into(),
        "same-sub-stale".into(),
    ];
    let trace_group = MultiGroup {
        id: "g-trace-review-b".into(),
        name: "归因区分组".into(),
        mode: MultiGroupMode::StickyBest,
        member_node_ids: member_ids.clone(),
        active_node_id: Some("active".into()),
        ..Default::default()
    };
    let eff_ids: HashSet<String> = member_ids.iter().cloned().collect();
    let ranked_map: HashMap<String, u8> = member_ids.iter().map(|id| (id.clone(), 0u8)).collect();
    let trace_ctx = WatchdogTraceContext {
        trigger: storm,
        preaccel_active: true,
        enabled_relays: &[],
        topology: &trace_topo,
        groups: std::slice::from_ref(&trace_group),
        effective_node_ids: &eff_ids,
        ranked_buckets: &ranked_map,
        shortlisted_candidate_ids: &eff_ids,
        recent_failover_departures: None,
    };
    let traces = build_watchdog_candidate_traces_with_context(
        &trace_group,
        &trace_nodes,
        &trace_snaps,
        &NodeHealthPool::new(),
        now,
        "active",
        &HashSet::new(),
        &[(
            ("n-fresh-l1".into(), "n-fresh-l1".into()),
            DualProbeHealth::FullHealthy(80),
        )],
        None,
        Some("n-fresh-l1"),
        Some(&trace_ctx),
    );
    let reason = |id: &str| traces.iter().find(|t| t.node_id == id).unwrap().reason.clone();
    assert!(
        !reason("same-sub-lower").contains("分差在 5% 内"),
        "candidate with strictly lower score (`sc < ss`) must not be attributed to 5% tie-break, got: {}",
        reason("same-sub-lower")
    );
    assert!(
        reason("same-sub-stale").contains("L1 证据新鲜度"),
        "stale L1 candidate must be attributed to L1 freshness rather than 5% tie-break, got: {}",
        reason("same-sub-stale")
    );
}

#[test]
fn stage48_review_b_nodes_none_3hop_chain_global_preaccel_cleanup_and_affinity_retain() {
    use catcloud_core::core_adapter::config_compiler::{
        CompiledDialerBinding, CompiledRoutingTopology,
    };

    let mut topology = CompiledRoutingTopology::default();
    // 3-hop chain riding GlobalPreAccel via ChainNode -> ChainGroup(select) -> GlobalPreAccel.
    topology.bindings.insert(
        "n-global-hop3".into(),
        CompiledDialerBinding::ChainNode {
            node_id: "n-global-hop2".into(),
            proxy_name: "n-global-hop2".into(),
        },
    );
    topology.bindings.insert(
        "n-global-hop2".into(),
        CompiledDialerBinding::ChainGroup {
            group_id: "g-front-global".into(),
            group_name: "Front-Global".into(),
            is_select_group: true,
        },
    );
    topology
        .group_members
        .insert("g-front-global".into(), vec!["n-global-hop1".into()]);
    topology
        .bindings
        .insert("n-global-hop1".into(), CompiledDialerBinding::GlobalPreAccel);

    // 3-hop chain riding AffinityPreAccel via ChainNode -> ChainGroup -> AffinityPreAccel.
    topology.bindings.insert(
        "n-aff-hop3".into(),
        CompiledDialerBinding::ChainNode {
            node_id: "n-aff-hop2".into(),
            proxy_name: "n-aff-hop2".into(),
        },
    );
    topology.bindings.insert(
        "n-aff-hop2".into(),
        CompiledDialerBinding::ChainGroup {
            group_id: "g-front-aff".into(),
            group_name: "Front-Aff".into(),
            is_select_group: true,
        },
    );
    topology
        .group_members
        .insert("g-front-aff".into(), vec!["n-aff-hop1".into()]);
    topology.bindings.insert(
        "n-aff-hop1".into(),
        CompiledDialerBinding::AffinityPreAccel("AFF-POOL-1".into()),
    );

    // Cyclic topology must terminate safely (max_depth / visited guard) and retain strikes.
    topology.bindings.insert(
        "n-cycle-a".into(),
        CompiledDialerBinding::ChainNode {
            node_id: "n-cycle-b".into(),
            proxy_name: "n-cycle-b".into(),
        },
    );
    topology.bindings.insert(
        "n-cycle-b".into(),
        CompiledDialerBinding::ChainNode {
            node_id: "n-cycle-a".into(),
            proxy_name: "n-cycle-a".into(),
        },
    );

    let now = Instant::now();
    let mut storm_strikes: HashMap<(String, String), VecDeque<Instant>> = HashMap::new();
    for (gid, nid) in [
        ("g-global-3hop", "n-global-hop3"),
        ("g-aff-3hop", "n-aff-hop3"),
        ("g-cycle", "n-cycle-a"),
    ] {
        storm_strikes.insert((gid.into(), nid.into()), VecDeque::from([now]));
    }

    // Pass `nodes = None` (simulating `storage.try_lock()` contention).
    super::runner::retain_storm_strikes_after_global_relay_mitigation(
        &mut storm_strikes,
        &topology,
        None,
        &[],
    );

    assert!(
        !storm_strikes.contains_key(&("g-global-3hop".into(), "n-global-hop3".into())),
        "nodes == None fallback must traverse 3-hop ChainNode -> ChainGroup -> GlobalPreAccel and clear strikes"
    );
    assert!(
        storm_strikes.contains_key(&("g-aff-3hop".into(), "n-aff-hop3".into())),
        "nodes == None fallback must retain 3-hop AffinityPreAccel chain strikes"
    );
    assert!(
        storm_strikes.contains_key(&("g-cycle".into(), "n-cycle-a".into())),
        "cyclic chain bindings must terminate safely without clearing unrelated strikes"
    );
}

#[test]
fn stage48_review_b_deferred_chronic_drip_and_mixed_group_chronic_hysteresis() {
    use catcloud_core::strategy::evaluator::{EvaluatedCandidate, GroupEvaluationReport};
    use super::runner::{
        DeferredChronicDrip, select_chronic_hysteresis_best_candidate_score,
    };
    use super::storm::ChronicDialDripAlert;
    use super::WATCHDOG_CHRONIC_DRIP_ALERT_TTL;

    // 1. DeferredChronicDrip enforces TTL (120s), routing_version, active_node_id, and net epoch.
    let t0 = Instant::now();
    let v1 = commands::TopologyVersion {
        core_session_id: 1,
        topology_gen: 2,
        route_selection_gen: 3,
    };
    let v2 = commands::TopologyVersion {
        core_session_id: 1,
        topology_gen: 2,
        route_selection_gen: 4,
    };
    let deferred = DeferredChronicDrip {
        alert: ChronicDialDripAlert {
            group_name: "台湾多选组".into(),
            error_count: 20,
            distinct_minutes: 5,
            window_secs: 600,
            triggered_at: t0,
        },
        routing_version: v1,
        active_node_id: "n-active".into(),
        local_network_epoch: 7,
    };
    assert!(deferred.is_valid(v1, Some("n-active"), 7, t0 + Duration::from_secs(60)));
    assert!(deferred.is_valid(v1, Some("n-active"), 7, t0 + WATCHDOG_CHRONIC_DRIP_ALERT_TTL));
    assert!(!deferred.is_valid(
        v1,
        Some("n-active"),
        7,
        t0 + WATCHDOG_CHRONIC_DRIP_ALERT_TTL + Duration::from_secs(1)
    ));
    assert!(!deferred.is_valid(v2, Some("n-active"), 7, t0 + Duration::from_secs(10)));
    assert!(!deferred.is_valid(v1, Some("n-other"), 7, t0 + Duration::from_secs(10)));
    assert!(!deferred.is_valid(v1, Some("n-active"), 8, t0 + Duration::from_secs(10)));

    // 2. Chronic hysteresis `best_s` filters out `!c.is_chained` in mixed groups, while retaining
    //    chained candidates in pure-chain groups.
    let mk_cand = |id: &str, score: f64, is_chained: bool| EvaluatedCandidate {
        node_id: id.into(),
        node_name: id.into(),
        region_code: "TW".into(),
        multiplier: 1.0,
        ok: true,
        passed_hard_gates: true,
        failed_hard_gates: Vec::new(),
        meets_thresholds: true,
        triggered_rule_indices: Vec::new(),
        score,
        is_chained,
        is_pooled_chain: false,
        is_fallback_member: false,
        tested_at: None,
    };
    let empty_cd = HashSet::new();
    let pool = NodeHealthPool::new();

    let mixed_with_alt = GroupEvaluationReport {
        group_id: "g-mixed".into(),
        mode: MultiGroupMode::StickyBest,
        pool_size: 3,
        gate_passed: vec![
            mk_cand("n-active", 500.0, false),
            mk_cand("n-direct-alt", 720.0, false),
            mk_cand("n-chain-high", 990.0, true),
        ],
        healthy_candidates: Vec::new(),
        gate_rejected: Vec::new(),
        active_assessment: None,
        all_failed_hard_gates: false,
        all_below_threshold: false,
    };
    assert_eq!(
        select_chronic_hysteresis_best_candidate_score(
            &mixed_with_alt,
            "n-active",
            &empty_cd,
            &pool,
            t0,
        ),
        Some(720.0),
        "mixed group must ignore high-score chained landing when computing chronic hysteresis best_s"
    );

    let mixed_only_chain_backup = GroupEvaluationReport {
        gate_passed: vec![
            mk_cand("n-active", 500.0, false),
            mk_cand("n-chain-high", 990.0, true),
        ],
        ..mixed_with_alt.clone()
    };
    assert_eq!(
        select_chronic_hysteresis_best_candidate_score(
            &mixed_only_chain_backup,
            "n-active",
            &empty_cd,
            &pool,
            t0,
        ),
        None,
        "mixed group whose only backup is chained must return None for chronic hysteresis best_s"
    );

    let pure_chain = GroupEvaluationReport {
        gate_passed: vec![
            mk_cand("n-active-chain", 500.0, true),
            mk_cand("n-chain-high", 990.0, true),
        ],
        ..mixed_with_alt
    };
    assert_eq!(
        select_chronic_hysteresis_best_candidate_score(
            &pure_chain,
            "n-active-chain",
            &empty_cd,
            &pool,
            t0,
        ),
        Some(990.0),
        "pure-chain group must still compare chained backups normally"
    );
}
