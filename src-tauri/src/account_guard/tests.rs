use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use catcloud_core::models::{MultiGroup, ProbeSnapshot, ProxyNode};
use catcloud_core::probe::account_guard::AccountGuardService;
use chrono::{DateTime, Utc};

use crate::commands::AccountGuardTargetStatusDto;

use super::PreSwitchVerifyOutcome;
use super::policy::{
    GuardBackoffTracker, GuardCycleMode, GuardTargetSpec, aggregate_overall_guard_state,
    compute_guard_loop_next_sleep, evaluate_fresh_snapshot_risk,
    evaluate_pre_switch_fresh_snapshot, google_home_passes_for_snapshot, is_l1_snapshot_stale,
    pick_stale_dirty_recheck_candidates, resolve_pre_switch_fallback_outcome,
    select_pool_sweep_candidates, select_target_indices_for_guard_cycle,
    stale_dirty_recheck_cooldown_secs,
};

fn snap_with_l1_times(times: &[(&str, &str)], top_tested_at: &str) -> ProbeSnapshot {
    let mut s = ProbeSnapshot {
        node_id: "n1".to_string(),
        tested_at: top_tested_at.to_string(),
        ok: true,
        google_clean: Some(true),
        ..Default::default()
    };
    for (k, v) in times {
        s.per_probe_tested_at.insert((*k).to_string(), (*v).to_string());
    }
    s
}

#[test]
fn stale_check_uses_min_required_l1_time_never_top_level_l0_tested_at() {
    let now = DateTime::parse_from_rfc3339("2026-12-03T12:30:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let required = vec![AccountGuardService::GoogleClean, AccountGuardService::Gemini];

    // Top-level `tested_at` was refreshed 1 minute ago by L0 latency, but Gemini is 2 days old!
    let stale_snap = snap_with_l1_times(
        &[
            ("builtin_google_cn", "2026-12-03T12:25:00Z"),
            ("builtin_unlock_gemini", "2026-12-01T12:00:00Z"),
        ],
        "2026-12-03T12:29:00Z",
    );
    assert!(
        is_l1_snapshot_stale(Some(&stale_snap), &required, 30, now),
        "must treat stale Gemini L1 timestamp as stale even when top-level L0 tested_at is 1m ago"
    );

    // Missing one required service -> always stale.
    let missing_claude = vec![
        AccountGuardService::GoogleClean,
        AccountGuardService::Gemini,
        AccountGuardService::Claude,
    ];
    let fresh_two = snap_with_l1_times(
        &[
            ("builtin_google_cn", "2026-12-03T12:25:00Z"),
            ("builtin_unlock_gemini", "2026-12-03T12:26:00Z"),
        ],
        "2026-12-03T12:29:00Z",
    );
    assert!(
        is_l1_snapshot_stale(Some(&fresh_two), &missing_claude, 30, now),
        "missing Claude L1 record must be treated as stale"
    );
    assert!(
        !is_l1_snapshot_stale(Some(&fresh_two), &required, 30, now),
        "both required L1 probes within 5 minutes must be fresh"
    );
}

#[test]
fn aggregate_overall_guard_state_prioritizes_worst_target() {
    let protected = AccountGuardTargetStatusDto {
        target_kind: "primary_group".to_string(),
        group_id: Some("g1".to_string()),
        group_name: Some("主组".to_string()),
        node_id: Some("n1".to_string()),
        node_name: Some("TW01".to_string()),
        state: "protected".to_string(),
        exit_country: Some("TW".to_string()),
        ip_risk_level: Some("clean".to_string()),
        checked_services: vec!["google_clean".to_string()],
        failed_services: Vec::new(),
        reasons: Vec::new(),
        checked_at: None,
        last_switched_from: None,
        last_switched_to: None,
        closed_connections: 0,
    };
    let mut alert = protected.clone();
    alert.target_kind = "independent_group".to_string();
    alert.group_id = Some("g2".to_string());
    alert.state = "risk_alert".to_string();

    assert_eq!(
        aggregate_overall_guard_state(true, false, &[protected.clone(), alert]),
        "risk_alert"
    );
    assert_eq!(
        aggregate_overall_guard_state(true, false, &[protected]),
        "protected"
    );
    assert_eq!(aggregate_overall_guard_state(false, false, &[]), "disabled");
    assert_eq!(aggregate_overall_guard_state(true, true, &[]), "checking");
}

#[test]
fn backoff_tracker_escalates_inconclusive_and_clears_on_recovery() {
    let mut tracker = GuardBackoffTracker::default();
    let t0 = Instant::now();
    assert_eq!(tracker.record_inconclusive("n1", t0), Duration::from_secs(120));
    assert!(tracker.is_node_in_inconclusive_backoff("n1", t0 + Duration::from_secs(60)));
    assert_eq!(tracker.record_inconclusive("n1", t0), Duration::from_secs(300));
    assert_eq!(tracker.record_inconclusive("n1", t0), Duration::from_secs(600));
    assert_eq!(tracker.record_inconclusive("n1", t0), Duration::from_secs(600));
    tracker.clear_node("n1");
    assert!(!tracker.is_node_in_inconclusive_backoff("n1", t0));
}

#[test]
fn evaluate_fresh_snapshot_risk_catches_ai_and_proxy_risk_flags() {
    let mut snap = ProbeSnapshot {
        node_id: "n1".to_string(),
        ok: true,
        google_clean: Some(true),
        ip_risk_level: Some("clean".to_string()),
        ..Default::default()
    };
    snap.unlocked_sites.insert("gemini".to_string(), true);
    snap.unlocked_sites.insert("claude".to_string(), false);
    let req = vec![
        AccountGuardService::GoogleClean,
        AccountGuardService::Gemini,
        AccountGuardService::Claude,
    ];
    let reasons = evaluate_fresh_snapshot_risk(&snap, &req).expect("claude false must fail");
    assert!(reasons.iter().any(|r| r.contains("Claude")));

    snap.unlocked_sites.insert("claude".to_string(), true);
    assert!(evaluate_fresh_snapshot_risk(&snap, &req).is_none());

    snap.ip_risk_level = Some("proxy_risk".to_string());
    let risk = evaluate_fresh_snapshot_risk(&snap, &req).expect("proxy_risk must fail");
    assert!(risk.iter().any(|r| r.contains("高危代理")));
}

#[test]
fn pick_stale_dirty_recheck_prioritizes_fast_stale_nodes_and_skips_fresh_dirty() {
    let now = Utc::now();
    let old_ts = (now - chrono::Duration::minutes(45)).to_rfc3339();
    let fresh_ts = (now - chrono::Duration::minutes(5)).to_rfc3339();

    let mk_node = |id: &str| ProxyNode {
        id: id.to_string(),
        name: id.to_string(),
        enabled: true,
        ..Default::default()
    };
    let nodes = vec![mk_node("n-fast-stale"), mk_node("n-slow-stale"), mk_node("n-fast-fresh"), mk_node("n-clean")];
    let group = MultiGroup {
        id: "g1".to_string(),
        name: "TW".to_string(),
        member_node_ids: nodes.iter().map(|n| n.id.clone()).collect(),
        ..Default::default()
    };
    let req = vec![AccountGuardService::GoogleClean, AccountGuardService::Gemini];

    let mut snaps = HashMap::new();
    let mut s_fast_stale = ProbeSnapshot {
        node_id: "n-fast-stale".to_string(),
        up_mbps: Some(38.5),
        google_clean: Some(true),
        ..Default::default()
    };
    s_fast_stale.unlocked_sites.insert("gemini".to_string(), false);
    s_fast_stale.per_probe_tested_at.insert("builtin_unlock_gemini".to_string(), old_ts.clone());
    snaps.insert("n-fast-stale".to_string(), s_fast_stale);

    let mut s_slow_stale = ProbeSnapshot {
        node_id: "n-slow-stale".to_string(),
        up_mbps: Some(3.2),
        google_clean: Some(false),
        ..Default::default()
    };
    s_slow_stale.per_probe_tested_at.insert("builtin_google_cn".to_string(), old_ts);
    snaps.insert("n-slow-stale".to_string(), s_slow_stale);

    let mut s_fast_fresh = ProbeSnapshot {
        node_id: "n-fast-fresh".to_string(),
        up_mbps: Some(60.0),
        google_clean: Some(false),
        ..Default::default()
    };
    s_fast_fresh.per_probe_tested_at.insert("builtin_google_cn".to_string(), fresh_ts);
    snaps.insert("n-fast-fresh".to_string(), s_fast_fresh);

    let mut s_clean = ProbeSnapshot {
        node_id: "n-clean".to_string(),
        up_mbps: Some(50.0),
        google_clean: Some(true),
        ..Default::default()
    };
    s_clean.unlocked_sites.insert("gemini".to_string(), true);
    snaps.insert("n-clean".to_string(), s_clean);

    let picked = pick_stale_dirty_recheck_candidates(
        &group,
        &nodes,
        &snaps,
        &req,
        &HashSet::new(),
        30 * 60,
        now,
        2,
        false,
    );
    let ids: Vec<&str> = picked.iter().map(|n| n.id.as_str()).collect();
    assert_eq!(ids, vec!["n-fast-stale", "n-slow-stale"]);
}

#[test]
fn stale_dirty_recheck_applies_tiered_cooldown_and_repeat_offender_fallback() {
    // 1. Pure tiered cooldown boundary check
    assert_eq!(stale_dirty_recheck_cooldown_secs(0, 1800), Some(1800));
    assert_eq!(stale_dirty_recheck_cooldown_secs(1, 1800), Some(7200));
    assert_eq!(stale_dirty_recheck_cooldown_secs(2, 1800), Some(21600));
    assert_eq!(stale_dirty_recheck_cooldown_secs(3, 1800), None);
    assert_eq!(stale_dirty_recheck_cooldown_secs(5, 1800), None);
    assert_eq!(stale_dirty_recheck_cooldown_secs(1, 9000), Some(9000));

    // 2. Strict 3-pass selector check
    let clean_snap = ProbeSnapshot {
        recent_google_dirty_count: 0,
        ..Default::default()
    };
    let dirty_snap = ProbeSnapshot {
        recent_google_dirty_count: 1,
        ..Default::default()
    };
    assert_eq!(google_home_passes_for_snapshot(None), 2);
    assert_eq!(google_home_passes_for_snapshot(Some(&clean_snap)), 2);
    assert_eq!(google_home_passes_for_snapshot(Some(&dirty_snap)), 3);

    // 3. End-to-end candidate filtering across 0/1/2/3+ dirty counts
    let now = Utc::now();
    let mk_node = |id: &str| ProxyNode {
        id: id.to_string(),
        name: id.to_string(),
        enabled: true,
        ..Default::default()
    };
    let nodes = vec![
        mk_node("n-d1-too-young"),
        mk_node("n-d1-ready"),
        mk_node("n-d2-too-young"),
        mk_node("n-d2-ready"),
        mk_node("n-d3-repeat"),
    ];
    let group = MultiGroup {
        id: "g-tier".to_string(),
        name: "Tiered".to_string(),
        member_node_ids: nodes.iter().map(|n| n.id.clone()).collect(),
        ..Default::default()
    };
    let req = vec![AccountGuardService::GoogleClean];

    let mut snaps = HashMap::new();
    let mk_dirty_snap = |id: &str, count: u32, mins_ago: i64, up: f64| {
        let ts = (now - chrono::Duration::minutes(mins_ago)).to_rfc3339();
        let mut s = ProbeSnapshot {
            node_id: id.to_string(),
            up_mbps: Some(up),
            google_clean: Some(false),
            recent_google_dirty_count: count,
            last_google_dirty_at: Some(ts.clone()),
            ..Default::default()
        };
        s.per_probe_tested_at
            .insert("builtin_google_cn".to_string(), ts);
        s
    };

    // 1 incident: needs >= 120m (90m skipped, 130m eligible)
    snaps.insert("n-d1-too-young".into(), mk_dirty_snap("n-d1-too-young", 1, 90, 90.0));
    snaps.insert("n-d1-ready".into(), mk_dirty_snap("n-d1-ready", 1, 130, 30.0));
    // 2 incidents: needs >= 360m (300m skipped, 370m eligible)
    snaps.insert("n-d2-too-young".into(), mk_dirty_snap("n-d2-too-young", 2, 300, 95.0));
    snaps.insert("n-d2-ready".into(), mk_dirty_snap("n-d2-ready", 2, 370, 50.0));
    // 3 incidents: blocked in normal background cycle even after 12 hours, allowed ONLY in fallback
    snaps.insert("n-d3-repeat".into(), mk_dirty_snap("n-d3-repeat", 3, 720, 120.0));

    let bg_picked = pick_stale_dirty_recheck_candidates(
        &group,
        &nodes,
        &snaps,
        &req,
        &HashSet::new(),
        30 * 60,
        now,
        5,
        false,
    );
    let bg_ids: Vec<&str> = bg_picked.iter().map(|n| n.id.as_str()).collect();
    assert_eq!(
        bg_ids,
        vec!["n-d1-ready", "n-d2-ready"],
        "normal background cycle must respect 2h/6h cooldowns and ban 3+ repeat offenders"
    );

    let fallback_picked = pick_stale_dirty_recheck_candidates(
        &group,
        &nodes,
        &snaps,
        &req,
        &HashSet::new(),
        30 * 60,
        now,
        5,
        true,
    );
    let fb_ids: Vec<&str> = fallback_picked.iter().map(|n| n.id.as_str()).collect();
    assert_eq!(
        fb_ids,
        vec!["n-d1-ready", "n-d2-ready", "n-d3-repeat"],
        "all-dirty fallback may include 3+ repeat offenders strictly behind lower-incident nodes"
    );
}

#[test]
fn orphan_backoff_node_is_ignored_and_pruned_by_active_set() {
    let mut tracker = GuardBackoffTracker::default();
    let t0 = Instant::now();
    assert_eq!(
        tracker.record_inconclusive("n-orphan", t0),
        Duration::from_secs(120)
    );
    assert_eq!(
        tracker.record_inconclusive("n-active", t0 + Duration::from_secs(100)),
        Duration::from_secs(120)
    );

    let active: HashSet<&str> = ["n-active"].into_iter().collect();

    // At t0 + 125s, `n-orphan` is past its 120s deadline, but it is NOT in `active_node_ids`.
    let t_check = t0 + Duration::from_secs(125);
    assert!(
        !tracker.has_due_inconclusive_retry(&active, t_check),
        "expired orphan backoff node must never wake the guard loop"
    );
    assert_eq!(
        tracker.next_inconclusive_retry_at(&active, t_check),
        Some(t0 + Duration::from_secs(220))
    );

    // Pruning removes only inactive entries while keeping active backoff intact.
    tracker.prune_inactive(&active);
    assert!(!tracker.inconclusive_counts.contains_key("n-orphan"));
    assert!(!tracker.inconclusive_until.contains_key("n-orphan"));
    assert!(tracker.inconclusive_counts.contains_key("n-active"));
    assert!(tracker.inconclusive_until.contains_key("n-active"));
}

#[test]
fn inconclusive_backoff_wakes_on_120_300_600_schedule_and_clears_on_clean() {
    let mut tracker = GuardBackoffTracker::default();
    let active: HashSet<&str> = ["n1"].into_iter().collect();
    let t0 = Instant::now();

    // Tier 1: 120s
    assert_eq!(tracker.record_inconclusive("n1", t0), Duration::from_secs(120));
    assert!(!tracker.has_due_inconclusive_retry(&active, t0 + Duration::from_secs(119)));
    assert_eq!(
        tracker.next_inconclusive_retry_at(&active, t0 + Duration::from_secs(119)),
        Some(t0 + Duration::from_secs(120))
    );
    assert!(tracker.has_due_inconclusive_retry(&active, t0 + Duration::from_secs(120)));
    assert_eq!(
        tracker.next_inconclusive_retry_at(&active, t0 + Duration::from_secs(120)),
        None
    );

    // Tier 2: 300s
    let t1 = t0 + Duration::from_secs(120);
    assert_eq!(tracker.record_inconclusive("n1", t1), Duration::from_secs(300));
    assert!(!tracker.has_due_inconclusive_retry(&active, t1 + Duration::from_secs(299)));
    assert_eq!(
        tracker.next_inconclusive_retry_at(&active, t1 + Duration::from_secs(299)),
        Some(t1 + Duration::from_secs(300))
    );
    assert!(tracker.has_due_inconclusive_retry(&active, t1 + Duration::from_secs(300)));

    // Tier 3: 600s
    let t2 = t1 + Duration::from_secs(300);
    assert_eq!(tracker.record_inconclusive("n1", t2), Duration::from_secs(600));
    assert!(!tracker.has_due_inconclusive_retry(&active, t2 + Duration::from_secs(599)));
    assert_eq!(
        tracker.next_inconclusive_retry_at(&active, t2 + Duration::from_secs(599)),
        Some(t2 + Duration::from_secs(600))
    );
    assert!(tracker.has_due_inconclusive_retry(&active, t2 + Duration::from_secs(600)));

    // Clean recovery clears both deadline and escalation counter back to 120s.
    let t3 = t2 + Duration::from_secs(600);
    tracker.clear_node("n1");
    assert!(!tracker.has_due_inconclusive_retry(&active, t3));
    assert_eq!(tracker.next_inconclusive_retry_at(&active, t3), None);
    assert_eq!(tracker.record_inconclusive("n1", t3), Duration::from_secs(120));
}

#[test]
fn guard_loop_next_sleep_never_zero_spins_when_debounce_delays_due_retry() {
    let t0 = Instant::now();
    let interval = Duration::from_secs(600);

    // Debounce almost expiring (50ms left) while an inconclusive retry is already due ->
    // must enforce >= 1s floor and NEVER return Duration::ZERO.
    let sleep_short_debounce = compute_guard_loop_next_sleep(
        t0,
        interval,
        Some(t0),
        Some(t0 + Duration::from_millis(50)),
        None,
        true,
        true,
    );
    assert!(
        sleep_short_debounce >= Duration::from_secs(1),
        "expected >= 1s floor when debounce delays a due retry, got {sleep_short_debounce:?}"
    );

    // Longer debounce (8s left) with due retry preserves exact 8s sleep.
    let sleep_long_debounce = compute_guard_loop_next_sleep(
        t0,
        interval,
        Some(t0),
        Some(t0 + Duration::from_secs(8)),
        None,
        true,
        true,
    );
    assert_eq!(sleep_long_debounce, Duration::from_secs(8));

    // No debounce, upcoming retry in 12s while periodic interval has 500s left -> wakes at 12s.
    let sleep_retry_aligned = compute_guard_loop_next_sleep(
        t0,
        interval,
        Some(t0),
        None,
        Some(t0 + Duration::from_secs(12)),
        false,
        false,
    );
    assert_eq!(sleep_retry_aligned, Duration::from_secs(12));
}

#[test]
fn targeted_retry_mode_probes_only_due_independent_group_without_probing_healthy_primary() {
    let now_utc = DateTime::parse_from_rfc3339("2026-12-05T03:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let t0 = Instant::now();
    let required = vec![AccountGuardService::GoogleClean, AccountGuardService::Gemini];

    let mk_node = |id: &str, name: &str| ProxyNode {
        id: id.to_string(),
        name: name.to_string(),
        enabled: true,
        ..Default::default()
    };

    let targets = vec![
        GuardTargetSpec {
            target_kind: "primary_group",
            group: Some(MultiGroup {
                id: "g-primary".to_string(),
                name: "主力组".to_string(),
                ..Default::default()
            }),
            active_node: mk_node("n-primary", "TW-Primary"),
            active_node_id_in_db: Some("n-primary".to_string()),
            required_services: required.clone(),
            prewarm_candidates: Vec::new(),
        },
        GuardTargetSpec {
            target_kind: "independent_group",
            group: Some(MultiGroup {
                id: "g-indep-due".to_string(),
                name: "独立组A".to_string(),
                independent_routing: true,
                ..Default::default()
            }),
            active_node: mk_node("n-indep-due", "JP-Due"),
            active_node_id_in_db: Some("n-indep-due".to_string()),
            required_services: required.clone(),
            prewarm_candidates: Vec::new(),
        },
        GuardTargetSpec {
            target_kind: "independent_group",
            group: Some(MultiGroup {
                id: "g-indep-cooling".to_string(),
                name: "独立组B".to_string(),
                independent_routing: true,
                ..Default::default()
            }),
            active_node: mk_node("n-indep-cooling", "SG-Cooling"),
            active_node_id_in_db: Some("n-indep-cooling".to_string()),
            required_services: required.clone(),
            prewarm_candidates: Vec::new(),
        },
    ];

    // All three have fresh L1 snapshots (< 30m old).
    let mut snaps = HashMap::new();
    for nid in ["n-primary", "n-indep-due", "n-indep-cooling"] {
        let mut s = snap_with_l1_times(
            &[
                ("builtin_google_cn", "2026-12-05T02:55:00Z"),
                ("builtin_unlock_gemini", "2026-12-05T02:55:00Z"),
            ],
            "2026-12-05T02:55:00Z",
        );
        s.node_id = nid.to_string();
        snaps.insert(nid.to_string(), s);
    }

    let mut backoffs = GuardBackoffTracker::default();
    // `n-indep-due` entered 120s backoff at t0; `n-indep-cooling` entered 120s backoff at t0 + 60s.
    backoffs.record_inconclusive("n-indep-due", t0);
    backoffs.record_inconclusive("n-indep-cooling", t0 + Duration::from_secs(60));

    let t_due = t0 + Duration::from_secs(120);

    // Targeted retry at t0 + 120s selects ONLY `n-indep-due` (index 1);
    // healthy fresh primary (index 0) and still-cooling sibling (index 2) are NOT probed.
    assert_eq!(
        select_target_indices_for_guard_cycle(
            GuardCycleMode::TargetedRetryOrStale,
            &targets,
            &snaps,
            30,
            &backoffs,
            t_due,
            now_utc,
        ),
        vec![1]
    );

    // FullPeriodic probes primary + due sibling while respecting still-cooling index 2.
    assert_eq!(
        select_target_indices_for_guard_cycle(
            GuardCycleMode::FullPeriodic,
            &targets,
            &snaps,
            30,
            &backoffs,
            t_due,
            now_utc,
        ),
        vec![0, 1]
    );

    // Manual mode probes every active target unconditionally.
    assert_eq!(
        select_target_indices_for_guard_cycle(
            GuardCycleMode::Manual,
            &targets,
            &snaps,
            30,
            &backoffs,
            t_due,
            now_utc,
        ),
        vec![0, 1, 2]
    );
}

#[test]
fn pre_switch_fallback_fails_closed_for_dirty_or_24h_flagged_candidates() {
    let services = vec![AccountGuardService::GoogleClean, AccountGuardService::Gemini];

    // 1. Stale snapshot carrying explicit google_clean=false MUST fail closed on lock busy/timeout.
    let mut dirty_snap = ProbeSnapshot::default();
    dirty_snap.google_clean = Some(false);
    let outcome = resolve_pre_switch_fallback_outcome(
        Some(&dirty_snap),
        &services,
        "隔离探针锁忙碌".to_string(),
    );
    assert!(
        matches!(outcome, PreSwitchVerifyOutcome::RiskDetected { .. }),
        "confirmed dirty candidate must never fail-open when live verify cannot run"
    );

    // 2. Stale snapshot whose latest pass looked clean/unknown BUT carries a 24h Google dirty record
    //    MUST also fail closed when live verify cannot confirm cleanliness.
    let mut recent_dirty_snap = ProbeSnapshot::default();
    recent_dirty_snap.google_clean = Some(true);
    recent_dirty_snap.recent_google_dirty_count = 2;
    let outcome_24h = resolve_pre_switch_fallback_outcome(
        Some(&recent_dirty_snap),
        &services,
        "切前验净超时".to_string(),
    );
    assert!(
        matches!(outcome_24h, PreSwitchVerifyOutcome::RiskDetected { ref reasons } if reasons.iter().any(|r| r.contains("24h"))),
        "candidate with 24h confirmed dirty hits must never fail-open without live verification"
    );

    // 3. Truly clean/unknown candidate with zero 24h dirty hits keeps fail-open emergency behavior.
    let mut clean_snap = ProbeSnapshot::default();
    clean_snap.google_clean = Some(true);
    clean_snap.recent_google_dirty_count = 0;
    let outcome_clean = resolve_pre_switch_fallback_outcome(
        Some(&clean_snap),
        &services,
        "预算不足放行".to_string(),
    );
    assert!(matches!(outcome_clean, PreSwitchVerifyOutcome::Inconclusive { .. }));

    // 4. Fresh-snapshot 0ms fast path MUST reject chronic 24h dirty repeaters (>=3 hits),
    //    force live re-verify (None) on 1-2 hits, and only 0ms-allow 0-hit clean nodes.
    let now_utc = DateTime::parse_from_rfc3339("2026-12-05T03:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let mut fresh_chronic = snap_with_l1_times(
        &[
            ("builtin_google_cn", "2026-12-05T02:55:00Z"),
            ("builtin_unlock_gemini", "2026-12-05T02:55:00Z"),
        ],
        "2026-12-05T02:55:00Z",
    );
    fresh_chronic.recent_google_dirty_count = 3;
    assert!(matches!(
        evaluate_pre_switch_fresh_snapshot(Some(&fresh_chronic), &services, 30, now_utc),
        Some(PreSwitchVerifyOutcome::RiskDetected { .. })
    ));

    fresh_chronic.recent_google_dirty_count = 1;
    assert!(
        evaluate_pre_switch_fresh_snapshot(Some(&fresh_chronic), &services, 30, now_utc)
            .is_none(),
        "candidate with 1-2 24h dirty hits must bypass 0ms fast path and require live 3-pass check"
    );

    fresh_chronic.recent_google_dirty_count = 0;
    assert!(matches!(
        evaluate_pre_switch_fresh_snapshot(Some(&fresh_chronic), &services, 30, now_utc),
        Some(PreSwitchVerifyOutcome::Clean)
    ));
}

#[test]
fn pool_sweep_covers_all_active_standbys_and_tracks_dirty_history_without_whitewashing_repeaters() {
    let now = DateTime::parse_from_rfc3339("2026-12-08T00:30:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let mk_node = |id: &str| ProxyNode {
        id: id.to_string(),
        name: id.to_string(),
        enabled: true,
        ..Default::default()
    };

    let nodes = vec![
        mk_node("n-active"),
        mk_node("n-never"),
        mk_node("n-hist-12m"),
        mk_node("n-stale-40m"),
        mk_node("n-refresh-20m"),
        mk_node("n-fresh-5m"),
        mk_node("n-dirty-ready"),
        mk_node("n-dirty-repeat3"),
    ];
    let group = MultiGroup {
        id: "g-tw".to_string(),
        name: "台湾多选组".to_string(),
        member_node_ids: nodes.iter().map(|n| n.id.clone()).collect(),
        active_node_id: Some("n-active".to_string()),
        ..Default::default()
    };
    let req = vec![AccountGuardService::GoogleClean, AccountGuardService::Gemini];
    let ranked: Vec<String> = vec![
        "n-fresh-5m".into(),
        "n-refresh-20m".into(),
        "n-stale-40m".into(),
        "n-hist-12m".into(),
        "n-never".into(),
    ];

    let mut snaps = HashMap::new();
    let ts_ago = |mins: i64| (now - chrono::Duration::minutes(mins)).to_rfc3339();
    let mk_l1 = |id: &str, mins: i64, dirty_cnt: u32, clean: bool| {
        let ts = ts_ago(mins);
        let mut s = snap_with_l1_times(
            &[("builtin_google_cn", &ts), ("builtin_unlock_gemini", &ts)],
            &ts,
        );
        s.node_id = id.to_string();
        s.google_clean = Some(clean);
        s.recent_google_dirty_count = dirty_cnt;
        if dirty_cnt > 0 {
            s.last_google_dirty_at = Some(ts);
        }
        s
    };

    snaps.insert("n-hist-12m".into(), mk_l1("n-hist-12m", 12, 1, true));
    snaps.insert("n-stale-40m".into(), mk_l1("n-stale-40m", 40, 0, true));
    snaps.insert("n-refresh-20m".into(), mk_l1("n-refresh-20m", 20, 0, true));
    snaps.insert("n-fresh-5m".into(), mk_l1("n-fresh-5m", 5, 0, true));
    // Currently dirty with 0 Google dirty incidents (AI-only dirty) and 45m old -> eligible.
    let mut s_dirty_ready = mk_l1("n-dirty-ready", 45, 0, true);
    s_dirty_ready.unlocked_sites.insert("gemini".into(), false);
    snaps.insert("n-dirty-ready".into(), s_dirty_ready);
    // Repeat offender (>= 3 hits in 24h) -> must stay banned from automatic background sweep.
    snaps.insert("n-dirty-repeat3".into(), mk_l1("n-dirty-repeat3", 180, 3, true));

    // FullPeriodic with legacy `prewarm_backup_count = 1` sweeps ALL eligible standbys in priority order:
    // never probed -> 24h dirty-history >=10m -> stale >=30m -> cooldown-ready dirty -> refresh >=15m;
    // skips active, <15m fresh, and >=3 repeat offender.
    let full = select_pool_sweep_candidates(
        &group,
        &nodes,
        &snaps,
        &req,
        "n-active",
        &ranked,
        GuardCycleMode::FullPeriodic,
        1,
        30,
        now,
    );
    let full_ids: Vec<&str> = full.iter().map(|n| n.id.as_str()).collect();
    assert_eq!(
        full_ids,
        vec![
            "n-never",
            "n-hist-12m",
            "n-stale-40m",
            "n-dirty-ready",
            "n-refresh-20m",
        ]
    );

    // Opt-out (`prewarm_backup_count == 0`) still preserves legacy behavior (only 1 dirty recheck).
    let opt_out = select_pool_sweep_candidates(
        &group,
        &nodes,
        &snaps,
        &req,
        "n-active",
        &ranked,
        GuardCycleMode::FullPeriodic,
        0,
        30,
        now,
    );
    let opt_out_ids: Vec<&str> = opt_out.iter().map(|n| n.id.as_str()).collect();
    assert_eq!(opt_out_ids, vec!["n-dirty-ready"]);

    // TargetedRetryOrStale must ALSO block chronic >=3 repeat offenders and currently-dirty nodes
    // from being pulled into quick prewarm even when ranked first and stale.
    let ranked_with_bad = vec![
        "n-dirty-repeat3".to_string(),
        "n-dirty-ready".to_string(),
        "n-stale-40m".to_string(),
    ];
    let targeted = select_pool_sweep_candidates(
        &group,
        &nodes,
        &snaps,
        &req,
        "n-active",
        &ranked_with_bad,
        GuardCycleMode::TargetedRetryOrStale,
        1,
        30,
        now,
    );
    let targeted_ids: Vec<&str> = targeted.iter().map(|n| n.id.as_str()).collect();
    assert!(
        !targeted_ids.contains(&"n-dirty-repeat3"),
        "TargetedRetryOrStale must never pull >=3 repeat offender into quick prewarm"
    );
    assert!(targeted_ids.contains(&"n-stale-40m"));

    // Even when a chronic >=3 repeat offender's snapshot is STALE, evaluate_pre_switch_fresh_snapshot
    // must immediately reject it (RiskDetected) rather than returning None and allowing live recheck.
    let stale_chronic = snaps.get("n-dirty-repeat3").unwrap();
    assert!(matches!(
        evaluate_pre_switch_fresh_snapshot(Some(stale_chronic), &req, 30, now),
        Some(PreSwitchVerifyOutcome::RiskDetected { .. })
    ));
}
