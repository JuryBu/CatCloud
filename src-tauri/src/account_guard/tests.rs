use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use catcloud_core::models::{
    ChainDialerTarget, HostRelayAffinity, MultiGroup, PreAccelDispatchStrategy, PreAccelRelay,
    ProbeResultRecord, ProbeSnapshot, ProxyNode,
};
use catcloud_core::probe::account_guard::{
    AccountGuardNodeCheckReport, AccountGuardService, AccountGuardVerdict,
};
use catcloud_core::strategy::health_pool::{NodeHealthPool, RuntimeDualHealth};
use chrono::{DateTime, Utc};

use crate::commands::AccountGuardTargetStatusDto;

use super::cycle::{
    InRoundBackupReportAction, classify_in_round_backup_report,
    has_non_outage_evidence_from_batch_or_pool,
};
use super::policy::{
    GuardBackoffTracker, GuardCycleMode, GuardTargetSpec, aggregate_overall_guard_state,
    compute_guard_loop_next_sleep, evaluate_fresh_snapshot_risk,
    evaluate_pre_switch_fresh_snapshot, google_home_passes_for_snapshot, is_l1_snapshot_stale,
    pick_stale_dirty_recheck_candidates, resolve_pre_switch_fallback_outcome,
    select_pool_sweep_candidates, select_target_indices_for_guard_cycle,
    stale_dirty_recheck_cooldown_secs,
};
use super::probe_exec::{
    format_pre_switch_inconclusive_reason, partition_probe_nodes_with_chain_affinity,
    resolve_chain_entry_relay_node,
};
use super::{
    ACCOUNT_GUARD_CONSECUTIVE_INCONCLUSIVE_SWITCH_THRESHOLD,
    ACCOUNT_GUARD_L1_STALL_ALERT_COOLDOWN_SECS, PreSwitchVerifyOutcome,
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

#[test]
fn l1_stall_alert_threshold_throttles_for_15m_and_resets_on_clear() {
    assert_eq!(ACCOUNT_GUARD_CONSECUTIVE_INCONCLUSIVE_SWITCH_THRESHOLD, 3);
    let mut tracker = GuardBackoffTracker::default();
    let t0 = Instant::now();

    // Rounds 1 and 2 stay below threshold (3).
    let _ = tracker.record_inconclusive("n-stall", t0);
    assert_eq!(tracker.inconclusive_count("n-stall"), 1);
    assert!(!tracker.can_emit_l1_stall_alert("n-stall", t0));

    let t1 = t0 + Duration::from_secs(120);
    let _ = tracker.record_inconclusive("n-stall", t1);
    assert_eq!(tracker.inconclusive_count("n-stall"), 2);
    assert!(!tracker.can_emit_l1_stall_alert("n-stall", t1));

    // Round 3 crosses threshold -> alert allowed once, then throttled for 15 minutes (900s).
    let t2 = t1 + Duration::from_secs(300);
    let _ = tracker.record_inconclusive("n-stall", t2);
    assert_eq!(tracker.inconclusive_count("n-stall"), 3);
    assert!(tracker.can_emit_l1_stall_alert("n-stall", t2));

    tracker.mark_l1_stall_alert_emitted("n-stall", t2);
    // Next 600s inconclusive backoff retry MUST be throttled (< 900s cooldown).
    let t3 = t2 + Duration::from_secs(600);
    let _ = tracker.record_inconclusive("n-stall", t3);
    assert_eq!(tracker.inconclusive_count("n-stall"), 4);
    assert!(
        !tracker.can_emit_l1_stall_alert("n-stall", t3),
        "must throttle repeat L1 stall alerts within 15m window"
    );

    // Once full 15m cooldown elapses, alert becomes eligible again.
    let t4 = t2 + Duration::from_secs(ACCOUNT_GUARD_L1_STALL_ALERT_COOLDOWN_SECS);
    assert!(tracker.can_emit_l1_stall_alert("n-stall", t4));

    // Clearing the node resets both inconclusive count and alert throttle timestamp.
    tracker.clear_node("n-stall");
    assert_eq!(tracker.inconclusive_count("n-stall"), 0);
    assert!(!tracker.can_emit_l1_stall_alert("n-stall", t4));
}

#[test]
fn l1_stall_non_outage_check_accepts_batch_l0_l1_or_fresh_pool_and_rejects_stale_outage() {
    let t0 = Instant::now();
    let mk_node = |id: &str| ProxyNode {
        id: id.to_string(),
        name: id.to_string(),
        enabled: true,
        ..Default::default()
    };
    let nodes = vec![mk_node("n-active"), mk_node("n-peer")];
    let group = MultiGroup {
        id: "g1".into(),
        name: "TW".into(),
        member_node_ids: vec!["n-active".into(), "n-peer".into()],
        active_node_id: Some("n-active".into()),
        ..Default::default()
    };

    // Case 1: Empty batch + empty health pool -> no local evidence yet (caller falls back to domestic 204).
    let empty_reports: HashMap<String, AccountGuardNodeCheckReport> = HashMap::new();
    let empty_pool = NodeHealthPool::new();
    assert!(!has_non_outage_evidence_from_batch_or_pool(
        &group,
        "n-active",
        &nodes,
        &empty_reports,
        &empty_pool,
        t0,
    ));

    // Case 2: Another node in the same batch passed L0 (`builtin_latency` ok) even with inconclusive L1.
    let mut batch_l0 = HashMap::new();
    batch_l0.insert(
        "n-peer".to_string(),
        AccountGuardNodeCheckReport {
            node_id: "n-peer".to_string(),
            verdict: AccountGuardVerdict::Inconclusive {
                reasons: vec!["timeout".into()],
                exit_country: None,
                ip_risk_level: None,
                checked_services: vec!["google_clean".into()],
                checked_at: "2026-12-09T00:00:00Z".into(),
            },
            records: vec![ProbeResultRecord {
                node_id: "n-peer".into(),
                probe_id: "builtin_latency".into(),
                ok: true,
                latency_ms: Some(92.0),
                ..Default::default()
            }],
        },
    );
    assert!(has_non_outage_evidence_from_batch_or_pool(
        &group,
        "n-active",
        &nodes,
        &batch_l0,
        &empty_pool,
        t0,
    ));

    // Case 3: Another group member has FullHealthy in NodeHealthPool within 120s -> confirmed non-outage,
    // while stale (> 120s) health pool entry does NOT count.
    let mut pool = NodeHealthPool::new();
    pool.record_probe_result("n-peer", RuntimeDualHealth::FullHealthy, Some(75.0), t0);
    assert!(has_non_outage_evidence_from_batch_or_pool(
        &group,
        "n-active",
        &nodes,
        &empty_reports,
        &pool,
        t0 + Duration::from_secs(119),
    ));
    assert!(!has_non_outage_evidence_from_batch_or_pool(
        &group,
        "n-active",
        &nodes,
        &empty_reports,
        &pool,
        t0 + Duration::from_secs(121),
    ));
}

#[test]
fn chain_affinity_partitioning_buckets_by_entry_relay_and_never_overrides_chained_landing_node() {
    let relay_a = PreAccelRelay {
        id: "relay-a".into(),
        name: "Relay-A".into(),
        server: "203.0.113.10".into(),
        port: 443,
        protocol: "anytls".into(),
        password: "pass".into(),
        priority: 10,
        enabled: true,
        ..Default::default()
    };
    let relay_b = PreAccelRelay {
        id: "relay-b".into(),
        name: "Relay-B".into(),
        server: "198.51.100.20".into(),
        port: 443,
        protocol: "anytls".into(),
        password: "pass".into(),
        priority: 20,
        enabled: true,
        ..Default::default()
    };
    let relays = vec![relay_a, relay_b];

    // Underlying domestic-443 entry relay (marked entry_direct_verified=true, revived by affinity relay-b).
    let entry_hk = ProxyNode {
        id: "hk-entry".into(),
        name: "HK-Entry".into(),
        protocol: "anytls".into(),
        server: "hk-entry.example.com".into(),
        port: 443,
        entry_is_cn: Some(true),
        entry_direct_verified: true,
        preaccel_eligible: true,
        preaccel_override: None,
        affinity_relay_ids: vec!["relay-b".into()],
        enabled: true,
        ..Default::default()
    };
    // Chained landing node pointing to a relay group whose active member is `hk-entry`.
    let tw_landing = ProxyNode {
        id: "tw-landing".into(),
        name: "TW-Landing".into(),
        protocol: "vless".into(),
        server: "tw-land.example.com".into(),
        port: 443,
        entry_direct_verified: true,
        preaccel_eligible: true,
        preaccel_override: None,
        chain_dialer: Some(ChainDialerTarget::Group {
            group_id: "grp-hk-relay".into(),
        }),
        enabled: true,
        ..Default::default()
    };
    let relay_group = MultiGroup {
        id: "grp-hk-relay".into(),
        name: "HK前置组".into(),
        member_node_ids: vec!["hk-entry".into()],
        active_node_id: Some("hk-entry".into()),
        ..Default::default()
    };

    let all_nodes = vec![entry_hk.clone(), tw_landing.clone()];
    let all_groups = vec![relay_group];
    let mut affinities = HashMap::new();
    affinities.insert(
        "hk-entry.example.com".to_string(),
        HostRelayAffinity {
            host_key: "hk-entry.example.com".into(),
            relay_ids: vec!["relay-b".into()],
            ..Default::default()
        },
    );

    let items = vec![(tw_landing, ())];
    let buckets = partition_probe_nodes_with_chain_affinity(
        &items,
        &all_nodes,
        &all_groups,
        &relays,
        PreAccelDispatchStrategy::Auto,
        true,
        Some(&affinities),
    );
    assert_eq!(buckets.len(), 1);
    let bucket = &buckets[0];
    // Bucketed by underlying entry relay's affinity relay (`relay-b`).
    let bucket_relay_ids: Vec<&str> = bucket.relays.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(bucket_relay_ids, vec!["relay-b"]);
    assert_eq!(bucket.strategy, PreAccelDispatchStrategy::Fallback);

    // Chained landing node itself MUST NOT have `preaccel_override = Some(true)` forced on it.
    let probe_landing = &bucket.items[0].0;
    assert_eq!(probe_landing.id, "tw-landing");
    assert_eq!(probe_landing.preaccel_override, None);
    assert!(probe_landing.entry_direct_verified);

    // Underlying entry relay inside `chain_ctx.extra_nodes` MUST carry the affinity override!
    let ctx_entry = bucket
        .chain_ctx
        .extra_nodes
        .iter()
        .find(|n| n.id == "hk-entry")
        .expect("entry relay present in chain_ctx.extra_nodes");
    assert_eq!(ctx_entry.preaccel_override, Some(true));
    assert!(!ctx_entry.entry_direct_verified);
}

#[test]
fn stale_dirty_rescue_in_round_report_requires_full_service_coverage_and_strict_live_copy() {
    // Group A only probed `google_clean`; Group B requires both `google_clean` AND `claude`.
    let partial_clean = AccountGuardVerdict::Clean {
        exit_country: Some("TW".into()),
        ip_risk_level: Some("clean".into()),
        checked_services: vec!["google_clean".into()],
        checked_at: "2026-12-09T12:00:00Z".into(),
    };
    let group_b_required = vec![
        AccountGuardService::GoogleClean,
        AccountGuardService::Claude,
    ];
    assert_eq!(
        classify_in_round_backup_report(&partial_clean, &group_b_required),
        InRoundBackupReportAction::NeedReprobeForMissingServices,
        "stale-dirty rescue MUST NOT accept a Clean report missing required services like Claude"
    );

    // Once all required services are covered, the Clean report can be reused directly.
    let full_clean = AccountGuardVerdict::Clean {
        exit_country: Some("TW".into()),
        ip_risk_level: Some("clean".into()),
        checked_services: vec!["google_clean".into(), "claude".into()],
        checked_at: "2026-12-09T12:00:00Z".into(),
    };
    assert_eq!(
        classify_in_round_backup_report(&full_clean, &group_b_required),
        InRoundBackupReportAction::AcceptClean
    );

    // RiskDetected and Inconclusive still map to their respective skip actions.
    let risk = AccountGuardVerdict::RiskDetected {
        reasons: vec!["Claude 受限".into()],
        exit_country: Some("HK".into()),
        ip_risk_level: None,
        checked_services: vec!["google_clean".into()],
        failed_services: vec!["claude".into()],
        checked_at: "2026-12-09T12:00:00Z".into(),
    };
    assert_eq!(
        classify_in_round_backup_report(&risk, &group_b_required),
        InRoundBackupReportAction::SkipRisk
    );
    let inc = AccountGuardVerdict::Inconclusive {
        reasons: vec!["timeout".into()],
        exit_country: None,
        ip_risk_level: None,
        checked_services: vec!["google_clean".into()],
        checked_at: "2026-12-09T12:00:00Z".into(),
    };
    assert_eq!(
        classify_in_round_backup_report(&inc, &group_b_required),
        InRoundBackupReportAction::SkipInconclusive
    );

    // P2-5: `force_live_probe == true` must never emit contradictory "放行应急切优" wording.
    let strict_msg = format_pre_switch_inconclusive_reason("切前验净超时或被取消", true);
    assert!(strict_msg.contains("严格实时验净未通过，拒绝切入"));
    assert!(!strict_msg.contains("放行应急切优"));

    let emergency_msg = format_pre_switch_inconclusive_reason("切前验净超时或被取消", false);
    assert!(emergency_msg.contains("放行应急切优并在切入后立即补验"));
    assert!(!emergency_msg.contains("拒绝切入"));
}

#[test]
fn busy_defer_cap_enforces_ten_minute_limit_before_active_only_override() {
    let t0 = Instant::now();
    assert!(!super::should_force_active_only_after_busy_defer(None, t0));
    assert!(!super::should_force_active_only_after_busy_defer(
        Some(t0),
        t0 + Duration::from_secs(super::ACCOUNT_GUARD_MAX_BUSY_DEFER_SECS - 1),
    ));
    assert!(super::should_force_active_only_after_busy_defer(
        Some(t0),
        t0 + Duration::from_secs(super::ACCOUNT_GUARD_MAX_BUSY_DEFER_SECS),
    ));
    assert_eq!(super::ACCOUNT_GUARD_HIGH_THROUGHPUT_THRESHOLD_BPS, 1024 * 1024);

    // Counterexample 1: Err("busy") / Err("cancelled") MUST preserve prior `busy_deferred_since`
    // rather than resetting the 10-minute deferral clock to zero.
    let t_later = t0 + Duration::from_secs(super::ACCOUNT_GUARD_MAX_BUSY_DEFER_SECS + 5);
    assert_eq!(
        super::resolve_busy_defer_after_cycle(Some(t0), true, false, true, t_later),
        Some(t0)
    );
    // Counterexample 2: Ok under active-only override while traffic remains high re-anchors to
    // `Some(t_later)` to prevent hot-looping, yet does NOT advance `last_periodic_run_at`.
    assert_eq!(
        super::resolve_busy_defer_after_cycle(Some(t0), true, true, true, t_later),
        Some(t_later)
    );
    assert!(!super::should_advance_periodic_after_cycle(
        GuardCycleMode::FullPeriodic,
        Some(t0),
        true,
        true
    ));
    // Once high throughput ends, normal FullPeriodic advances `last_periodic_run_at` and clears defer.
    assert_eq!(
        super::resolve_busy_defer_after_cycle(Some(t0), false, true, false, t_later),
        None
    );
    assert!(super::should_advance_periodic_after_cycle(
        GuardCycleMode::FullPeriodic,
        Some(t0),
        true,
        false
    ));
}

#[test]
fn partition_probe_nodes_supports_legacy_raw_dialer_proxy_chains_without_forcing_landing_override() {
    let relay_a = PreAccelRelay {
        id: "relay-a".into(),
        name: "云A".into(),
        server: "198.51.100.1".into(),
        port: 443,
        protocol: "anytls".into(),
        password: "pass".into(),
        priority: 10,
        enabled: true,
        ..Default::default()
    };
    let relay_b = PreAccelRelay {
        id: "relay-b".into(),
        name: "云B".into(),
        server: "198.51.100.2".into(),
        port: 443,
        protocol: "anytls".into(),
        password: "pass".into(),
        priority: 20,
        enabled: true,
        ..Default::default()
    };
    let relays = vec![relay_a, relay_b];

    let entry_hk = ProxyNode {
        id: "hk-entry".into(),
        sub_id: "sub-1".into(),
        name: "HK-Entry".into(),
        protocol: "anytls".into(),
        server: "hk-entry.example.com".into(),
        port: 443,
        entry_is_cn: Some(true),
        entry_direct_verified: true,
        preaccel_eligible: true,
        preaccel_override: None,
        affinity_relay_ids: vec!["relay-b".into()],
        enabled: true,
        ..Default::default()
    };
    // Legacy `raw_config["dialer-proxy"]` pointing to upstream group by name.
    let tw_legacy_group = ProxyNode {
        id: "tw-legacy-group".into(),
        sub_id: "sub-1".into(),
        name: "TW-Legacy-Group".into(),
        protocol: "vless".into(),
        server: "tw-land.example.com".into(),
        port: 443,
        entry_direct_verified: true,
        preaccel_eligible: true,
        preaccel_override: None,
        raw_config: serde_json::json!({
            "name": "TW-Legacy-Group",
            "dialer-proxy": "HK前置组"
        }),
        enabled: true,
        ..Default::default()
    };
    // Legacy `raw_config["dialer_proxy"]` pointing directly to upstream node by name.
    let us_legacy_node = ProxyNode {
        id: "us-legacy-node".into(),
        sub_id: "sub-1".into(),
        name: "US-Legacy-Node".into(),
        protocol: "vless".into(),
        server: "us-land.example.com".into(),
        port: 443,
        entry_direct_verified: true,
        preaccel_eligible: true,
        preaccel_override: None,
        raw_config: serde_json::json!({
            "name": "US-Legacy-Node",
            "dialer_proxy": "HK-Entry"
        }),
        enabled: true,
        ..Default::default()
    };
    // Broken/unresolved legacy dialer-proxy landing node (must stay in default bucket without override).
    let broken_legacy = ProxyNode {
        id: "de-broken-legacy".into(),
        sub_id: "sub-1".into(),
        name: "DE-Broken-Legacy".into(),
        protocol: "vless".into(),
        server: "hk-entry.example.com".into(),
        port: 8443,
        entry_direct_verified: true,
        preaccel_eligible: true,
        preaccel_override: None,
        raw_config: serde_json::json!({
            "name": "DE-Broken-Legacy",
            "dialer-proxy": "Missing-Front"
        }),
        enabled: true,
        ..Default::default()
    };
    let relay_group = MultiGroup {
        id: "grp-hk-relay".into(),
        name: "HK前置组".into(),
        member_node_ids: vec!["hk-entry".into()],
        active_node_id: Some("hk-entry".into()),
        ..Default::default()
    };

    let all_nodes = vec![
        entry_hk.clone(),
        tw_legacy_group.clone(),
        us_legacy_node.clone(),
        broken_legacy.clone(),
    ];
    let all_groups = vec![relay_group.clone()];

    // Direct helper `resolve_chain_entry_relay_node` resolves both legacy group and node hops.
    let nodes_by_id: HashMap<&str, &ProxyNode> =
        all_nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let groups_by_id: HashMap<&str, &MultiGroup> =
        all_groups.iter().map(|g| (g.id.as_str(), g)).collect();
    assert_eq!(
        resolve_chain_entry_relay_node(&tw_legacy_group, &nodes_by_id, &groups_by_id)
            .map(|n| n.id.as_str()),
        Some("hk-entry")
    );
    assert_eq!(
        resolve_chain_entry_relay_node(&us_legacy_node, &nodes_by_id, &groups_by_id)
            .map(|n| n.id.as_str()),
        Some("hk-entry")
    );
    assert!(
        resolve_chain_entry_relay_node(&broken_legacy, &nodes_by_id, &groups_by_id).is_none()
    );

    let mut affinities = HashMap::new();
    affinities.insert(
        "hk-entry.example.com".to_string(),
        HostRelayAffinity {
            host_key: "hk-entry.example.com".into(),
            relay_ids: vec!["relay-b".into()],
            ..Default::default()
        },
    );

    let items = vec![
        (tw_legacy_group, ()),
        (us_legacy_node, ()),
        (broken_legacy, ()),
    ];
    let buckets = partition_probe_nodes_with_chain_affinity(
        &items,
        &all_nodes,
        &all_groups,
        &relays,
        PreAccelDispatchStrategy::Auto,
        true,
        Some(&affinities),
    );
    assert_eq!(buckets.len(), 2);

    // Bucket 1: both valid legacy chained landings routed into `relay-b` via `hk-entry` affinity.
    let aff_bucket = buckets
        .iter()
        .find(|b| b.relays.len() == 1 && b.relays[0].id == "relay-b")
        .expect("affinity bucket for legacy chains");
    assert_eq!(aff_bucket.strategy, PreAccelDispatchStrategy::Fallback);
    assert_eq!(aff_bucket.items.len(), 2);
    for (landing, _) in &aff_bucket.items {
        assert_eq!(landing.preaccel_override, None);
        assert!(landing.entry_direct_verified);
    }
    let ctx_entry = aff_bucket
        .chain_ctx
        .extra_nodes
        .iter()
        .find(|n| n.id == "hk-entry")
        .expect("entry relay present in chain_ctx.extra_nodes");
    assert_eq!(ctx_entry.preaccel_override, Some(true));
    assert!(!ctx_entry.entry_direct_verified);
    for id in ["tw-legacy-group", "us-legacy-node"] {
        let ctx_landing = aff_bucket
            .chain_ctx
            .extra_nodes
            .iter()
            .find(|n| n.id == id)
            .unwrap();
        assert_eq!(ctx_landing.preaccel_override, None);
        assert!(ctx_landing.entry_direct_verified);
    }

    // Bucket 2: broken legacy chain stays in default relay bucket and NEVER gets landing override.
    let default_bucket = buckets
        .iter()
        .find(|b| b.relays.len() == 2)
        .expect("default bucket for broken legacy chain");
    assert_eq!(default_bucket.items.len(), 1);
    assert_eq!(default_bucket.items[0].0.id, "de-broken-legacy");
    assert_eq!(default_bucket.items[0].0.preaccel_override, None);
    assert!(default_bucket.items[0].0.entry_direct_verified);
}

#[test]
fn partial_single_service_timeout_does_not_accumulate_l1_stall_or_discard_green_records() {
    use super::cycle::batch_shows_widespread_group_l1_timeout;
    use super::policy::report_indicates_channel_l1_stall;
    use super::probe_exec::should_persist_record_in_inconclusive_report;
    use catcloud_core::probe::account_guard::{
        AccountGuardNodeCheckReport, AccountGuardService, AccountGuardVerdict,
    };

    let services = vec![
        AccountGuardService::GoogleClean,
        AccountGuardService::Gemini,
        AccountGuardService::Claude,
        AccountGuardService::ChatGpt,
    ];
    let now_rfc = Utc::now().to_rfc3339();
    let mk_rec = |pid: &str, ok: bool, google_clean: Option<bool>, risk: Option<&str>| ProbeResultRecord {
        node_id: "tw-07".into(),
        probe_id: pid.into(),
        tested_at: now_rfc.clone(),
        ok,
        google_clean,
        ip_risk_level: risk.map(ToString::to_string),
        ..Default::default()
    };

    // 1. Evening-peak reproduction: Google + Gemini + ChatGPT all green, ONLY Claude timed out.
    let partial_claude_only = AccountGuardNodeCheckReport {
        node_id: "tw-07".into(),
        verdict: AccountGuardVerdict::Inconclusive {
            reasons: vec!["Claude 复核遇到网络超时或临时故障".into()],
            exit_country: Some("TW".into()),
            ip_risk_level: Some("datacenter".into()),
            checked_services: vec!["google_clean".into(), "gemini".into(), "claude".into(), "chatgpt".into()],
            checked_at: now_rfc.clone(),
        },
        records: vec![
            mk_rec("builtin_google_cn", true, Some(true), None),
            mk_rec("builtin_unlock_gemini", true, None, Some("datacenter")),
            mk_rec("builtin_unlock_chatgpt", true, None, Some("datacenter")),
            mk_rec("builtin_unlock_claude", false, None, Some("datacenter")),
            mk_rec("builtin_latency", true, None, None),
        ],
    };
    assert!(
        !report_indicates_channel_l1_stall(Some(&partial_claude_only), &services),
        "partial single-provider Claude timeout with green Google+Gemini+ChatGPT MUST NOT be classified as channel L1 stall"
    );

    // Partial inconclusive persistence keeps green L0/Google/Gemini/ChatGPT, skips failed Claude.
    assert!(should_persist_record_in_inconclusive_report(
        &partial_claude_only.records[0],
        true,
        Some("datacenter"),
        false
    ));
    assert!(should_persist_record_in_inconclusive_report(
        &partial_claude_only.records[1],
        true,
        Some("datacenter"),
        false
    ));
    assert!(should_persist_record_in_inconclusive_report(
        &partial_claude_only.records[2],
        true,
        Some("datacenter"),
        false
    ));
    assert!(!should_persist_record_in_inconclusive_report(
        &partial_claude_only.records[3],
        true,
        Some("datacenter"),
        false
    ));
    assert!(should_persist_record_in_inconclusive_report(
        &partial_claude_only.records[4],
        true,
        Some("datacenter"),
        false
    ));
    // Anti-false-green guard: Gemini ok=true MUST NOT persist when GoogleClean did NOT confirm clean!
    assert!(!should_persist_record_in_inconclusive_report(
        &partial_claude_only.records[1],
        false,
        Some("datacenter"),
        false
    ));
    // Proxy-risk record or proxy-risk report MUST NOT persist L1 records as green.
    let proxy_risk_rec = mk_rec("builtin_unlock_chatgpt", true, None, Some("proxy_risk"));
    assert!(!should_persist_record_in_inconclusive_report(
        &proxy_risk_rec,
        true,
        Some("datacenter"),
        false
    ));
    assert!(!should_persist_record_in_inconclusive_report(
        &partial_claude_only.records[2],
        true,
        Some("proxy_risk"),
        false
    ));
    // Anti-whitewash & cooldown guard: when existing SQLite snapshot already flags explicit risk,
    // partial inconclusive reports MUST ONLY allow L0 latency and refuse ALL L1 records!
    assert!(!should_persist_record_in_inconclusive_report(
        &partial_claude_only.records[0],
        true,
        Some("datacenter"),
        true
    ));
    assert!(!should_persist_record_in_inconclusive_report(
        &partial_claude_only.records[2],
        true,
        Some("datacenter"),
        true
    ));
    assert!(should_persist_record_in_inconclusive_report(
        &partial_claude_only.records[4],
        true,
        Some("datacenter"),
        true
    ));
    // Blocked `yt_gl` (e.g. MO) and uninformative `"unknown"` IP risk MUST NOT persist as green.
    let mut blocked_yt = mk_rec("builtin_google_cn", true, Some(true), None);
    blocked_yt.yt_gl = Some("MO".into());
    assert!(!should_persist_record_in_inconclusive_report(
        &blocked_yt,
        true,
        Some("datacenter"),
        false
    ));
    let unknown_ip_rec = mk_rec("builtin_unlock_chatgpt", true, None, Some("unknown"));
    assert!(!should_persist_record_in_inconclusive_report(
        &unknown_ip_rec,
        true,
        Some("unknown"),
        false
    ));

    // Empty required_services on an Inconclusive report must fail closed as channel stall.
    assert!(report_indicates_channel_l1_stall(
        Some(&partial_claude_only),
        &[]
    ));

    // 2. Single-AI Claude-only group: if the ONLY required AI service timed out (0 AI passed),
    //    it DOES count as a channel/target stall.
    let claude_only_group = vec![AccountGuardService::GoogleClean, AccountGuardService::Claude];
    assert!(report_indicates_channel_l1_stall(
        Some(&partial_claude_only),
        &claude_only_group
    ));

    // 3. True channel L1 stall: GoogleClean itself timed out -> MUST return true.
    let google_timeout_report = AccountGuardNodeCheckReport {
        node_id: "tw-07".into(),
        verdict: AccountGuardVerdict::Inconclusive {
            reasons: vec!["Google 纯净度复核遇到网络超时或临时服务端异常".into()],
            exit_country: None,
            ip_risk_level: None,
            checked_services: vec![
                "google_clean".into(),
                "gemini".into(),
                "claude".into(),
                "chatgpt".into(),
            ],
            checked_at: now_rfc.clone(),
        },
        records: vec![
            mk_rec("builtin_google_cn", false, Some(false), None),
            mk_rec("builtin_unlock_gemini", true, None, None),
        ],
    };
    assert!(report_indicates_channel_l1_stall(
        Some(&google_timeout_report),
        &services
    ));
    assert!(report_indicates_channel_l1_stall(None, &services));

    // 4. GuardBackoffTracker separates retry backoff from per-scope channel L1 stall streaks:
    //    shared active node across a multi-AI group and a single-AI group tracks L1 stall counts
    //    strictly independently per (scope_id, node_id).
    let mut tracker = GuardBackoffTracker::default();
    let t0 = Instant::now();
    for i in 0..5u64 {
        let _ = tracker.record_inconclusive_with_stall_flag(
            "tw-07",
            t0 + Duration::from_secs(i * 600),
            false,
        );
        assert_eq!(tracker.l1_stall_count("tw-07"), 0);
        assert!(!tracker.can_emit_l1_stall_alert("tw-07", t0 + Duration::from_secs(i * 600)));
    }
    assert_eq!(tracker.inconclusive_count("tw-07"), 5);

    tracker.clear_node("tw-07");
    for _ in 0..3 {
        tracker.record_l1_stall_round_for_scope("g-claude-only", "tw-07");
        tracker.clear_l1_stall_count_for_scope("g-multi-ai", "tw-07");
    }
    assert_eq!(tracker.l1_stall_count_for_scope("g-claude-only", "tw-07"), 3);
    assert_eq!(tracker.l1_stall_count_for_scope("g-multi-ai", "tw-07"), 0);
    assert!(tracker.can_emit_l1_stall_alert_for_scope("g-claude-only", "tw-07", t0));
    assert!(!tracker.can_emit_l1_stall_alert_for_scope("g-multi-ai", "tw-07", t0));
    tracker.mark_l1_stall_alert_emitted_for_scope("g-claude-only", "tw-07", t0);
    assert!(!tracker.can_emit_l1_stall_alert_for_scope(
        "g-claude-only",
        "tw-07",
        t0 + Duration::from_secs(60)
    ));
    let mut keep_scopes = HashSet::new();
    keep_scopes.insert(("g-multi-ai", "tw-07"));
    tracker.prune_inactive_scopes(&keep_scopes);
    assert_eq!(tracker.l1_stall_count_for_scope("g-claude-only", "tw-07"), 0);

    // 5. Group-wide L1 timeout guard suppresses L1StallBlackhole ONLY when >= 2 standby members
    //    in the same batch suffered channel-level L1 stalls on THIS group's required_services
    //    and 0 standbys passed on those services.
    let nodes: Vec<ProxyNode> = ["tw-07", "tw-06", "tw-05"]
        .into_iter()
        .map(|id| ProxyNode {
            id: id.into(),
            sub_id: "sub-1".into(),
            name: id.into(),
            protocol: "trojan".into(),
            enabled: true,
            ..Default::default()
        })
        .collect();
    let group = MultiGroup {
        id: "g-tw".into(),
        name: "台湾多选组".into(),
        member_node_ids: vec!["tw-07".into(), "tw-06".into(), "tw-05".into()],
        active_node_id: Some("tw-07".into()),
        ..Default::default()
    };
    let mut reports: HashMap<String, AccountGuardNodeCheckReport> = HashMap::new();
    for id in ["tw-07", "tw-06", "tw-05"] {
        let mut rep = google_timeout_report.clone();
        rep.node_id = id.into();
        reports.insert(id.into(), rep);
    }
    assert_eq!(
        batch_shows_widespread_group_l1_timeout(&group, "tw-07", &nodes, &reports, &services),
        Some(2)
    );
    // Crucial counterexample (A-P1-1): active node has a genuine Google channel blackhole, while
    // both standbys have green Google+Gemini+ChatGPT and only timed out on Claude (`Inconclusive`).
    // Under multi-AI `services`, standbys are NOT channel-stalled -> MUST return `None` so real
    // active blackhole is NEVER suppressed!
    let mut partial_standby_reports: HashMap<String, AccountGuardNodeCheckReport> = HashMap::new();
    partial_standby_reports.insert("tw-07".into(), google_timeout_report.clone());
    for id in ["tw-06", "tw-05"] {
        let mut rep = partial_claude_only.clone();
        rep.node_id = id.into();
        partial_standby_reports.insert(id.into(), rep);
    }
    assert_eq!(
        batch_shows_widespread_group_l1_timeout(
            &group,
            "tw-07",
            &nodes,
            &partial_standby_reports,
            &services
        ),
        None,
        "partial single-provider standby timeouts must NEVER suppress a genuine active L1 blackhole"
    );
    // Conversely, for a Claude-only group where all standbys failed Claude, widespread suppression DOES apply.
    assert_eq!(
        batch_shows_widespread_group_l1_timeout(
            &group,
            "tw-07",
            &nodes,
            &partial_standby_reports,
            &claude_only_group
        ),
        Some(2)
    );
    // Cross-group coverage guard (A-P1-3 / B-P2-2): standbys probed ONLY for `[GoogleClean, Gemini]`
    // (never testing `Claude`) MUST be ignored when evaluating a `[GoogleClean, Claude]` group,
    // whether those cross-group reports were `Clean` or `Inconclusive`.
    let mut cross_group_only: HashMap<String, AccountGuardNodeCheckReport> = HashMap::new();
    cross_group_only.insert("tw-07".into(), partial_claude_only.clone());
    for id in ["tw-06", "tw-05"] {
        cross_group_only.insert(
            id.into(),
            AccountGuardNodeCheckReport {
                node_id: id.into(),
                verdict: AccountGuardVerdict::Inconclusive {
                    reasons: vec!["Gemini 超时".into()],
                    exit_country: Some("TW".into()),
                    ip_risk_level: Some("clean".into()),
                    checked_services: vec!["google_clean".into(), "gemini".into()],
                    checked_at: now_rfc.clone(),
                },
                records: vec![
                    mk_rec("builtin_google_cn", true, Some(true), None),
                    mk_rec("builtin_unlock_gemini", false, None, None),
                ],
            },
        );
    }
    assert_eq!(
        batch_shows_widespread_group_l1_timeout(
            &group,
            "tw-07",
            &nodes,
            &cross_group_only,
            &claude_only_group
        ),
        None,
        "cross-group standby reports that never tested Claude must NOT suppress a Claude-only group"
    );
    reports.get_mut("tw-06").unwrap().verdict = AccountGuardVerdict::Clean {
        exit_country: Some("TW".into()),
        ip_risk_level: Some("clean".into()),
        checked_services: vec![
            "google_clean".into(),
            "gemini".into(),
            "claude".into(),
            "chatgpt".into(),
        ],
        checked_at: now_rfc,
    };
    assert_eq!(
        batch_shows_widespread_group_l1_timeout(&group, "tw-07", &nodes, &reports, &services),
        None
    );
}

#[test]
fn live_relay_guidance_promotes_runtime_backup_and_avoids_quarantined_primary_in_isolated_probes() {
    use super::probe_exec::apply_live_relay_guidance_to_probe_relays;
    use crate::watchdog::{ChainRuntime, LivePreAccelRelayGuidance};
    use catcloud_core::models::{PreAccelDispatchStrategy, PreAccelRelay};

    let mk_relay = |id: &str, name: &str, prio: i32| PreAccelRelay {
        id: id.into(),
        name: name.into(),
        provider: "aliyun".into(),
        region: "CN".into(),
        server: format!("{id}.example.invalid"),
        port: 443,
        protocol: "anytls".into(),
        password: "pw".into(),
        priority: prio,
        enabled: true,
        ..Default::default()
    };
    // Static priority order puts HZ #1, SH #2, TX #3 (with slash-sanitized display name).
    // Give SH all 6 static DB degradation fields to verify unconditional clearing on promotion!
    let mut sh_soft = mk_relay("r-sh", "阿里云上海443", 2);
    sh_soft.last_up_mbps = Some(0.4);
    sh_soft.last_down_mbps = Some(0.5);
    sh_soft.last_mbps = Some(0.6);
    sh_soft.last_direct_up_mbps = Some(0.7);
    sh_soft.last_direct_down_mbps = Some(0.8);
    sh_soft.last_probe_ms = Some(150.0);
    let relays = vec![
        mk_relay("r-hz", "阿里云杭州443/主力", 1),
        sh_soft,
        mk_relay("r-tx", "腾讯云上海443", 3),
    ];

    // 1. Runtime preaccel_guard / cross_cloud failed over from hard-broken HZ to pinned backup SH
    //    (even when SH is NOT in `soft_degraded_relay_names`, e.g. fresh cross_cloud switch!):
    //    isolated probes MUST drop multi-host `Auto` (`lb_active == true`) to `Fallback`, promote
    //    SH to index 0, unconditionally clear ALL 6 static DB degradation fields so
    //    `isolated_runner` (`is_relay_degraded_in_pool`) cannot re-sort SH down, and omit HZ!
    let compiled_names =
        catcloud_core::preaccel::generator::build_compiled_relay_id_to_proxy_name(&relays);
    let mut hard_unhealthy = HashSet::new();
    hard_unhealthy.insert(compiled_names["r-hz"].clone());
    let mut soft_degraded = HashSet::new();
    soft_degraded.insert(compiled_names["r-sh"].clone());
    let pinned_guidance = LivePreAccelRelayGuidance {
        degraded_direct: false,
        pinned_single_relay: true,
        active_relay_name: Some(compiled_names["r-sh"].clone()),
        hard_unhealthy_relay_names: hard_unhealthy.clone(),
        ..Default::default()
    };
    let (ordered, strategy) = apply_live_relay_guidance_to_probe_relays(
        relays.clone(),
        PreAccelDispatchStrategy::Auto,
        true,
        Some(&pinned_guidance),
    );
    assert_eq!(strategy, PreAccelDispatchStrategy::Fallback);
    assert_eq!(
        ordered.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
        vec!["r-sh", "r-tx"]
    );
    assert_eq!(ordered[0].last_up_mbps, None);
    assert_eq!(ordered[0].last_down_mbps, None);
    assert_eq!(ordered[0].last_mbps, None);
    assert_eq!(ordered[0].last_direct_up_mbps, None);
    assert_eq!(ordered[0].last_direct_down_mbps, None);
    assert_eq!(ordered[0].last_probe_ms, None);

    // 1b. Non-pinned Fallback with hard-broken HZ and live SH: MUST omit hard-broken HZ and clear
    //     all 6 static degradation metrics on SH so `isolated_runner` never flips HZ ahead of SH.
    let non_pinned_guidance = LivePreAccelRelayGuidance {
        degraded_direct: false,
        pinned_single_relay: false,
        active_relay_name: Some(compiled_names["r-sh"].clone()),
        hard_unhealthy_relay_names: hard_unhealthy.clone(),
        ..Default::default()
    };
    let (fb_ordered, fb_strategy) = apply_live_relay_guidance_to_probe_relays(
        relays.clone(),
        PreAccelDispatchStrategy::Fallback,
        false,
        Some(&non_pinned_guidance),
    );
    assert_eq!(fb_strategy, PreAccelDispatchStrategy::Fallback);
    assert_eq!(
        fb_ordered.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
        vec!["r-sh", "r-tx"]
    );
    assert_eq!(fb_ordered[0].last_direct_up_mbps, None);
    assert_eq!(fb_ordered[0].last_probe_ms, None);

    // 2. Under unpinned multi-host Auto/LoadBalance (`lb_active == true`), filter out both
    //    hard-unhealthy and soft-degraded relays when a fully healthy relay remains.
    let lb_guidance = LivePreAccelRelayGuidance {
        degraded_direct: false,
        pinned_single_relay: false,
        active_relay_name: None,
        hard_unhealthy_relay_names: hard_unhealthy.clone(),
        soft_degraded_relay_names: soft_degraded,
        ..Default::default()
    };
    let (lb_ordered, lb_strategy) = apply_live_relay_guidance_to_probe_relays(
        relays.clone(),
        PreAccelDispatchStrategy::Auto,
        true,
        Some(&lb_guidance),
    );
    assert_eq!(lb_strategy, PreAccelDispatchStrategy::Auto);
    assert_eq!(
        lb_ordered.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
        vec!["r-tx"]
    );

    // 3. Under degraded DIRECT (all relays unreachable), isolated probes return empty relay pool.
    let direct_guidance = LivePreAccelRelayGuidance {
        degraded_direct: true,
        pinned_single_relay: false,
        active_relay_name: None,
        hard_unhealthy_relay_names: hard_unhealthy,
        ..Default::default()
    };
    let (direct_relays, _) = apply_live_relay_guidance_to_probe_relays(
        relays,
        PreAccelDispatchStrategy::Fallback,
        false,
        Some(&direct_guidance),
    );
    assert!(direct_relays.is_empty());

    // 4. `ChainRuntime::update_relay_selection` preserves newly blackholed relays from cross-cloud
    //    failover (even if `active_relay` still names the newly blackholed relay, it MUST NOT
    //    whitewash it back to healthy!), marks `pinned_single_relay`, and `clear_relay_health`
    //    wipes it on core stop.
    let runtime = ChainRuntime::default();
    runtime.update_relay_selection(
        Some(compiled_names["r-hz"].clone()),
        false,
        false,
        &[compiled_names["r-hz"].clone()],
        Duration::from_secs(180),
    );
    let pre_switch_guidance = runtime
        .live_preaccel_relay_guidance(Duration::from_secs(180))
        .expect("pre-switch blackhole guidance present");
    assert!(
        pre_switch_guidance
            .hard_unhealthy_relay_names
            .contains(&compiled_names["r-hz"]),
        "active_relay matching newly_blackholed must NEVER whitewash the freshly blackholed relay"
    );
    runtime.update_relay_selection(
        Some(compiled_names["r-sh"].clone()),
        false,
        true,
        &[compiled_names["r-hz"].clone()],
        Duration::from_secs(180),
    );
    let rt_guidance = runtime
        .live_preaccel_relay_guidance(Duration::from_secs(180))
        .expect("fresh guidance present");
    assert!(rt_guidance.pinned_single_relay);
    assert_eq!(
        rt_guidance.active_relay_name.as_deref(),
        Some(compiled_names["r-sh"].as_str())
    );
    assert!(
        rt_guidance
            .hard_unhealthy_relay_names
            .contains(&compiled_names["r-hz"])
    );
    runtime.clear_relay_health();
    assert!(
        runtime
            .live_preaccel_relay_guidance(Duration::from_secs(180))
            .is_none()
    );
}

#[test]
fn disambiguate_node_display_name_handles_whitespace_duplicates_and_disabled_target() {
    use crate::watchdog::disambiguate_node_display_name_with_map;

    let nodes = vec![
        ProxyNode {
            id: "node_aaaaaa11".into(),
            name: "台湾 07 | 2x ".into(),
            enabled: true,
            ..Default::default()
        },
        ProxyNode {
            id: "node_bbbbbb22".into(),
            name: " 台湾 07 | 2x".into(),
            enabled: false,
            ..Default::default()
        },
    ];
    let mut compiled = HashMap::new();
    compiled.insert("node_aaaaaa11".into(), "台湾 07 | 2x".into());
    compiled.insert("node_bbbbbb22".into(), "台湾 07 | 2x (2)".into());

    assert_eq!(
        disambiguate_node_display_name_with_map("node_bbbbbb22", &nodes, Some(&compiled)),
        "台湾 07 | 2x (2)"
    );
    assert_eq!(
        disambiguate_node_display_name_with_map("node_bbbbbb22", &nodes, None),
        " 台湾 07 | 2x (#bbbbbb)"
    );
}

#[test]
fn count_fresh_clean_standby_skipped_counts_only_fresh_zero_dirty_standbys() {
    use chrono::Duration as ChronoDuration;

    let now = Utc::now();
    let now_inst = Instant::now();
    let fresh_ts = (now - ChronoDuration::minutes(5)).to_rfc3339();
    let stale_ts = (now - ChronoDuration::minutes(120)).to_rfc3339();
    let future_ts = (now + ChronoDuration::hours(2)).to_rfc3339();
    let services = vec![AccountGuardService::GoogleClean, AccountGuardService::Gemini];

    let mk_node = |id: &str, enabled: bool| ProxyNode {
        id: id.into(),
        name: id.into(),
        enabled,
        ..Default::default()
    };
    let nodes = vec![
        mk_node("n-active", true),
        mk_node("n-fresh-clean", true),
        mk_node("n-prewarmed", true),
        mk_node("n-dirty-history", true),
        mk_node("n-explicit-risk", true),
        mk_node("n-stale", true),
        mk_node("n-disabled", false),
        mk_node("n-l0-offline", true),
        mk_node("n-in-cooldown", true),
        mk_node("n-missing-positive-gemini", true),
        mk_node("n-future-clock", true),
    ];
    let group = MultiGroup {
        id: "grp-tw".into(),
        name: "台湾多选组".into(),
        member_node_ids: nodes.iter().map(|n| n.id.clone()).collect(),
        active_node_id: Some("n-active".into()),
        ..Default::default()
    };
    let mk_snap = |id: &str, ts: &str, ok: bool, clean: bool, dirty_cnt: u32| {
        let mut s = ProbeSnapshot {
            node_id: id.into(),
            tested_at: ts.into(),
            ok,
            google_clean: Some(clean),
            recent_google_dirty_count: dirty_cnt,
            ..Default::default()
        };
        s.unlocked_sites.insert("gemini".into(), clean);
        s.per_probe_tested_at.insert("builtin_google_cn".into(), ts.into());
        s.per_probe_tested_at.insert("builtin_unlock_gemini".into(), ts.into());
        s
    };
    let mut snaps = HashMap::new();
    snaps.insert("n-fresh-clean".into(), mk_snap("n-fresh-clean", &fresh_ts, true, true, 0));
    snaps.insert("n-prewarmed".into(), mk_snap("n-prewarmed", &fresh_ts, true, true, 0));
    snaps.insert("n-dirty-history".into(), mk_snap("n-dirty-history", &fresh_ts, true, true, 2));
    snaps.insert("n-explicit-risk".into(), mk_snap("n-explicit-risk", &fresh_ts, true, false, 1));
    snaps.insert("n-stale".into(), mk_snap("n-stale", &stale_ts, true, true, 0));
    snaps.insert("n-disabled".into(), mk_snap("n-disabled", &fresh_ts, true, true, 0));
    snaps.insert("n-l0-offline".into(), mk_snap("n-l0-offline", &fresh_ts, false, true, 0));
    snaps.insert("n-in-cooldown".into(), mk_snap("n-in-cooldown", &fresh_ts, true, true, 0));
    let mut missing_gemini = mk_snap("n-missing-positive-gemini", &fresh_ts, true, true, 0);
    missing_gemini.unlocked_sites.remove("gemini");
    snaps.insert("n-missing-positive-gemini".into(), missing_gemini);
    snaps.insert("n-future-clock".into(), mk_snap("n-future-clock", &future_ts, true, true, 0));

    let probed_ids: HashSet<&str> = ["n-prewarmed"].into_iter().collect();
    let cooldowns: HashSet<String> = ["n-in-cooldown".to_string()].into_iter().collect();
    let health_pool = catcloud_core::strategy::NodeHealthPool::new();
    let skipped = super::policy::count_fresh_clean_standby_skipped(
        &group,
        &nodes,
        &snaps,
        &services,
        "n-active",
        &probed_ids,
        &cooldowns,
        Some(&health_pool),
        30,
        now_inst,
        now,
    );
    assert_eq!(
        skipped, 1,
        "only n-fresh-clean should be counted; offline, cooling, unverified, and future-clock standbys must be excluded"
    );
}

#[test]
fn build_target_status_from_cached_snapshot_preserves_risk_clears_on_fresh_clean_and_marks_incomplete_inconclusive() {
    use chrono::Duration as ChronoDuration;

    let now = Utc::now();
    let fresh_ts = (now - ChronoDuration::minutes(5)).to_rfc3339();
    let services = vec![AccountGuardService::GoogleClean, AccountGuardService::Gemini];
    let target = GuardTargetSpec {
        target_kind: "primary_group",
        group: Some(MultiGroup {
            id: "grp-tw".into(),
            name: "台湾多选组".into(),
            ..Default::default()
        }),
        active_node: ProxyNode {
            id: "n-cur".into(),
            name: "TW-01".into(),
            enabled: true,
            ..Default::default()
        },
        active_node_id_in_db: Some("n-cur".into()),
        required_services: services,
        prewarm_candidates: Vec::new(),
    };

    // 1) Switching back to a group still pointing at a dirty node MUST retain `risk_alert`.
    let mut dirty = ProbeSnapshot {
        node_id: "n-cur".into(),
        tested_at: fresh_ts.clone(),
        ok: true,
        google_clean: Some(false),
        ..Default::default()
    };
    dirty.unlocked_sites.insert("gemini".into(), false);
    dirty.per_probe_tested_at.insert("builtin_google_cn".into(), fresh_ts.clone());
    dirty.per_probe_tested_at.insert("builtin_unlock_gemini".into(), fresh_ts.clone());
    let st_risk = super::policy::build_target_status_from_cached_snapshot(
        &target,
        Some(&dirty),
        "TW-01",
        30,
        now,
    );
    assert_eq!(st_risk.state, "risk_alert");
    assert!(!st_risk.reasons.is_empty());

    // 2) Freshly prewarmed clean node transitions cleanly to `protected`.
    let mut clean = ProbeSnapshot {
        node_id: "n-cur".into(),
        tested_at: fresh_ts.clone(),
        ok: true,
        google_clean: Some(true),
        ..Default::default()
    };
    clean.unlocked_sites.insert("gemini".into(), true);
    clean.per_probe_tested_at.insert("builtin_google_cn".into(), fresh_ts.clone());
    clean.per_probe_tested_at.insert("builtin_unlock_gemini".into(), fresh_ts.clone());
    let st_clean = super::policy::build_target_status_from_cached_snapshot(
        &target,
        Some(&clean),
        "TW-01",
        30,
        now,
    );
    assert_eq!(st_clean.state, "protected");
    assert!(st_clean.reasons.is_empty());

    // 3) Missing positive Gemini evidence must NOT fabricate `protected`.
    let mut incomplete = clean.clone();
    incomplete.unlocked_sites.remove("gemini");
    let st_inc = super::policy::build_target_status_from_cached_snapshot(
        &target,
        Some(&incomplete),
        "TW-01",
        30,
        now,
    );
    assert_eq!(st_inc.state, "inconclusive");
}

#[test]
fn v0327_independent_group_guard_scope_skips_unrelated_and_protects_ai_or_opaque_groups() {
    use super::cycle::resolve_group_required_account_guard_services;

    let global_protected = vec![
        "google_clean".to_string(),
        "gemini".to_string(),
        "claude".to_string(),
        "chatgpt".to_string(),
        "windsurf".to_string(),
    ];

    // 1. Primary group ALWAYS protects full global set union hard_gates.
    let primary = MultiGroup {
        id: "grp-tw".to_string(),
        name: "台湾多选组".to_string(),
        independent_routing: false,
        hard_gates: Vec::new(),
        match_rules: Vec::new(),
        ..Default::default()
    };
    let primary_svcs =
        resolve_group_required_account_guard_services(true, &primary, &global_protected);
    assert!(primary_svcs.contains(&AccountGuardService::Gemini));
    assert!(primary_svcs.contains(&AccountGuardService::Claude));

    // 2. Non-primary independent group with empty hard_gates + empty match_rules (e.g. Bolivia
    //    standalone browser group) returns empty -> skipped from automated AI geo risk spam.
    let bolivia = MultiGroup {
        id: "grp-bolivia".to_string(),
        name: "玻利维亚独立组".to_string(),
        independent_routing: true,
        hard_gates: Vec::new(),
        match_rules: Vec::new(),
        ..Default::default()
    };
    assert!(
        resolve_group_required_account_guard_services(false, &bolivia, &global_protected)
            .is_empty()
    );

    // 3. Non-primary independent group with explicit non-AI domain rules is also skipped.
    let streaming = MultiGroup {
        id: "grp-stream".to_string(),
        name: "流媒体独立组".to_string(),
        independent_routing: true,
        hard_gates: Vec::new(),
        match_rules: vec!["DOMAIN-SUFFIX,netflix.com".to_string()],
        ..Default::default()
    };
    assert!(
        resolve_group_required_account_guard_services(false, &streaming, &global_protected)
            .is_empty()
    );

    // 4. Non-primary independent group with AI match_rules guards only the matched AI service(s).
    let claude_indep = MultiGroup {
        id: "grp-claude".to_string(),
        name: "Claude独立组".to_string(),
        independent_routing: true,
        hard_gates: Vec::new(),
        match_rules: vec!["DOMAIN-SUFFIX,anthropic.com".to_string()],
        ..Default::default()
    };
    assert_eq!(
        resolve_group_required_account_guard_services(false, &claude_indep, &global_protected),
        vec![AccountGuardService::Claude]
    );

    // 5. Non-primary independent group with opaque PROCESS-NAME / RULE-SET / GEOSITE rules fails
    //    closed and keeps full global protection so AI traffic routed by process is never exposed.
    let proc_indep = MultiGroup {
        id: "grp-proc".to_string(),
        name: "进程独立组".to_string(),
        independent_routing: true,
        hard_gates: Vec::new(),
        match_rules: vec!["PROCESS-NAME,codex.exe".to_string()],
        ..Default::default()
    };
    let proc_svcs =
        resolve_group_required_account_guard_services(false, &proc_indep, &global_protected);
    assert!(proc_svcs.contains(&AccountGuardService::ChatGpt));
    assert!(proc_svcs.contains(&AccountGuardService::Gemini));
}

#[test]
fn v0327_unsettled_risk_log_dedup_and_corroborated_l1_stall_controls() {
    use super::cycle::{
        batch_has_positive_standby_l1_control, report_indicates_all_required_channel_timeout,
    };

    let t0 = Instant::now();
    let mut tracker = GuardBackoffTracker::default();
    let fp_a = "node-bo|gemini|Gemini 地区不受支持";
    assert!(!tracker.is_same_unsettled_risk_log_cooling("grp-bo", fp_a, false, t0));
    tracker.record_unsettled_risk_log("grp-bo", fp_a.to_string(), t0);

    // Same fingerprint within 30m is suppressed for automatic rounds, never for manual checks.
    assert!(tracker.is_same_unsettled_risk_log_cooling(
        "grp-bo",
        fp_a,
        false,
        t0 + Duration::from_secs(1799)
    ));
    assert!(!tracker.is_same_unsettled_risk_log_cooling(
        "grp-bo",
        fp_a,
        true,
        t0 + Duration::from_secs(10)
    ));
    assert!(!tracker.is_same_unsettled_risk_log_cooling(
        "grp-bo",
        fp_a,
        false,
        t0 + Duration::from_secs(1800)
    ));
    assert!(!tracker.is_same_unsettled_risk_log_cooling(
        "grp-bo",
        "node-bo|gemini,claude|changed",
        false,
        t0 + Duration::from_secs(10)
    ));
    tracker.clear_unsettled_risk_log("grp-bo");
    assert!(!tracker.is_same_unsettled_risk_log_cooling(
        "grp-bo",
        fp_a,
        false,
        t0 + Duration::from_secs(10)
    ));

    // Corroborated L1 stall min-round helper + strict all-required timeout & positive control check.
    tracker.record_l1_stall_round_for_scope("grp-tw", "n-active");
    assert!(!tracker.can_emit_l1_stall_alert_for_scope("grp-tw", "n-active", t0));
    assert!(tracker.can_emit_l1_stall_alert_for_scope_with_min("grp-tw", "n-active", 1, t0));
    tracker.mark_l1_stall_alert_emitted_for_scope("grp-tw", "n-active", t0);
    assert!(!tracker.can_emit_l1_stall_alert_for_scope_with_min(
        "grp-tw",
        "n-active",
        1,
        t0 + Duration::from_secs(60)
    ));

    let req_svcs = vec![AccountGuardService::GoogleClean, AccountGuardService::Gemini];
    let mk_timeout_rec = |pid: &str, detail: Option<&str>| ProbeResultRecord {
        probe_id: pid.to_string(),
        node_id: "n-active".to_string(),
        tested_at: "2026-12-21T13:00:00Z".to_string(),
        ok: false,
        detail: detail.map(str::to_string),
        ..Default::default()
    };
    let rep_all_timeout = AccountGuardNodeCheckReport {
        node_id: "n-active".to_string(),
        verdict: AccountGuardVerdict::Inconclusive {
            checked_services: vec!["google_clean".into(), "gemini".into()],
            reasons: vec!["timeout".into()],
            exit_country: None,
            ip_risk_level: None,
            checked_at: "2026-12-21T13:00:00Z".to_string(),
        },
        records: vec![
            mk_timeout_rec("builtin_google_cn", Some("no_google_ground_truth")),
            mk_timeout_rec("builtin_unlock_gemini", Some("request_failed")),
        ],
    };
    assert!(report_indicates_all_required_channel_timeout(
        Some(&rep_all_timeout),
        &req_svcs
    ));
    // Upstream HTTP 5xx (status=503 / server_error) or missing report must NOT pass strict channel timeout.
    let rep_http_503 = AccountGuardNodeCheckReport {
        node_id: "n-active".to_string(),
        verdict: rep_all_timeout.verdict.clone(),
        records: vec![
            mk_timeout_rec("builtin_google_cn", Some("no_google_ground_truth")),
            mk_timeout_rec("builtin_unlock_gemini", Some("gemini=server_error(status=503)")),
        ],
    };
    assert!(!report_indicates_all_required_channel_timeout(
        Some(&rep_http_503),
        &req_svcs
    ));
    assert!(!report_indicates_all_required_channel_timeout(None, &req_svcs));

    let mk_node = |id: &str, name: &str| ProxyNode {
        id: id.to_string(),
        name: name.to_string(),
        enabled: true,
        ..Default::default()
    };
    let grp = MultiGroup {
        id: "grp-tw".into(),
        name: "台湾多选组".into(),
        member_node_ids: vec!["n-active".into(), "n-standby".into()],
        ..Default::default()
    };
    let nodes = vec![mk_node("n-active", "Active"), mk_node("n-standby", "Standby")];
    let mut reports = HashMap::new();
    reports.insert("n-active".to_string(), rep_all_timeout);
    // Without a positive standby control -> false.
    assert!(!batch_has_positive_standby_l1_control(
        &grp, "n-active", &nodes, &reports, &req_svcs
    ));
    // With a standby covering all required_services that passed Clean -> true.
    reports.insert(
        "n-standby".to_string(),
        AccountGuardNodeCheckReport {
            node_id: "n-standby".to_string(),
            verdict: AccountGuardVerdict::Clean {
                exit_country: Some("TW".into()),
                ip_risk_level: Some("clean".into()),
                checked_services: vec!["google_clean".into(), "gemini".into()],
                checked_at: "2026-12-21T13:00:00Z".to_string(),
            },
            records: Vec::new(),
        },
    );
    assert!(batch_has_positive_standby_l1_control(
        &grp, "n-active", &nodes, &reports, &req_svcs
    ));
}
