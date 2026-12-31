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
fn cached_snapshot_treats_gemini_web_sorry_captcha_only_as_protected_not_region_blocked() {
    let now = Utc::now();
    let fresh_ts = (now - chrono::Duration::minutes(2)).to_rfc3339();
    let req = vec![
        AccountGuardService::GoogleClean,
        AccountGuardService::Gemini,
        AccountGuardService::Claude,
        AccountGuardService::ChatGpt,
        AccountGuardService::Windsurf,
    ];
    let sorry_detail = "semantic_gemini: unlocked=false, reason=gemini_or_antigravity_blocked, app=blocked(status=302,url=true,body=false), app_redirect_kind=sorry_captcha, cloudcode=ok(status=401), google_clean=true, yt_gl=TW, cf_loc=TW, ip_risk=clean, flags=[], asn=AS3462";

    let mut snap = ProbeSnapshot {
        node_id: "hinet-1".to_string(),
        ok: true,
        google_clean: Some(true),
        yt_gl: Some("TW".to_string()),
        cf_loc: Some("TW".to_string()),
        ip_risk_level: Some("clean".to_string()),
        tested_at: fresh_ts.clone(),
        ..Default::default()
    };
    snap.unlocked_sites.insert("gemini".to_string(), false);
    snap.unlocked_sites.insert("claude".to_string(), true);
    snap.unlocked_sites.insert("chatgpt".to_string(), true);
    snap.unlocked_sites.insert("windsurf".to_string(), true);
    snap.per_probe_detail.insert(
        AccountGuardService::Gemini.probe_id().to_string(),
        sorry_detail.to_string(),
    );
    for svc in &req {
        snap.per_probe_tested_at
            .insert(svc.probe_id().to_string(), fresh_ts.clone());
        snap.per_probe_ok.insert(
            svc.probe_id().to_string(),
            *svc != AccountGuardService::Gemini,
        );
    }
    snap.per_probe_ok
        .insert("builtin_latency".to_string(), true);

    assert!(
        evaluate_fresh_snapshot_risk(&snap, &req).is_none(),
        "web-only /sorry CAPTCHA must not emit regional risk alert"
    );
    assert_eq!(
        evaluate_pre_switch_fresh_snapshot(Some(&snap), &req, 15, now),
        Some(PreSwitchVerifyOutcome::Clean),
        "fresh web-only /sorry CAPTCHA with all other L1 green must pass pre-switch fast path"
    );
    assert!(
        !super::probe_exec::existing_snapshot_has_explicit_l1_risk(Some(&snap)),
        "web-only /sorry CAPTCHA snapshot must not block partial L1 persistence on sibling timeout"
    );

    let target = super::policy::GuardTargetSpec {
        target_kind: "primary_group",
        group: None,
        active_node: ProxyNode {
            id: "hinet-1".to_string(),
            name: "HiNet".to_string(),
            enabled: true,
            ..Default::default()
        },
        active_node_id_in_db: Some("hinet-1".to_string()),
        required_services: req.clone(),
        prewarm_candidates: Vec::new(),
    };
    let dto = super::policy::build_target_status_from_cached_snapshot(
        &target,
        Some(&snap),
        "HiNet",
        15,
        now,
    );
    assert_eq!(dto.state, "protected");
    assert!(dto.failed_services.is_empty());
    assert!(
        dto.reasons.iter().any(|r| r.contains("人机验证") && !r.contains("地区访问受限")),
        "expected web CAPTCHA advisory, got {:?}",
        dto.reasons
    );

    // P1-2 regression: L0-down snapshot (`ok: false`, e.g. failed custom latency probe) MUST NOT
    // be whitewashed into cached `protected` by web-only /sorry CAPTCHA!
    let mut l0_down = snap.clone();
    l0_down.ok = false;
    let l0_down_dto = super::policy::build_target_status_from_cached_snapshot(
        &target,
        Some(&l0_down),
        "HiNet",
        15,
        now,
    );
    assert_eq!(
        l0_down_dto.state, "inconclusive",
        "L0-down node must never get false-green protected via sorry_captcha"
    );

    // P1-2 regression: fresh snapshot missing positive L1 evidence for a required service MUST
    // bypass the 0ms pre-switch fast path (return None -> require live verification).
    let mut missing_claude_pos = snap.clone();
    missing_claude_pos.unlocked_sites.remove("claude");
    assert!(
        evaluate_pre_switch_fresh_snapshot(Some(&missing_claude_pos), &req, 15, now).is_none(),
        "fresh snapshot missing positive Claude unlock evidence must not pass 0ms pre-switch fast path"
    );

    // P1-2 regression: blocked yt_gl (HK) MUST fail risk & pre-switch even if google_clean=true.
    let mut blocked_yt = snap.clone();
    blocked_yt.yt_gl = Some("HK".to_string());
    assert!(
        evaluate_fresh_snapshot_risk(&blocked_yt, &req).is_some(),
        "blocked yt_gl=HK must be caught by evaluate_fresh_snapshot_risk"
    );
    assert!(matches!(
        evaluate_pre_switch_fresh_snapshot(Some(&blocked_yt), &req, 15, now),
        Some(PreSwitchVerifyOutcome::RiskDetected { .. })
    ));

    // P0-2 end-to-end regression: persisted sorry_captcha snapshot passes `site_unlocked("gemini") == 1`,
    // is NOT explicitly restricted, stays Tier 0, ranks behind fully-clean peers yet still beats
    // nothing (preventing StrictCircuitBreak -> REJECT), and sticky-reconcile keeps active selection.
    let mut clean_snap = snap.clone();
    clean_snap.node_id = "clean-1".to_string();
    clean_snap.up_mbps = Some(10.0);
    clean_snap.down_mbps = Some(20.0);
    clean_snap.latency_ms = Some(120.0);
    clean_snap.unlocked_sites.insert("gemini".to_string(), true);
    clean_snap.per_probe_ok.insert(AccountGuardService::Gemini.probe_id().to_string(), true);
    clean_snap.per_probe_detail.insert(
        AccountGuardService::Gemini.probe_id().to_string(),
        "semantic_gemini: unlocked=true, reason=ok_clean".to_string(),
    );
    let mut hinet_fast = snap.clone();
    hinet_fast.up_mbps = Some(30.0);
    hinet_fast.down_mbps = Some(40.0);
    hinet_fast.latency_ms = Some(80.0);

    let node_hinet = ProxyNode {
        id: "hinet-1".to_string(),
        name: "HiNet".to_string(),
        enabled: true,
        multiplier: 1.0,
        ..Default::default()
    };
    let node_clean = ProxyNode {
        id: "clean-1".to_string(),
        name: "Clean".to_string(),
        enabled: true,
        multiplier: 1.0,
        ..Default::default()
    };
    let mut group = MultiGroup {
        id: "g-tw".to_string(),
        name: "台湾多选组".to_string(),
        member_node_ids: vec!["hinet-1".to_string(), "clean-1".to_string()],
        active_node_id: Some("hinet-1".to_string()),
        hard_gates: vec![
            "google_clean == 1".to_string(),
            "site_unlocked(\"gemini\") == 1".to_string(),
        ],
        fallback_policy: catcloud_core::models::FallbackPolicy::StrictCircuitBreak,
        ..Default::default()
    };
    let mut snaps_map = HashMap::new();
    snaps_map.insert("hinet-1".to_string(), hinet_fast.clone());
    snaps_map.insert("clean-1".to_string(), clean_snap.clone());
    let nodes_vec = vec![node_hinet.clone(), node_clean.clone()];

    let eval_rep = catcloud_core::strategy::evaluate_group_candidates(&group, &nodes_vec, &snaps_map)
        .expect("group eval must succeed");
    assert!(
        eval_rep.gate_passed.iter().any(|c| c.node_id == "hinet-1"),
        "web-only /sorry CAPTCHA must pass `site_unlocked(\"gemini\") == 1` hard gate"
    );
    assert!(
        !crate::commands::is_explicitly_google_or_gemini_restricted(&group, Some(&hinet_fast)),
        "web-only /sorry CAPTCHA must NOT be flagged explicitly restricted"
    );
    assert_eq!(crate::commands::google_purity_tier(Some(&hinet_fast)), 0);

    // Clean node strictly ranks ahead of web-CAPTCHA node despite lower score.
    let ranked = crate::commands::pick_strictly_clean_group_candidates_with_runtime(
        &group,
        &nodes_vec,
        &snaps_map,
        None,
        &HashSet::new(),
        None,
        Instant::now(),
        4,
    );
    assert_eq!(ranked, vec!["clean-1".to_string(), "hinet-1".to_string()]);

    // Sticky reconcile must NOT evict user's active web-CAPTCHA node when it is healthy & passes gates.
    let reconcile_dec = crate::commands::reconcile_group_best_node_in_memory_with_runtime(
        &mut group,
        &nodes_vec,
        &snaps_map,
        None,
        Instant::now(),
    );
    assert!(
        reconcile_dec.is_none(),
        "reconcile must preserve healthy active web-CAPTCHA node without kicking user selection: {reconcile_dec:?}"
    );

    // In-round backup classification returns `AcceptSoftWebCaptcha` (usable fallback, not SkipRisk).
    let sorry_report = AccountGuardNodeCheckReport {
        node_id: "hinet-1".to_string(),
        verdict: catcloud_core::probe::classify_account_guard_records(
            &[
                ProbeResultRecord {
                    node_id: "hinet-1".to_string(),
                    probe_id: "builtin_google_cn".to_string(),
                    tested_at: fresh_ts.clone(),
                    ok: true,
                    google_clean: Some(true),
                    yt_gl: Some("TW".to_string()),
                    cf_loc: Some("TW".to_string()),
                    ..Default::default()
                },
                ProbeResultRecord {
                    node_id: "hinet-1".to_string(),
                    probe_id: "builtin_unlock_gemini".to_string(),
                    tested_at: fresh_ts.clone(),
                    ok: false,
                    detail: Some(sorry_detail.to_string()),
                    ..Default::default()
                },
                ProbeResultRecord {
                    node_id: "hinet-1".to_string(),
                    probe_id: "builtin_unlock_claude".to_string(),
                    tested_at: fresh_ts.clone(),
                    ok: true,
                    detail: Some("semantic_claude: unlocked=true, reason=ok_clean".to_string()),
                    ..Default::default()
                },
                ProbeResultRecord {
                    node_id: "hinet-1".to_string(),
                    probe_id: "builtin_unlock_chatgpt".to_string(),
                    tested_at: fresh_ts.clone(),
                    ok: true,
                    detail: Some("semantic_chatgpt: unlocked=true, reason=ok_clean".to_string()),
                    ..Default::default()
                },
                ProbeResultRecord {
                    node_id: "hinet-1".to_string(),
                    probe_id: "builtin_unlock_windsurf".to_string(),
                    tested_at: fresh_ts.clone(),
                    ok: true,
                    detail: Some("semantic_windsurf: unlocked=true, reason=ok_clean".to_string()),
                    ..Default::default()
                },
            ],
            &req,
            Some("TW"),
            Some("clean"),
        ),
        records: Vec::new(),
    };
    let (action, _) =
        super::cycle::classify_in_round_backup_report_for_services(&sorry_report, &req);
    assert_eq!(action, InRoundBackupReportAction::AcceptSoftWebCaptcha);

    // P1-3 regression: cross-group shared standby probed ONLY for [GoogleClean, Gemini] with
    // sorry_captcha MUST trigger `NeedReprobeForMissingServices` when a stricter group also
    // requires Claude — in BOTH the real-records path and synthetic empty-records path!
    let partial_req = vec![AccountGuardService::GoogleClean, AccountGuardService::Gemini];
    let partial_records = vec![
        ProbeResultRecord {
            node_id: "hinet-1".to_string(),
            probe_id: "builtin_google_cn".to_string(),
            tested_at: fresh_ts.clone(),
            ok: true,
            google_clean: Some(true),
            yt_gl: Some("TW".to_string()),
            cf_loc: Some("TW".to_string()),
            ..Default::default()
        },
        ProbeResultRecord {
            node_id: "hinet-1".to_string(),
            probe_id: "builtin_unlock_gemini".to_string(),
            tested_at: fresh_ts.clone(),
            ok: false,
            detail: Some(sorry_detail.to_string()),
            ..Default::default()
        },
    ];
    let partial_verdict = catcloud_core::probe::classify_account_guard_records(
        &partial_records,
        &partial_req,
        Some("TW"),
        Some("clean"),
    );
    let shared_real_report = AccountGuardNodeCheckReport {
        node_id: "hinet-1".to_string(),
        verdict: partial_verdict.clone(),
        records: partial_records,
    };
    let (shared_real_action, _) =
        super::cycle::classify_in_round_backup_report_for_services(&shared_real_report, &req);
    assert_eq!(
        shared_real_action,
        InRoundBackupReportAction::NeedReprobeForMissingServices,
        "shared sorry_captcha standby missing Claude in real records must trigger reprobe"
    );
    let shared_synth_report = AccountGuardNodeCheckReport {
        node_id: "hinet-1".to_string(),
        verdict: partial_verdict,
        records: Vec::new(),
    };
    let (shared_synth_action, _) =
        super::cycle::classify_in_round_backup_report_for_services(&shared_synth_report, &req);
    assert_eq!(
        shared_synth_action,
        InRoundBackupReportAction::NeedReprobeForMissingServices,
        "shared sorry_captcha standby missing Claude in synthetic verdict must trigger reprobe"
    );

    // P1-4 regression: per-(group, node) standby CAPTCHA dedup resists rolling subset ping-pong
    // ([A] -> [B] -> [A] -> [B] logs once for A and once for B, then stays silent within 1800s).
    let mut tracker = GuardBackoffTracker::default();
    let t0 = Instant::now();
    assert!(!tracker.is_same_unsettled_risk_log_cooling("g-tw", "hinet-1|gemini_web_sorry_captcha", false, t0));
    tracker.record_unsettled_risk_log("g-tw", "hinet-1|gemini_web_sorry_captcha".to_string(), t0);
    assert!(tracker.is_same_unsettled_risk_log_cooling(
        "g-tw",
        "hinet-1|gemini_web_sorry_captcha",
        false,
        t0 + Duration::from_secs(60)
    ));
    assert!(tracker.should_log_standby_captcha("g-tw", &["hinet-1".to_string()], false, t0));
    assert!(!tracker.should_log_standby_captcha(
        "g-tw",
        &["hinet-1".to_string()],
        false,
        t0 + Duration::from_secs(60)
    ));
    // Rolling second standby B arrives -> logged once, then A/B alternating stays silent!
    assert!(tracker.should_log_standby_captcha(
        "g-tw",
        &["hinet-2".to_string()],
        false,
        t0 + Duration::from_secs(120)
    ));
    assert!(!tracker.should_log_standby_captcha(
        "g-tw",
        &["hinet-1".to_string()],
        false,
        t0 + Duration::from_secs(180)
    ));
    assert!(!tracker.should_log_standby_captcha(
        "g-tw",
        &["hinet-2".to_string()],
        false,
        t0 + Duration::from_secs(240)
    ));

    // P1-5 regression: `count_fresh_clean_standby_skipped` strictly excludes web-CAPTCHA standbys,
    // while `count_fresh_web_captcha_standby_skipped` counts them separately.
    let empty_probed: HashSet<&str> = HashSet::new();
    let skipped_clean = super::policy::count_fresh_clean_standby_skipped(
        &group,
        &nodes_vec,
        &snaps_map,
        &req,
        "other-active",
        &empty_probed,
        &HashSet::new(),
        None,
        15,
        t0,
        now,
    );
    let skipped_captcha = super::policy::count_fresh_web_captcha_standby_skipped(
        &group,
        &nodes_vec,
        &snaps_map,
        &req,
        "other-active",
        &empty_probed,
        &HashSet::new(),
        None,
        15,
        t0,
        now,
    );
    assert_eq!(skipped_clean, 1, "only clean-1 counts as fresh clean standby");
    assert_eq!(skipped_captcha, 1, "only hinet-1 counts as fresh web-CAPTCHA standby");

    // P1-1 regression: groups_strategy one-click clean / next-node strictly rank full-clean ahead
    // of faster web-CAPTCHA, while keeping web-CAPTCHA ahead of stale/untested nodes.
    let mut stale_clean_snap = clean_snap.clone();
    stale_clean_snap.node_id = "stale-1".to_string();
    let old_ts = (now - chrono::Duration::hours(30)).to_rfc3339();
    for v in stale_clean_snap.per_probe_tested_at.values_mut() {
        *v = old_ts.clone();
    }
    let node_stale = ProxyNode {
        id: "stale-1".to_string(),
        name: "Stale".to_string(),
        enabled: true,
        multiplier: 1.0,
        ..Default::default()
    };
    let mut snaps_3 = snaps_map.clone();
    snaps_3.insert("stale-1".to_string(), stale_clean_snap);
    let nodes_3 = vec![node_hinet.clone(), node_stale, node_clean.clone()];
    let empty_pool = NodeHealthPool::new();
    let clean_single_order: Vec<&str> = crate::commands::rank_switch_to_clean_single_candidates(
        &nodes_3,
        &snaps_3,
        None,
        &empty_pool,
        t0,
    )
    .into_iter()
    .map(|n| n.id.as_str())
    .collect();
    assert_eq!(
        clean_single_order,
        vec!["clean-1", "hinet-1", "stale-1"],
        "one-click clean must rank fresh clean > fresh web-CAPTCHA > stale clean"
    );
    let next_single_order: Vec<&str> = crate::commands::rank_switch_next_single_candidates(
        &nodes_vec,
        &snaps_map,
        &empty_pool,
        t0,
    )
    .into_iter()
    .map(|n| n.id.as_str())
    .collect();
    assert_eq!(
        next_single_order,
        vec!["clean-1", "hinet-1"],
        "next-node single must rank full-clean ahead of lower-latency web-CAPTCHA"
    );

    // Genuine region_unsupported MUST still emit risk_alert with "Gemini 地区访问受限".
    let mut region_snap = snap.clone();
    region_snap.per_probe_detail.insert(
        AccountGuardService::Gemini.probe_id().to_string(),
        "semantic_gemini: unlocked=false, reason=gemini_or_antigravity_blocked, app=blocked(status=302,url=true,body=false), app_redirect_kind=region_unsupported, cloudcode=ok(status=401), google_clean=true".to_string(),
    );
    let reasons = evaluate_fresh_snapshot_risk(&region_snap, &req)
        .expect("genuine region_unsupported must still fail");
    assert!(reasons.iter().any(|r| r.contains("Gemini 地区访问受限")));
    let region_dto = super::policy::build_target_status_from_cached_snapshot(
        &target,
        Some(&region_snap),
        "HiNet",
        15,
        now,
    );
    assert_eq!(region_dto.state, "risk_alert");
    assert_eq!(region_dto.failed_services, vec!["gemini".to_string()]);
    assert!(crate::commands::is_explicitly_google_or_gemini_restricted(
        &group,
        Some(&region_snap)
    ));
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
    {
        let rep = reports.get_mut("tw-06").unwrap();
        rep.verdict = AccountGuardVerdict::Clean {
            exit_country: Some("TW".into()),
            ip_risk_level: Some("clean".into()),
            checked_services: vec![
                "google_clean".into(),
                "gemini".into(),
                "claude".into(),
                "chatgpt".into(),
            ],
            checked_at: now_rfc.clone(),
        };
        rep.records = vec![
            mk_rec("builtin_google_cn", true, Some(true), None),
            mk_rec("builtin_unlock_gemini", true, None, None),
            mk_rec("builtin_unlock_claude", true, None, None),
            mk_rec("builtin_unlock_chatgpt", true, None, None),
        ];
    }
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

#[test]
fn l1_verify_only_gate_and_expedited_sub_refresh_collect_cover_positive_and_negative_cases() {
    use catcloud_core::models::LOCAL_CHAIN_CLONES_SUB_ID;
    use super::cycle::{
        collect_expedited_sub_ids_from_l1_batch, should_emit_l1_verify_only_alert,
    };
    use super::probe_exec::{L0FailureKind, L0ProbeObservation};

    let req_svcs = vec![AccountGuardService::GoogleClean, AccountGuardService::Gemini];
    let mk_node = |id: &str, sub_id: &str| ProxyNode {
        id: id.to_string(),
        sub_id: sub_id.to_string(),
        name: id.to_string(),
        enabled: true,
        ..Default::default()
    };
    let mk_timeout_rec = |nid: &str, pid: &str, detail: &str| ProbeResultRecord {
        probe_id: pid.to_string(),
        node_id: nid.to_string(),
        tested_at: "2026-12-23T08:05:00Z".to_string(),
        ok: false,
        detail: Some(detail.to_string()),
        ..Default::default()
    };
    let mk_timeout_rep = |nid: &str| AccountGuardNodeCheckReport {
        node_id: nid.to_string(),
        verdict: AccountGuardVerdict::Inconclusive {
            checked_services: vec!["google_clean".into(), "gemini".into()],
            reasons: vec!["timeout".into()],
            exit_country: None,
            ip_risk_level: None,
            checked_at: "2026-12-23T08:05:00Z".to_string(),
        },
        records: vec![
            mk_timeout_rec(nid, "builtin_google_cn", "no_google_ground_truth"),
            mk_timeout_rec(nid, "builtin_unlock_gemini", "request_failed"),
        ],
    };
    let mk_clean_rep = |nid: &str| AccountGuardNodeCheckReport {
        node_id: nid.to_string(),
        verdict: AccountGuardVerdict::Clean {
            exit_country: Some("TW".into()),
            ip_risk_level: Some("clean".into()),
            checked_services: vec!["google_clean".into(), "gemini".into()],
            checked_at: "2026-12-23T08:05:00Z".to_string(),
        },
        records: Vec::new(),
    };

    let nodes = vec![
        mk_node("n-active", "sub-exhausted"),
        mk_node("n-standby-ok", "sub-healthy"),
        mk_node("n-sub-b-1", "sub-dead-2"),
        mk_node("n-sub-b-2", "sub-dead-2"),
        mk_node("n-clone-1", LOCAL_CHAIN_CLONES_SUB_ID),
        mk_node("n-clone-2", LOCAL_CHAIN_CLONES_SUB_ID),
    ];
    let grp = MultiGroup {
        id: "grp-tw".into(),
        name: "台湾多选组".into(),
        member_node_ids: vec!["n-active".into(), "n-standby-ok".into()],
        active_node_id: Some("n-active".into()),
        ..Default::default()
    };

    let mut reports = HashMap::new();
    reports.insert("n-active".into(), mk_timeout_rep("n-active"));
    reports.insert("n-standby-ok".into(), mk_clean_rep("n-standby-ok"));

    // 1. Positive case: L0 attempted channel Timeout + all required L1 timeouts + positive standby -> true.
    let mut l0_obs = HashMap::new();
    l0_obs.insert(
        "n-active".into(),
        L0ProbeObservation::AttemptedFailed {
            kind: L0FailureKind::Timeout,
        },
    );
    l0_obs.insert(
        "n-standby-ok".into(),
        L0ProbeObservation::Passed {
            status: 204,
            latency_ms: 92,
        },
    );
    assert!(should_emit_l1_verify_only_alert(
        &grp, "n-active", &nodes, &reports, &l0_obs, &req_svcs
    ));

    // 2. Negative cases for L0 observation: NotMeasuredOrUnknown, HttpError(403), and Passed MUST reject.
    for bad_l0 in [
        L0ProbeObservation::NotMeasuredOrUnknown,
        L0ProbeObservation::AttemptedFailed {
            kind: L0FailureKind::HttpError(403),
        },
        L0ProbeObservation::Passed {
            status: 204,
            latency_ms: 88,
        },
    ] {
        let mut neg_l0 = l0_obs.clone();
        neg_l0.insert("n-active".into(), bad_l0);
        assert!(
            !should_emit_l1_verify_only_alert(
                &grp, "n-active", &nodes, &reports, &neg_l0, &req_svcs
            ),
            "L0={bad_l0:?} must NOT emit L1VerifyOnlyAlert"
        );
    }

    // 3. Negative case: missing positive standby control MUST reject.
    let mut no_control_reports = HashMap::new();
    no_control_reports.insert("n-active".into(), mk_timeout_rep("n-active"));
    assert!(!should_emit_l1_verify_only_alert(
        &grp,
        "n-active",
        &nodes,
        &no_control_reports,
        &l0_obs,
        &req_svcs
    ));

    // 4. Negative case: upstream HTTP 503 on L1 MUST reject.
    let mut http503_reports = reports.clone();
    let mut rep_503 = mk_timeout_rep("n-active");
    rep_503.records[1].detail = Some("gemini=server_error(status=503)".into());
    http503_reports.insert("n-active".into(), rep_503);
    assert!(!should_emit_l1_verify_only_alert(
        &grp,
        "n-active",
        &nodes,
        &http503_reports,
        &l0_obs,
        &req_svcs
    ));

    // 5. `collect_expedited_sub_ids_from_l1_batch`:
    //    - Case 1 (active failed L0+L1) + Case 2 (>=2 distinct nodes failed in same sub) are both collected
    //      when another sub positively passed;
    //    - Local chain clone synthetic subscription is NEVER collected.
    let target = GuardTargetSpec {
        target_kind: "primary_group",
        group: Some(grp.clone()),
        active_node: nodes[0].clone(),
        active_node_id_in_db: Some("n-active".into()),
        required_services: req_svcs.clone(),
        prewarm_candidates: Vec::new(),
    };
    let mut batch_reports = reports.clone();
    batch_reports.insert("n-sub-b-1".into(), mk_timeout_rep("n-sub-b-1"));
    batch_reports.insert("n-sub-b-2".into(), mk_timeout_rep("n-sub-b-2"));
    batch_reports.insert("n-clone-1".into(), mk_timeout_rep("n-clone-1"));
    batch_reports.insert("n-clone-2".into(), mk_timeout_rep("n-clone-2"));
    let mut batch_l0 = l0_obs.clone();
    batch_l0.insert(
        "n-sub-b-1".into(),
        L0ProbeObservation::AttemptedFailed {
            kind: L0FailureKind::TransportError,
        },
    );
    batch_l0.insert(
        "n-sub-b-2".into(),
        L0ProbeObservation::AttemptedFailed {
            kind: L0FailureKind::Timeout,
        },
    );
    let collected = collect_expedited_sub_ids_from_l1_batch(
        std::slice::from_ref(&target),
        &[0],
        &nodes,
        &batch_reports,
        &batch_l0,
    );
    assert_eq!(collected, vec!["sub-exhausted", "sub-dead-2"]);

    // 6. Negative case: when NO subscription passed in the batch (host/ISP/cloud outage), return empty.
    let mut all_fail_reports = batch_reports.clone();
    all_fail_reports.remove("n-standby-ok");
    assert!(
        collect_expedited_sub_ids_from_l1_batch(
            std::slice::from_ref(&target),
            &[0],
            &nodes,
            &all_fail_reports,
            &batch_l0,
        )
        .is_empty(),
        "must not blame subscriptions when zero peer subscriptions succeeded"
    );

    // 7. Negative case: if another node in `sub-exhausted` passed in the same batch, do NOT expedite it.
    let mut same_sub_passed_nodes = nodes.clone();
    same_sub_passed_nodes.push(mk_node("n-same-sub-ok", "sub-exhausted"));
    let mut same_sub_reports = reports.clone();
    same_sub_reports.insert("n-same-sub-ok".into(), mk_clean_rep("n-same-sub-ok"));
    assert!(
        collect_expedited_sub_ids_from_l1_batch(
            std::slice::from_ref(&target),
            &[0],
            &same_sub_passed_nodes,
            &same_sub_reports,
            &l0_obs,
        )
        .is_empty(),
        "a subscription with a passing sibling in the same batch must not be marked suspect"
    );
}

#[test]
fn shared_node_projected_verdict_isolates_a_only_group_in_both_orders_and_preserves_global_risk() {
    use catcloud_core::models::FallbackPolicy;
    use super::cycle::{
        classify_in_round_backup_report_for_services, evaluate_projected_group_consumption,
    };
    use super::policy::project_report_verdict_for_services;

    let ts = "2026-12-24T10:00:00Z".to_string();
    let shared_node = ProxyNode {
        id: "n-shared".into(),
        name: "TW-Shared".into(),
        enabled: true,
        ..Default::default()
    };
    let mut main_group = MultiGroup {
        id: "grp-main".into(),
        name: "主组".into(),
        member_node_ids: vec!["n-shared".into()],
        active_node_id: Some("n-shared".into()),
        fallback_policy: FallbackPolicy::StrictCircuitBreak,
        ..Default::default()
    };
    main_group.independent_routing = false;
    let a_only_group = MultiGroup {
        id: "grp-a-only".into(),
        name: "A独立组".into(),
        independent_routing: true,
        member_node_ids: vec!["n-shared".into()],
        active_node_id: Some("n-shared".into()),
        fallback_policy: FallbackPolicy::StrictCircuitBreak,
        ..Default::default()
    };

    let target_main = GuardTargetSpec {
        target_kind: "primary_group",
        group: Some(main_group),
        active_node: shared_node.clone(),
        active_node_id_in_db: Some("n-shared".into()),
        required_services: vec![AccountGuardService::ChatGpt, AccountGuardService::Claude],
        prewarm_candidates: Vec::new(),
    };
    let target_a_only = GuardTargetSpec {
        target_kind: "independent_group",
        group: Some(a_only_group),
        active_node: shared_node,
        active_node_id_in_db: Some("n-shared".into()),
        required_services: vec![AccountGuardService::ChatGpt],
        prewarm_candidates: Vec::new(),
    };

    // Shared node probed once for union {ChatGpt (A) = GREEN, Claude (B) = RED}.
    let union_report = AccountGuardNodeCheckReport {
        node_id: "n-shared".into(),
        verdict: AccountGuardVerdict::RiskDetected {
            reasons: vec!["Claude 服务端明确拒绝访问（地区限制/风控拦截）".into()],
            failed_services: vec!["claude".into()],
            exit_country: Some("TW".into()),
            ip_risk_level: Some("clean".into()),
            checked_services: vec!["chatgpt".into(), "claude".into()],
            checked_at: ts.clone(),
        },
        records: vec![
            ProbeResultRecord {
                node_id: "n-shared".into(),
                probe_id: AccountGuardService::ChatGpt.probe_id().into(),
                tested_at: ts.clone(),
                ok: true,
                ip_risk_level: Some("clean".into()),
                ..Default::default()
            },
            ProbeResultRecord {
                node_id: "n-shared".into(),
                probe_id: AccountGuardService::Claude.probe_id().into(),
                tested_at: ts.clone(),
                ok: false,
                ip_risk_level: Some("clean".into()),
                detail: Some("messages=blocked(status=403)".into()),
                ..Default::default()
            },
        ],
    };
    let mut reports = HashMap::new();
    reports.insert("n-shared".to_string(), union_report.clone());

    // Verify BOTH group enumeration orders produce identical isolation: A-only stays Clean and
    // NEVER enters failover or StrictCircuitBreak -> REJECT; main (A+B) accurately detects B risk.
    for ordered_targets in [
        vec![target_main.clone(), target_a_only.clone()],
        vec![target_a_only.clone(), target_main.clone()],
    ] {
        let decisions = evaluate_projected_group_consumption(&ordered_targets, &reports, true);
        let a_dec = decisions
            .iter()
            .find(|d| d.scope_id == "grp-a-only")
            .expect("A-only decision present");
        let main_dec = decisions
            .iter()
            .find(|d| d.scope_id == "grp-main")
            .expect("main decision present");

        assert!(
            a_dec.verdict.is_clean(),
            "A-only group must project to Clean when only unrelated service B failed"
        );
        assert!(
            !a_dec.enters_risk_failover_or_reject,
            "A-only group must NOT fail over or STRICT REJECT when only B failed"
        );
        match &main_dec.verdict {
            AccountGuardVerdict::RiskDetected {
                failed_services, ..
            } => {
                assert_eq!(failed_services, &vec!["claude".to_string()]);
            }
            other => panic!("main group must remain RiskDetected for Claude, got {other:?}"),
        }
        assert!(main_dec.enters_risk_failover_or_reject);
    }

    // Standby reuse projection: A-only accepts shared A-green/B-red backup; A+B skips it as Risk.
    let (a_action, a_proj) =
        classify_in_round_backup_report_for_services(&union_report, &[AccountGuardService::ChatGpt]);
    assert_eq!(a_action, InRoundBackupReportAction::AcceptClean);
    assert!(a_proj.is_clean());
    let (ab_action, _) = classify_in_round_backup_report_for_services(
        &union_report,
        &[AccountGuardService::ChatGpt, AccountGuardService::Claude],
    );
    assert_eq!(ab_action, InRoundBackupReportAction::SkipRisk);

    // Missing A record must yield Inconclusive (never false Clean) and trigger backup reprobe.
    let missing_a_report = AccountGuardNodeCheckReport {
        node_id: "n-shared".into(),
        verdict: AccountGuardVerdict::Clean {
            exit_country: Some("TW".into()),
            ip_risk_level: Some("clean".into()),
            checked_services: vec!["claude".into()],
            checked_at: ts.clone(),
        },
        records: vec![ProbeResultRecord {
            node_id: "n-shared".into(),
            probe_id: AccountGuardService::Claude.probe_id().into(),
            tested_at: ts.clone(),
            ok: true,
            ip_risk_level: Some("clean".into()),
            ..Default::default()
        }],
    };
    let proj_missing_a =
        project_report_verdict_for_services(&missing_a_report, &[AccountGuardService::ChatGpt]);
    assert!(
        proj_missing_a.is_inconclusive(),
        "missing required service record must stay Inconclusive, never false Clean"
    );
    let (missing_action, _) = classify_in_round_backup_report_for_services(
        &missing_a_report,
        &[AccountGuardService::ChatGpt],
    );
    assert_eq!(
        missing_action,
        InRoundBackupReportAction::NeedReprobeForMissingServices
    );

    // Node-level global IP risk (`proxy_risk`) MUST still propagate across all groups.
    let global_risk_report = AccountGuardNodeCheckReport {
        node_id: "n-shared".into(),
        verdict: AccountGuardVerdict::RiskDetected {
            reasons: vec!["多源 IP 风险库判定当前出口为高危代理/滥用 IP".into()],
            failed_services: Vec::new(),
            exit_country: Some("TW".into()),
            ip_risk_level: Some("proxy_risk".into()),
            checked_services: vec!["chatgpt".into()],
            checked_at: ts.clone(),
        },
        records: vec![ProbeResultRecord {
            node_id: "n-shared".into(),
            probe_id: AccountGuardService::ChatGpt.probe_id().into(),
            tested_at: ts,
            ok: true,
            ip_risk_level: Some("proxy_risk".into()),
            ..Default::default()
        }],
    };
    let proj_global =
        project_report_verdict_for_services(&global_risk_report, &[AccountGuardService::ChatGpt]);
    assert!(
        proj_global.is_risk(),
        "node-level proxy_risk must still trigger RiskDetected for A-only group"
    );
}

#[test]
fn mixed_opaque_rules_fail_closed_in_both_orders_and_domain_rules_match_strict_boundaries() {
    use super::cycle::resolve_group_required_account_guard_services;

    let global_protected = vec![
        "google_clean".to_string(),
        "gemini".to_string(),
        "claude".to_string(),
        "chatgpt".to_string(),
        "windsurf".to_string(),
    ];

    // 1. Mixed recognizable domain + opaque PROCESS-NAME rules MUST fail closed to the conservative
    //    union regardless of rule order (#11).
    let mixed_a = MultiGroup {
        id: "grp-mixed-a".into(),
        name: "混合组A".into(),
        independent_routing: true,
        match_rules: vec![
            "DOMAIN-SUFFIX,anthropic.com".into(),
            "PROCESS-NAME,editor.exe".into(),
        ],
        ..Default::default()
    };
    let mixed_b = MultiGroup {
        id: "grp-mixed-b".into(),
        name: "混合组B".into(),
        independent_routing: true,
        match_rules: vec![
            "PROCESS-NAME,editor.exe".into(),
            "DOMAIN-SUFFIX,anthropic.com".into(),
        ],
        ..Default::default()
    };
    let svcs_a = resolve_group_required_account_guard_services(false, &mixed_a, &global_protected);
    let svcs_b = resolve_group_required_account_guard_services(false, &mixed_b, &global_protected);
    assert_eq!(svcs_a, svcs_b, "mixed rule order must produce identical guard scope");
    for expected in [
        AccountGuardService::GoogleClean,
        AccountGuardService::Gemini,
        AccountGuardService::Claude,
        AccountGuardService::ChatGpt,
        AccountGuardService::Windsurf,
    ] {
        assert!(
            svcs_a.contains(&expected),
            "mixed opaque rule group must not drop {expected:?}"
        );
    }

    // 2. Domain boundary matching rejects lookalike domains (`notopenai.com`, `mygoogle.com`,
    //    `fakeanthropic.com`) and non-matching keyword substrings (`notopenai`), while accepting
    //    real subdomains and exact domains.
    let lookalike = MultiGroup {
        id: "grp-lookalike".into(),
        name: "相似域组".into(),
        independent_routing: true,
        hard_gates: vec!["streaming_netflix".into()],
        match_rules: vec![
            "DOMAIN,notopenai.com".into(),
            "DOMAIN-SUFFIX,notopenai.com".into(),
            "DOMAIN,mygoogle.com".into(),
            "DOMAIN-SUFFIX,fakeanthropic.com".into(),
            "DOMAIN-KEYWORD,notopenai".into(),
        ],
        ..Default::default()
    };
    assert!(
        resolve_group_required_account_guard_services(false, &lookalike, &global_protected)
            .is_empty(),
        "DOMAIN,notopenai.com and similar lookalikes must NEVER false-match openai.com / AI services"
    );

    let real_subdomain = MultiGroup {
        id: "grp-sub".into(),
        name: "真实子域组".into(),
        independent_routing: true,
        match_rules: vec![
            "DOMAIN,api.openai.com".into(),
            "DOMAIN-WILDCARD,*.claude.ai".into(),
        ],
        ..Default::default()
    };
    assert_eq!(
        resolve_group_required_account_guard_services(false, &real_subdomain, &global_protected),
        vec![AccountGuardService::Claude, AccountGuardService::ChatGpt]
    );
}

#[test]
fn single_effective_member_group_suppresses_failover_alert_and_keeps_throttled_hint() {
    use catcloud_core::models::{MultiGroupMode, MultiGroupState, SubscriptionRecord};
    use super::cycle::{
        L1StallAlertEligibility, evaluate_l1_stall_group_alert_eligibility,
        format_single_member_l1_stall_hint,
    };

    let now_utc = DateTime::parse_from_rfc3339("2026-12-24T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let mk_node = |id: &str, sub_id: &str, enabled: bool| ProxyNode {
        id: id.into(),
        sub_id: sub_id.into(),
        name: id.into(),
        enabled,
        ..Default::default()
    };

    // 1. Configured single-member group -> must NEVER emit "已通知安全切离".
    let single_grp = MultiGroup {
        id: "grp-single".into(),
        name: "单成员组".into(),
        mode: MultiGroupMode::StickyBest,
        state: MultiGroupState::Healthy,
        member_node_ids: vec!["n1".into()],
        active_node_id: Some("n1".into()),
        ..Default::default()
    };
    let single_nodes = vec![mk_node("n1", "sub-ok", true)];
    assert_eq!(
        evaluate_l1_stall_group_alert_eligibility(
            &single_grp,
            "n1",
            &single_nodes,
            &single_nodes,
            false,
            true,
        ),
        L1StallAlertEligibility::SingleEffectiveMemberOnly
    );
    let hint = format_single_member_l1_stall_hint("分组「单成员组」", "n1", 3);
    assert!(hint.contains("单成员不可自动切离，保留现状"));
    assert!(!hint.contains("已通知"));

    // 2. Multi-member group where every peer is disabled or belongs to an exhausted subscription
    //    -> effective members count is 1, so still suppressed as SingleEffectiveMemberOnly.
    let multi_only_one_effective = MultiGroup {
        id: "grp-multi-one".into(),
        name: "仅一有效组".into(),
        mode: MultiGroupMode::StickyBest,
        state: MultiGroupState::Healthy,
        member_node_ids: vec!["n1".into(), "n2-disabled".into(), "n3-exhausted".into()],
        active_node_id: Some("n1".into()),
        ..Default::default()
    };
    let all_nodes = vec![
        mk_node("n1", "sub-ok", true),
        mk_node("n2-disabled", "sub-ok", false),
        mk_node("n3-exhausted", "sub-empty", true),
    ];
    let subs = vec![
        SubscriptionRecord {
            id: "sub-ok".into(),
            name: "正常订阅".into(),
            traffic_used_bytes: 100,
            traffic_total_bytes: 10_000,
            enabled: true,
            ..Default::default()
        },
        SubscriptionRecord {
            id: "sub-empty".into(),
            name: "耗尽订阅".into(),
            traffic_used_bytes: 10_000,
            traffic_total_bytes: 10_000,
            enabled: true,
            ..Default::default()
        },
    ];
    let (eff_nodes, excl) = crate::commands::effective_nodes_for_group_selection(
        &multi_only_one_effective,
        &all_nodes,
        &subs,
        std::slice::from_ref(&multi_only_one_effective),
        now_utc,
    );
    assert_eq!(
        evaluate_l1_stall_group_alert_eligibility(
            &multi_only_one_effective,
            "n1",
            &eff_nodes,
            &all_nodes,
            excl.all_excluded_fallback,
            true,
        ),
        L1StallAlertEligibility::SingleEffectiveMemberOnly
    );

    // 3. Multi-member group with a distinct healthy effective backup -> eligible when generation matches,
    //    rejected when routing/network generation drifted.
    let with_backup_nodes = vec![mk_node("n1", "sub-ok", true), mk_node("n2-ok", "sub-ok", true)];
    let multi_ok = MultiGroup {
        id: "grp-two".into(),
        name: "双成员组".into(),
        mode: MultiGroupMode::StickyBest,
        state: MultiGroupState::Healthy,
        member_node_ids: vec!["n1".into(), "n2-ok".into()],
        active_node_id: Some("n1".into()),
        ..Default::default()
    };
    assert_eq!(
        evaluate_l1_stall_group_alert_eligibility(
            &multi_ok,
            "n1",
            &with_backup_nodes,
            &with_backup_nodes,
            false,
            true,
        ),
        L1StallAlertEligibility::EligibleFailoverAlert
    );
    assert_eq!(
        evaluate_l1_stall_group_alert_eligibility(
            &multi_ok,
            "n1",
            &with_backup_nodes,
            &with_backup_nodes,
            false,
            false,
        ),
        L1StallAlertEligibility::StaleGenerationOrSuppressed
    );
}

#[test]
fn empty_applicable_targets_publish_idle_clearing_stale_state_while_db_error_preserves_history() {
    use catcloud_core::models::AccountGuardConfig;
    use crate::commands::{AccountGuardEventDto, AccountGuardStatusDto};

    let guard_cfg = AccountGuardConfig::default();
    let hist_event = AccountGuardEventDto {
        timestamp: "2026-12-24T10:00:00Z".into(),
        kind: "protected".into(),
        target_label: "分组「主组」".into(),
        from_node_name: Some("TW-01".into()),
        to_node_name: None,
        reasons: Vec::new(),
        closed_connections: 0,
        summary: "验净通过".into(),
    };
    let stale_protected = AccountGuardStatusDto {
        enabled: true,
        running: false,
        state: "protected".into(),
        active_node_id: Some("n-old".into()),
        active_node_name: Some("TW-01".into()),
        exit_country: Some("TW".into()),
        ip_risk_level: Some("clean".into()),
        checked_services: vec!["google_clean".into(), "gemini".into()],
        failed_services: Vec::new(),
        reasons: Vec::new(),
        last_checked_at: Some("2026-12-24T10:00:00Z".into()),
        next_check_at: Some("2026-12-24T10:10:00Z".into()),
        last_action_summary: Some("验净通过".into()),
        last_switched_from: None,
        last_switched_to: None,
        closed_connections: 0,
        l1_stale_hours: crate::commands::ACCOUNT_GUARD_L1_STALE_HOURS,
        targets: vec![AccountGuardTargetStatusDto {
            target_kind: "primary_group".into(),
            group_id: Some("grp-old".into()),
            group_name: Some("旧主组".into()),
            node_id: Some("n-old".into()),
            node_name: Some("TW-01".into()),
            state: "protected".into(),
            exit_country: Some("TW".into()),
            ip_risk_level: Some("clean".into()),
            checked_services: vec!["google_clean".into()],
            failed_services: Vec::new(),
            reasons: Vec::new(),
            checked_at: Some("2026-12-24T10:00:00Z".into()),
            last_switched_from: None,
            last_switched_to: None,
            closed_connections: 0,
        }],
        recent_events: vec![hist_event],
    };

    // 1. Confirmed empty target set -> publishes `idle`, clears stale `active_node` and `targets`,
    //    and preserves historical `recent_events`.
    assert!(super::should_publish_empty_target_idle(&stale_protected));
    let idle = super::build_idle_no_target_status(&stale_protected, &guard_cfg);
    assert_eq!(idle.state, "idle");
    assert!(!idle.running);
    assert!(idle.active_node_id.is_none());
    assert!(idle.active_node_name.is_none());
    assert!(idle.targets.is_empty());
    assert!(idle.next_check_at.is_none());
    assert_eq!(idle.recent_events.len(), 1);
    assert_eq!(idle.recent_events[0].summary, "验净通过");
    assert!(!super::should_publish_empty_target_idle(&idle));

    // 2. Transient DB read error -> must NOT wipe valid active_node/targets, and must NOT keep
    //    pretending the current state is green (`protected` downgrades to `inconclusive`).
    let db_err_from_green = super::build_storage_error_status(&stale_protected, "database is locked");
    assert_eq!(db_err_from_green.state, "inconclusive");
    assert_eq!(db_err_from_green.active_node_id.as_deref(), Some("n-old"));
    assert_eq!(db_err_from_green.targets.len(), 1);
    assert_eq!(db_err_from_green.recent_events.len(), 1);

    // 3. Transient DB read error while already in `risk_alert` retains `risk_alert` (never masks risk).
    let mut stale_risk = stale_protected;
    stale_risk.state = "risk_alert".into();
    let db_err_from_risk = super::build_storage_error_status(&stale_risk, "database is locked");
    assert_eq!(db_err_from_risk.state, "risk_alert");
    assert_eq!(db_err_from_risk.targets.len(), 1);
}

#[test]
fn focus_target_prefers_primary_on_tie_and_switch_wording_matches_real_closed_connections() {
    use super::cycle::{
        format_auto_switch_close_wording, format_circuit_break_close_suffix,
        select_focus_target_status,
    };

    let mk_target = |kind: &str, gid: &str, state: &str| AccountGuardTargetStatusDto {
        target_kind: kind.into(),
        group_id: Some(gid.into()),
        group_name: Some(gid.into()),
        node_id: Some(format!("node-{gid}")),
        node_name: Some(format!("Node-{gid}")),
        state: state.into(),
        exit_country: None,
        ip_risk_level: None,
        checked_services: Vec::new(),
        failed_services: Vec::new(),
        reasons: Vec::new(),
        checked_at: None,
        last_switched_from: None,
        last_switched_to: None,
        closed_connections: 0,
    };

    let primary_ok = mk_target("primary_group", "grp-main", "protected");
    let indep_ok = mk_target("independent_group", "grp-aux", "protected");
    // Equal severity in BOTH orderings must always select the actual primary group (#17).
    assert_eq!(
        select_focus_target_status(&[primary_ok.clone(), indep_ok.clone()])
            .and_then(|t| t.group_id.as_deref()),
        Some("grp-main")
    );
    assert_eq!(
        select_focus_target_status(&[indep_ok.clone(), primary_ok.clone()])
            .and_then(|t| t.group_id.as_deref()),
        Some("grp-main")
    );

    // Equal `risk_alert` severity also prefers primary group.
    let primary_risk = mk_target("primary_group", "grp-main", "risk_alert");
    let indep_risk = mk_target("independent_group", "grp-aux", "risk_alert");
    assert_eq!(
        select_focus_target_status(&[primary_risk, indep_risk.clone()])
            .and_then(|t| t.group_id.as_deref()),
        Some("grp-main")
    );

    // Higher severity on auxiliary group still surfaces the auxiliary risk target.
    assert_eq!(
        select_focus_target_status(&[primary_ok, indep_risk]).and_then(|t| t.group_id.as_deref()),
        Some("grp-aux")
    );

    // Accurate connection teardown wording when `force_close_old_on_risk == false` or `closed == 0`.
    let (sum_keep, ev_keep) = format_auto_switch_close_wording(false, 0);
    assert!(sum_keep.contains("保留既有连接"));
    assert!(!sum_keep.contains("强制断开"));
    assert!(ev_keep.contains("保留既有连接"));
    assert!(!ev_keep.contains("并断开"));

    let (sum_zero, ev_zero) = format_auto_switch_close_wording(true, 0);
    assert!(sum_zero.contains("无活跃旧连接需断开"));
    assert!(!sum_zero.contains("强制断开旧连接 0 条"));
    assert!(ev_zero.contains("无活跃旧连接需断开"));

    let (sum_closed, ev_closed) = format_auto_switch_close_wording(true, 4);
    assert!(sum_closed.contains("4 条"));
    assert!(ev_closed.contains("4 条"));

    assert!(format_circuit_break_close_suffix(0).contains("无活跃旧连接需断开"));
    assert!(format_circuit_break_close_suffix(3).contains("3 条旧连"));
}

#[test]
fn reconcile_compiled_group_reject_guard_and_verified_primary_preaccel_gate() {
    use catcloud_core::core_adapter::config_compiler::CompiledRoutingTopology;
    use catcloud_core::models::{AppConfig, MultiGroupMode, MultiGroupState, ProxyMode};
    use super::cycle::{
        ReconcileLiveGroupResolution, resolve_compiled_select_group_name_for_reconcile,
        resolve_reconcile_live_group_member,
        should_escalate_verified_primary_global_preaccel_timeout,
    };

    // #13: compiled group name precedence, LB/CircuitOpen skip, REJECT detection, ambiguous raw-name block.
    let mut topo = CompiledRoutingTopology::default();
    topo.group_names
        .insert("grp-1".into(), "台湾组 (2)".into());
    topo.select_group_ids.insert("grp-1".into());
    topo.group_members
        .insert("grp-1".into(), vec!["n1".into(), "n2".into()]);
    topo.node_names.insert("n1".into(), "TW-Node (1)".into());
    topo.node_names.insert("n2".into(), "TW-Node (2)".into());

    let grp = MultiGroup {
        id: "grp-1".into(),
        name: "台湾组".into(),
        mode: MultiGroupMode::StickyBest,
        state: MultiGroupState::Healthy,
        member_node_ids: vec!["n1".into(), "n2".into()],
        ..Default::default()
    };
    assert_eq!(
        resolve_compiled_select_group_name_for_reconcile(&grp, &topo).as_deref(),
        Some("台湾组 (2)")
    );
    let mut lb_grp = grp.clone();
    lb_grp.mode = MultiGroupMode::LoadBalanceRoundRobin;
    assert!(resolve_compiled_select_group_name_for_reconcile(&lb_grp, &topo).is_none());
    let mut circuit_grp = grp.clone();
    circuit_grp.state = MultiGroupState::CircuitOpen;
    assert!(resolve_compiled_select_group_name_for_reconcile(&circuit_grp, &topo).is_none());

    let n1 = ProxyNode {
        id: "n1".into(),
        name: "TW-Node".into(),
        enabled: true,
        ..Default::default()
    };
    let n2 = ProxyNode {
        id: "n2".into(),
        name: "TW-Node".into(),
        enabled: true,
        ..Default::default()
    };
    let nodes = vec![n1, n2];
    let empty_map = HashMap::new();
    assert_eq!(
        resolve_reconcile_live_group_member(&grp, "REJECT", &nodes, &topo, &empty_map),
        ReconcileLiveGroupResolution::CircuitReject
    );
    assert_eq!(
        resolve_reconcile_live_group_member(&grp, "TW-Node (2)", &nodes, &topo, &empty_map)
            .map_or_node_id(),
        Some("n2")
    );
    // Ambiguous raw duplicate display name without compiled map MUST NOT arbitrarily match first node.
    let empty_topo = CompiledRoutingTopology::default();
    assert_eq!(
        resolve_reconcile_live_group_member(&grp, "TW-Node", &nodes, &empty_topo, &empty_map),
        ReconcileLiveGroupResolution::UnresolvedOrAmbiguous
    );

    // #4: global preaccel escalation requires verified primary + measured active report +
    //     same generation + same-domain deduped suspect evidence.
    let mut cfg = AppConfig::default();
    cfg.proxy_mode = ProxyMode::Rule;
    cfg.preaccel.enabled = true;
    cfg.preaccel.auto_failover = true;
    assert!(should_escalate_verified_primary_global_preaccel_timeout(
        &cfg, false, 2, true, false, true, true, true, true
    ));
    // Independent group (not verified primary) -> blocked.
    assert!(!should_escalate_verified_primary_global_preaccel_timeout(
        &cfg, false, 2, true, false, false, true, true, true
    ));
    // Missing active report -> blocked (re-probe only, never blindly wake global relays).
    assert!(!should_escalate_verified_primary_global_preaccel_timeout(
        &cfg, false, 2, true, false, true, false, true, true
    ));
    // Stale generation or local network suppression -> blocked.
    assert!(!should_escalate_verified_primary_global_preaccel_timeout(
        &cfg, false, 2, true, false, true, true, false, true
    ));
    // Missing same-domain deduped suspect (e.g. Direct/Affinity standbys or duplicate aliases) -> blocked.
    assert!(!should_escalate_verified_primary_global_preaccel_timeout(
        &cfg, false, 2, true, false, true, true, true, false
    ));
}

trait ReconcileResolutionTestExt {
    fn map_or_node_id(&self) -> Option<&str>;
}

impl ReconcileResolutionTestExt for super::cycle::ReconcileLiveGroupResolution<'_> {
    fn map_or_node_id(&self) -> Option<&str> {
        match self {
            super::cycle::ReconcileLiveGroupResolution::Matched(n) => Some(n.id.as_str()),
            _ => None,
        }
    }
}

#[test]
fn manual_mode_forbids_account_guard_auto_failover_and_single_mode_guards_independent_groups() {
    use super::cycle::{
        collect_active_guard_targets, group_allows_account_guard_auto_failover,
        resolve_compiled_select_group_name_for_reconcile,
    };
    use catcloud_core::AppPaths;
    use catcloud_core::core_adapter::config_compiler::CompiledRoutingTopology;
    use catcloud_core::models::{
        AppConfig, MultiGroupMode, MultiGroupState, ProxyMode, RouteTargetMode, SubscriptionKind,
        SubscriptionRecord,
    };
    use catcloud_core::process_guard::JobGuard;
    use catcloud_core::storage::Storage;
    use std::sync::Arc;

    // 1. Manual group allows select-group read-only reconcile, forbids auto-failover & L1 stall alert switch.
    let mut topo = CompiledRoutingTopology::default();
    topo.group_names.insert("grp-manual".into(), "手动固定组".into());
    topo.select_group_ids.insert("grp-manual".into());
    let manual_group = MultiGroup {
        id: "grp-manual".into(),
        name: "手动固定组".into(),
        mode: MultiGroupMode::Manual,
        state: MultiGroupState::Healthy,
        member_node_ids: vec!["n-single".into(), "n-b".into()],
        active_node_id: Some("n-single".into()),
        independent_routing: true,
        hard_gates: vec!["google_clean == 1".into()],
        ..Default::default()
    };
    assert!(!group_allows_account_guard_auto_failover(&manual_group));
    assert_eq!(
        resolve_compiled_select_group_name_for_reconcile(&manual_group, &topo).as_deref(),
        Some("手动固定组")
    );
    let sticky_group = MultiGroup {
        id: "grp-indep-sticky".into(),
        name: "独立自动分流组".into(),
        mode: MultiGroupMode::StickyBest,
        state: MultiGroupState::Healthy,
        member_node_ids: vec!["n-indep".into(), "n-b".into()],
        active_node_id: Some("n-indep".into()),
        independent_routing: true,
        hard_gates: vec!["google_clean == 1".into()],
        ..Default::default()
    };
    assert!(group_allows_account_guard_auto_failover(&sticky_group));

    let non_indep_group = MultiGroup {
        id: "grp-non-indep".into(),
        name: "非独立普通组".into(),
        mode: MultiGroupMode::StickyBest,
        state: MultiGroupState::Healthy,
        member_node_ids: vec!["n-b".into()],
        active_node_id: Some("n-b".into()),
        independent_routing: false,
        hard_gates: vec!["google_clean == 1".into()],
        ..Default::default()
    };

    // 2. Under `RouteTargetMode::Single`, `collect_active_guard_targets` guards BOTH the active
    //    single node AND `independent_routing == true` groups (never promoting any group to
    //    `primary_group`, skipping non-independent groups, and skipping prewarm on `Manual` groups).
    let tmp = std::env::temp_dir().join(format!(
        "catcloud_ag_single_indep_{}",
        uuid::Uuid::new_v4().simple()
    ));
    let paths = AppPaths::from_data_dir(tmp.clone(), true).expect("create temp AppPaths");
    let mut db = Storage::open(&paths.db_path).expect("open temp sqlite storage");
    let job_guard = Arc::new(JobGuard::new().expect("create JobGuard"));
    let sub = SubscriptionRecord {
        id: "sub-1".into(),
        name: "Test Sub".into(),
        kind: SubscriptionKind::Url,
        url_or_cmd: "https://example.invalid/sub.yaml".into(),
        enabled: true,
        ..Default::default()
    };
    let mk_node = |id: &str| ProxyNode {
        id: id.into(),
        sub_id: "sub-1".into(),
        name: id.into(),
        protocol: "vless".into(),
        server: format!("{id}.example.invalid"),
        port: 443,
        enabled: true,
        ..Default::default()
    };
    db.seed_builtin_probes().unwrap();
    db.upsert_subscription(&sub).unwrap();
    db.upsert_node(&mk_node("n-single")).unwrap();
    db.upsert_node(&mk_node("n-indep")).unwrap();
    db.upsert_node(&mk_node("n-b")).unwrap();
    db.upsert_multi_group(&manual_group).unwrap();
    db.upsert_multi_group(&sticky_group).unwrap();
    db.upsert_multi_group(&non_indep_group).unwrap();

    let mut cfg = AppConfig::default();
    cfg.proxy_mode = ProxyMode::Rule;
    cfg.route_mode = RouteTargetMode::Single;
    cfg.active_single_node_id = Some("n-single".into());
    cfg.active_group_id = Some("grp-non-indep".into());
    cfg.account_guard.enabled = true;
    cfg.account_guard.protected_services = vec!["google_clean".into()];

    let state = crate::commands::AppState::new(paths, cfg.clone(), db, job_guard);
    let collected = collect_active_guard_targets(
        &state,
        &cfg,
        Utc::now(),
        GuardCycleMode::FullPeriodic,
    )
    .expect("collect targets in Single mode");

    assert!(
        collected.targets.iter().any(|t| t.target_kind == "single" && t.active_node.id == "n-single"),
        "Single mode must keep guarding the single node"
    );
    assert!(
        !collected.targets.iter().any(|t| t.target_kind == "primary_group"),
        "Single mode must NEVER promote any group to primary_group"
    );
    assert!(
        collected.targets.iter().any(|t| {
            t.target_kind == "independent_group"
                && t.group.as_ref().map(|g| g.id.as_str()) == Some("grp-indep-sticky")
        }),
        "Single mode must keep guarding independent_routing StickyBest group"
    );
    let manual_target = collected
        .targets
        .iter()
        .find(|t| t.group.as_ref().map(|g| g.id.as_str()) == Some("grp-manual"))
        .expect("Manual independent group remains read-only monitored");
    assert_eq!(manual_target.target_kind, "independent_group");
    assert!(
        manual_target.prewarm_candidates.is_empty(),
        "Manual group must skip standby prewarm candidates"
    );
    assert!(
        !collected
            .targets
            .iter()
            .any(|t| t.group.as_ref().map(|g| g.id.as_str()) == Some("grp-non-indep")),
        "Non-independent group must stay excluded under Single mode"
    );
    drop(state);
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn sorry_captcha_unknown_google_clean_blocks_0ms_fast_pass_and_never_whitewashes_dirty_or_pollutes_risk() {
    use super::cycle::evaluate_projected_group_consumption;
    use super::policy::{build_target_status_from_cached_snapshot, project_report_verdict_for_services};
    use catcloud_core::models::FallbackPolicy;

    let now = Utc::now();
    let fresh_ts = (now - chrono::Duration::minutes(2)).to_rfc3339();
    let req = vec![
        AccountGuardService::GoogleClean,
        AccountGuardService::Gemini,
        AccountGuardService::Claude,
        AccountGuardService::ChatGpt,
    ];
    let sorry_unknown_detail = "semantic_gemini: unlocked=false, reason=gemini_or_antigravity_blocked, app=blocked(status=302,url=true,body=false), app_redirect_kind=sorry_captcha, cloudcode=ok(status=401), google_clean=NONE, yt_gl=TW, cf_loc=TW, ip_risk=clean, flags=[], asn=AS64512";
    let sorry_clean_detail = "semantic_gemini: unlocked=false, reason=gemini_or_antigravity_blocked, app=blocked(status=302,url=true,body=false), app_redirect_kind=sorry_captcha, cloudcode=ok(status=401), google_clean=true, yt_gl=TW, cf_loc=TW, ip_risk=clean, flags=[], asn=AS64512";

    // 1. Historical `google_clean=Some(true)` + fresh `google_clean=NONE + sorry_captcha`:
    //    - NOT flagged as hard risk (`evaluate_fresh_snapshot_risk` == None, `is_gemini_hard_restricted` == false)
    //    - Does NOT mark `existing_snapshot_has_explicit_l1_risk`
    //    - MUST NOT pass 0ms pre-switch fast path (`evaluate_pre_switch_fresh_snapshot` == None -> require live verify!)
    //    - Cached target status degrades to `inconclusive` (neither false `risk_alert` nor false `protected`).
    let mut snap = ProbeSnapshot {
        node_id: "n-tw-unknown".into(),
        ok: true,
        google_clean: Some(true),
        yt_gl: Some("TW".into()),
        cf_loc: Some("TW".into()),
        ip_risk_level: Some("clean".into()),
        tested_at: fresh_ts.clone(),
        ..Default::default()
    };
    snap.unlocked_sites.insert("gemini".into(), false);
    snap.unlocked_sites.insert("claude".into(), true);
    snap.unlocked_sites.insert("chatgpt".into(), true);
    snap.per_probe_detail.insert(
        AccountGuardService::Gemini.probe_id().into(),
        sorry_unknown_detail.into(),
    );
    for svc in &req {
        snap.per_probe_tested_at
            .insert(svc.probe_id().into(), fresh_ts.clone());
        snap.per_probe_ok.insert(
            svc.probe_id().into(),
            *svc != AccountGuardService::Gemini,
        );
    }

    assert!(!snap.is_gemini_web_sorry_captcha_only());
    assert!(!snap.is_gemini_hard_restricted());
    assert!(evaluate_fresh_snapshot_risk(&snap, &req).is_none());
    assert!(
        evaluate_pre_switch_fresh_snapshot(Some(&snap), &req, 15, now).is_none(),
        "historical google_clean=Some(true) + new google_clean=NONE sorry_captcha MUST NOT take 0ms pre-switch fast path"
    );
    // Even if `per_probe_ok` was omitted in a synthetic snapshot, `unlocked_sites` still blocks 0ms fast pass.
    let mut snap_no_per_probe_ok = snap.clone();
    snap_no_per_probe_ok.per_probe_ok.clear();
    assert!(
        evaluate_pre_switch_fresh_snapshot(Some(&snap_no_per_probe_ok), &req, 15, now).is_none(),
        "unlocked_sites[gemini]=false with google_clean=NONE must still block 0ms fast path when per_probe_ok is empty"
    );
    assert!(
        !super::probe_exec::existing_snapshot_has_explicit_l1_risk(Some(&snap)),
        "google_clean=NONE sorry_captcha on non-dirty snapshot must not be treated as explicit L1 risk"
    );

    let grp = MultiGroup {
        id: "grp-tw".into(),
        name: "台湾组".into(),
        member_node_ids: vec!["n-tw-unknown".into()],
        active_node_id: Some("n-tw-unknown".into()),
        fallback_policy: FallbackPolicy::StrictCircuitBreak,
        ..Default::default()
    };
    let node = ProxyNode {
        id: "n-tw-unknown".into(),
        name: "TW-Node".into(),
        enabled: true,
        ..Default::default()
    };
    let target = GuardTargetSpec {
        target_kind: "primary_group",
        group: Some(grp),
        active_node: node,
        active_node_id_in_db: Some("n-tw-unknown".into()),
        required_services: req.clone(),
        prewarm_candidates: Vec::new(),
    };
    let cached_dto = build_target_status_from_cached_snapshot(&target, Some(&snap), "TW-Node", 15, now);
    assert_eq!(cached_dto.state, "inconclusive");

    // 2. Historical `google_clean=Some(false)` + new `google_clean=NONE + sorry_captcha`:
    //    100% hard-blocked across every guard (NEVER whitewashed!).
    let mut dirty_snap = snap.clone();
    dirty_snap.google_clean = Some(false);
    assert!(dirty_snap.is_gemini_hard_restricted());
    assert!(evaluate_fresh_snapshot_risk(&dirty_snap, &req).is_some());
    assert!(matches!(
        evaluate_pre_switch_fresh_snapshot(Some(&dirty_snap), &req, 15, now),
        Some(PreSwitchVerifyOutcome::RiskDetected { .. })
    ));
    assert!(
        super::probe_exec::existing_snapshot_has_explicit_l1_risk(Some(&dirty_snap)),
        "historical google_clean=Some(false) MUST remain blocked as explicit L1 risk"
    );

    // 3. `evaluate_projected_group_consumption` excludes soft `sorry_captcha_only` from entering
    //    risk failover/circuit-break, classifies `google_clean=NONE + sorry_captcha` as Inconclusive
    //    (never counted as `risk_n`), and still triggers hard failover when Google is confirmed dirty.
    let mk_probe_rec = |pid: &str, ok: bool, gc: Option<bool>, detail: &str| ProbeResultRecord {
        node_id: "n-tw-unknown".into(),
        probe_id: pid.into(),
        tested_at: fresh_ts.clone(),
        ok,
        google_clean: gc,
        yt_gl: Some("TW".into()),
        cf_loc: Some("TW".into()),
        ip_risk_level: Some("clean".into()),
        detail: Some(detail.into()),
        ..Default::default()
    };

    // 3a: Soft `sorry_captcha + google_clean=true` -> RiskDetected advisory, enters_risk_failover_or_reject == false.
    let soft_records = vec![
        mk_probe_rec("builtin_google_cn", true, Some(true), "google_clean=true"),
        mk_probe_rec("builtin_unlock_gemini", false, None, sorry_clean_detail),
        mk_probe_rec("builtin_unlock_claude", true, None, "semantic_claude: unlocked=true, reason=ok_clean"),
        mk_probe_rec("builtin_unlock_chatgpt", true, None, "semantic_chatgpt: unlocked=true, reason=ok_clean"),
    ];
    let soft_verdict = catcloud_core::probe::classify_account_guard_records(
        &soft_records,
        &req,
        Some("TW"),
        Some("clean"),
    );
    assert!(catcloud_core::probe::is_verdict_gemini_web_sorry_captcha_only(&soft_verdict));
    let mut reports_soft = HashMap::new();
    reports_soft.insert(
        "n-tw-unknown".into(),
        AccountGuardNodeCheckReport {
            node_id: "n-tw-unknown".into(),
            verdict: soft_verdict,
            records: soft_records,
        },
    );
    let soft_decisions =
        evaluate_projected_group_consumption(std::slice::from_ref(&target), &reports_soft, true);
    assert_eq!(soft_decisions.len(), 1);
    assert!(
        !soft_decisions[0].enters_risk_failover_or_reject,
        "soft Gemini web /sorry CAPTCHA must NEVER enter risk failover or StrictCircuitBreak"
    );

    // 3b: Google timeout + `google_clean=NONE + sorry_captcha` -> projects to Inconclusive (not RiskDetected / risk_n).
    let unknown_records = vec![
        mk_probe_rec(
            "builtin_google_cn",
            false,
            Some(false),
            "google_clean=false, google_risk_mismatch=false, reasons=[no_google_ground_truth]",
        ),
        mk_probe_rec("builtin_unlock_gemini", false, None, sorry_unknown_detail),
        mk_probe_rec("builtin_unlock_claude", true, None, "semantic_claude: unlocked=true, reason=ok_clean"),
        mk_probe_rec("builtin_unlock_chatgpt", true, None, "semantic_chatgpt: unlocked=true, reason=ok_clean"),
    ];
    let unknown_verdict = catcloud_core::probe::classify_account_guard_records(
        &unknown_records,
        &req,
        Some("TW"),
        Some("clean"),
    );
    let unknown_report = AccountGuardNodeCheckReport {
        node_id: "n-tw-unknown".into(),
        verdict: unknown_verdict,
        records: unknown_records,
    };
    let projected_unknown = project_report_verdict_for_services(&unknown_report, &req);
    assert!(
        projected_unknown.is_inconclusive(),
        "google_clean=NONE + sorry_captcha must project to Inconclusive (never risk_n), got {projected_unknown:?}"
    );
    let mut reports_unknown = HashMap::new();
    reports_unknown.insert("n-tw-unknown".into(), unknown_report);
    let unknown_decisions =
        evaluate_projected_group_consumption(std::slice::from_ref(&target), &reports_unknown, true);
    assert!(!unknown_decisions[0].enters_risk_failover_or_reject);

    // 3c: Same batch confirmed Google dirty (`google_redirect_to_cn`) -> hard RiskDetected & enters_risk_failover_or_reject == true.
    let dirty_records = vec![
        mk_probe_rec(
            "builtin_google_cn",
            false,
            Some(false),
            "google_clean=false, google_risk_mismatch=false, reasons=[google_redirect_to_cn:https://www.google.cn/]",
        ),
        mk_probe_rec("builtin_unlock_gemini", false, None, sorry_unknown_detail),
        mk_probe_rec("builtin_unlock_claude", true, None, "semantic_claude: unlocked=true, reason=ok_clean"),
        mk_probe_rec("builtin_unlock_chatgpt", true, None, "semantic_chatgpt: unlocked=true, reason=ok_clean"),
    ];
    let dirty_verdict = catcloud_core::probe::classify_account_guard_records(
        &dirty_records,
        &req,
        Some("TW"),
        Some("clean"),
    );
    let mut reports_dirty = HashMap::new();
    reports_dirty.insert(
        "n-tw-unknown".into(),
        AccountGuardNodeCheckReport {
            node_id: "n-tw-unknown".into(),
            verdict: dirty_verdict,
            records: dirty_records,
        },
    );
    let dirty_decisions =
        evaluate_projected_group_consumption(std::slice::from_ref(&target), &reports_dirty, true);
    assert!(dirty_decisions[0].verdict.is_risk());
    assert!(dirty_decisions[0].enters_risk_failover_or_reject);
}
