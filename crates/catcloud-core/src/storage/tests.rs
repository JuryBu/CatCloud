use super::helpers::upsert_node_with_conn;
use super::*;
use crate::models::{
    ChainDialerTarget, DEFAULT_COST_EFFECTIVE_FORMULA, DynamicFilterSpec, FallbackPolicy,
    LOCAL_CHAIN_CLONES_SUB_ID, LOCAL_CHAIN_CLONES_SUB_NAME, LOCAL_CHAIN_CLONES_SUB_URL,
    MmRelayBundleV1, MultiGroupMode, MultiGroupState, NodeFilter, ProbeKind, ProbeResultRecord,
    ProxyNode, SubscriptionKind, SubscriptionRecord, SwitchMode, TriggerRule,
};
use rusqlite::params;
use uuid::Uuid;

fn sample_sub(id: &str, name: &str) -> SubscriptionRecord {
    SubscriptionRecord {
        id: id.to_string(),
        name: name.to_string(),
        kind: SubscriptionKind::Url,
        url_or_cmd: format!("https://example.invalid/sub/{id}"),
        refresh_interval_sec: 1800,
        traffic_used_bytes: 1024,
        traffic_total_bytes: 10240,
        expires_at: Some("2027-12-31T00:00:00Z".to_string()),
        etag: Some("\"v1\"".to_string()),
        last_ok_at: Some("2026-11-22T00:00:00Z".to_string()),
        last_error: None,
        enabled: true,
        ..Default::default()
    }
}

fn sample_node(
    id: &str,
    sub_id: &str,
    region: &str,
    multiplier: f64,
    protocol: &str,
    is_443_native: bool,
    tags: &[&str],
) -> ProxyNode {
    ProxyNode {
        id: id.to_string(),
        sub_id: sub_id.to_string(),
        name: format!("{region}-{protocol}-{id}"),
        protocol: protocol.to_string(),
        server: format!("{id}.node.example.invalid"),
        port: if is_443_native { 443 } else { 20443 },
        raw_config: serde_json::json!({
            "name": format!("{region}-{protocol}-{id}"),
            "type": protocol,
            "server": format!("{id}.node.example.invalid"),
            "port": if is_443_native { 443 } else { 20443 }
        }),
        region_code: region.to_string(),
        multiplier,
        is_443_native,
        entry_is_cn: None,
        entry_direct_verified: false,
        preaccel_eligible: !is_443_native,
        preaccel_override: None,
        affinity_relay_ids: Vec::new(),
        chain_dialer: None,
        tags: tags.iter().map(|s| (*s).to_string()).collect(),
        enabled: true,
    }
}

#[test]
fn on_disk_wal_pragmas_and_idempotent_migration() {
    let dir = std::env::temp_dir().join(format!("catcloud-db-test-{}", Uuid::new_v4()));
    let db_path = dir.join("catcloud.sqlite");

    {
        let storage = Storage::open(&db_path).expect("open sqlite on disk");
        assert_eq!(storage.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        assert_eq!(storage.journal_mode().unwrap().to_ascii_lowercase(), "wal");
        assert!(storage.foreign_keys_enabled().unwrap());
        assert_eq!(storage.busy_timeout_ms().unwrap(), 5000);
    }

    // Re-opening must be idempotent
    {
        let storage = Storage::open(&db_path).expect("reopen sqlite on disk");
        assert_eq!(storage.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        assert!(storage.foreign_keys_enabled().unwrap());
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn full_crud_across_all_six_tables_and_snapshot_aggregation() {
    let mut storage = Storage::open_in_memory().expect("open in-memory db");

    // 1. Subscriptions
    let sub_a = sample_sub("sub-alpha", "Provider Alpha");
    storage.upsert_subscription(&sub_a).unwrap();
    let got_sub = storage.get_subscription("sub-alpha").unwrap().unwrap();
    assert_eq!(got_sub.name, "Provider Alpha");
    assert_eq!(got_sub.remaining_bytes(), 9216);

    storage
        .update_subscription_refresh_status(
            "sub-alpha",
            Some("2026-11-23T01:00:00Z"),
            Some("\"v2\""),
            None,
            Some(2048),
            None,
            None,
        )
        .unwrap();
    let updated_sub = storage.get_subscription("sub-alpha").unwrap().unwrap();
    assert_eq!(updated_sub.traffic_used_bytes, 2048);
    assert_eq!(updated_sub.etag.as_deref(), Some("\"v2\""));

    // 2. Nodes
    let node1 = sample_node("n1", "sub-alpha", "JP", 1.0, "vless", true, &["ai", "low-cost"]);
    storage.upsert_node(&node1).unwrap();
    assert_eq!(storage.get_node("n1").unwrap().unwrap().port, 443);

    // 3. Probe definitions (builtins + custom)
    let seeded = storage.seed_builtin_probes().unwrap();
    assert!(seeded >= 5);
    assert_eq!(storage.seed_builtin_probes().unwrap(), 0); // idempotent

    let custom_probe = ProbeDefinition {
        id: "ai_upload".to_string(),
        name: "AI Endpoint Upload".to_string(),
        kind: ProbeKind::Upload,
        target_url: "https://example.invalid/upload".to_string(),
        method: "POST".to_string(),
        expected_status: Some(200),
        body_regex: None,
        payload_bytes: Some(1024 * 1024),
        timeout_ms: 10000,
        builtin: false,
    };
    storage.upsert_probe_definition(&custom_probe).unwrap();
    assert_eq!(
        storage.get_probe_definition("ai_upload").unwrap().unwrap().kind,
        ProbeKind::Upload
    );

    // 4. Probe results & per-probe snapshot aggregation
    let mut unlocked = HashMap::new();
    unlocked.insert("chatgpt".to_string(), true);
    unlocked.insert("claude".to_string(), true);

    storage
        .insert_probe_results_batch(&[
            ProbeResultRecord {
                node_id: "n1".to_string(),
                probe_id: "builtin_google_cn".to_string(),
                tested_at: "2026-11-23T01:00:00Z".to_string(),
                ok: true,
                latency_ms: Some(45.0),
                cf_loc: Some("TW".to_string()),
                yt_gl: Some("US".to_string()),
                google_clean: Some(true),
                unlocked_map: unlocked,
                ..Default::default()
            },
            ProbeResultRecord {
                node_id: "n1".to_string(),
                probe_id: "ai_upload".to_string(),
                tested_at: "2026-11-23T01:01:00Z".to_string(),
                ok: true,
                latency_ms: Some(62.5),
                jitter_ms: Some(4.2),
                loss_pct: Some(0.0),
                up_mbps: Some(18.6),
                down_mbps: Some(140.0),
                keepalive_60s_ok: Some(true),
                detail: Some("fast".to_string()),
                ..Default::default()
            },
        ])
        .unwrap();

    let snap = storage
        .get_probe_snapshot("n1", Some("ai_upload"))
        .unwrap()
        .expect("snapshot exists");
    assert!(snap.ok);
    assert_eq!(snap.up_mbps, Some(18.6));
    assert_eq!(snap.probe_up("ai_upload"), Some(18.6));
    assert_eq!(snap.probe_ping("builtin_google_cn"), Some(45.0));
    assert_eq!(snap.probe_ok("ai_upload"), Some(true));
    assert_eq!(snap.google_clean, Some(true));
    assert!(snap.google_risk_mismatch); // CF TW != YT US -> warning badge only, google_clean stays true
    assert_eq!(snap.unlocked_sites.get("chatgpt"), Some(&true));

    // 5. Multi-groups
    let group = MultiGroup {
        id: "grp-ai".to_string(),
        name: "AI Dedicated".to_string(),
        mode: MultiGroupMode::StickyBest,
        match_rules: vec!["DOMAIN-SUFFIX,openai.com".to_string()],
        member_node_ids: vec!["n1".to_string()],
        fallback_member_node_ids: Vec::new(),
        dynamic_filter: Some(DynamicFilterSpec {
            expr: Some("multiplier <= 1 && google_clean == 1".to_string()),
            max_multiplier: Some(1.0),
            require_google_clean: true,
            ..Default::default()
        }),
        primary_probe_id: Some("ai_upload".to_string()),
        hard_gates: vec!["google_clean == 1".to_string()],
        trigger_rules: vec![TriggerRule {
            expr: "probe_up(\"ai_upload\") < 2.0".to_string(),
            consecutive_failures: 2,
            bypass_cooldown_on_disconnect: true,
        }],
        formula_expr: DEFAULT_COST_EFFECTIVE_FORMULA.to_string(),
        fallback_policy: FallbackPolicy::CrossPoolEscalate,
        fallback_pool_id: Some("grp-backup-3x".to_string()),
        escalated_since: None,
        recover_probe_interval_sec: 120,
        switch_mode: SwitchMode::ForceCloseOld,
        cooldown_sec: 60,
        hysteresis_pct: 20.0,
        active_node_id: Some("n1".to_string()),
        state: MultiGroupState::Healthy,
        independent_routing: true,
    };
    storage.upsert_multi_group(&group).unwrap();
    let loaded_group = storage.get_multi_group("grp-ai").unwrap().unwrap();
    assert_eq!(loaded_group, group);
    assert!(loaded_group.independent_routing);
    let listed_groups = storage.list_multi_groups().unwrap();
    assert_eq!(listed_groups.len(), 1);
    assert!(listed_groups[0].independent_routing);

    storage
        .update_multi_group_runtime(
            "grp-ai",
            Some("n1"),
            &MultiGroupState::Escalated,
            Some("2026-11-23T02:00:00Z"),
        )
        .unwrap();
    let escalated = storage.get_multi_group("grp-ai").unwrap().unwrap();
    assert_eq!(escalated.state, MultiGroupState::Escalated);
    assert_eq!(
        escalated.escalated_since.as_deref(),
        Some("2026-11-23T02:00:00Z")
    );

    // 6. PreAccel relays (mmrelay/v1 compatible)
    let relay1 = PreAccelRelay {
        id: "relay-primary".to_string(),
        name: "Domestic Edge A".to_string(),
        provider: "CloudVendorA".to_string(),
        region: "East".to_string(),
        server: "198.51.100.10".to_string(),
        port: 443,
        protocol: "anytls".to_string(),
        password: "test-placeholder-token".to_string(),
        sni: None,
        skip_cert_verify: true,
        priority: 10,
        expires_at: Some("2027-06-01".to_string()),
        enabled: true,
        last_probe_ms: Some(14.5),
        last_mbps: Some(92.0),
        last_up_mbps: Some(85.0),
        last_down_mbps: Some(180.0),
        last_direct_up_mbps: None,
        last_direct_down_mbps: None,
        last_speed_ref_node: Some("TW-Ref-01".to_string()),
        supports_ipv6: false,
    };
    let relay2 = PreAccelRelay {
        id: "relay-standby".to_string(),
        name: "Domestic Edge B".to_string(),
        provider: "CloudVendorB".to_string(),
        region: "South".to_string(),
        server: "198.51.100.20".to_string(),
        port: 443,
        protocol: "trojan".to_string(),
        password: "test-placeholder-token-2".to_string(),
        sni: None,
        skip_cert_verify: true,
        priority: 20,
        expires_at: None,
        enabled: false,
        last_probe_ms: None,
        last_mbps: None,
        last_up_mbps: None,
        last_down_mbps: None,
        last_direct_up_mbps: None,
        last_direct_down_mbps: None,
        last_speed_ref_node: None,
        supports_ipv6: true,
    };
    storage.upsert_preaccel_relay(&relay2).unwrap();
    storage.upsert_preaccel_relay(&relay1).unwrap();

    let all_relays = storage.list_preaccel_relays(false).unwrap();
    assert_eq!(all_relays.len(), 2);
    assert_eq!(all_relays[0].id, "relay-primary"); // priority 10 before 20
    assert!(!all_relays[0].has_non_empty_sni());

    let enabled_only = storage.list_preaccel_relays(true).unwrap();
    assert_eq!(enabled_only.len(), 1);

    let bundle = MmRelayBundleV1 {
        relays: enabled_only,
        ..Default::default()
    };
    assert_eq!(bundle.schema, "mmrelay/v1");
    assert_eq!(bundle.role, "domestic_pre_accel");

    // Deleting subscription cascades nodes and probe_results (foreign_keys = ON)
    assert!(storage.delete_subscription("sub-alpha").unwrap());
    assert!(storage.get_node("n1").unwrap().is_none());
    assert!(storage.latest_probe_results_for_node("n1").unwrap().is_empty());
}

#[test]
fn multi_dimensional_node_filter_queries() {
    let mut storage = Storage::open_in_memory().unwrap();
    storage.seed_builtin_probes().unwrap();
    storage
        .upsert_subscription(&sample_sub("sub-1", "Feed One"))
        .unwrap();
    storage
        .upsert_subscription(&sample_sub("sub-2", "Feed Two"))
        .unwrap();

    let nodes = vec![
        sample_node("jp-1x-443", "sub-1", "JP", 1.0, "vless", true, &["ai", "fast"]),
        sample_node("jp-3x-nat", "sub-1", "JP", 3.0, "trojan", true, &["residential"]),
        sample_node("sg-1x-non443", "sub-2", "SG", 1.0, "ss", false, &["budget"]),
        sample_node("us-05x-443", "sub-2", "US", 0.5, "hysteria2", true, &["ai", "bulk"]),
    ];
    storage.upsert_nodes_batch(&nodes).unwrap();

    // Record Google cleanliness results (jp-1x-443 clean, jp-3x-nat dirty, us-05x-443 clean)
    storage
        .insert_probe_results_batch(&[
            ProbeResultRecord {
                node_id: "jp-1x-443".into(),
                probe_id: "builtin_google_cn".into(),
                tested_at: "2026-11-23T01:00:00Z".into(),
                ok: true,
                google_clean: Some(true),
                keepalive_60s_ok: Some(true),
                ..Default::default()
            },
            ProbeResultRecord {
                node_id: "jp-3x-nat".into(),
                probe_id: "builtin_google_cn".into(),
                tested_at: "2026-11-23T01:00:00Z".into(),
                ok: false,
                google_clean: Some(false),
                ..Default::default()
            },
            ProbeResultRecord {
                node_id: "us-05x-443".into(),
                probe_id: "builtin_google_cn".into(),
                tested_at: "2026-11-23T01:00:00Z".into(),
                ok: true,
                google_clean: Some(true),
                keepalive_60s_ok: Some(false),
                ..Default::default()
            },
        ])
        .unwrap();

    // Filter: sub-1 + JP + multiplier <= 1.5 + protocol vless + 443 native + google clean
    let filtered = storage
        .query_nodes(&NodeFilter {
            sub_ids: Some(vec!["sub-1".into()]),
            region_codes: Some(vec!["jp".into()]),
            max_multiplier: Some(1.5),
            protocols: Some(vec!["VLESS".into()]),
            is_443_native: Some(true),
            google_clean_only: true,
            keepalive_60s_ok_only: true,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].id, "jp-1x-443");

    // Filter: google clean across all subscriptions + multiplier <= 1.0
    let clean_cheap = storage
        .query_nodes(&NodeFilter {
            max_multiplier: Some(1.0),
            google_clean_only: true,
            ..Default::default()
        })
        .unwrap();
    let ids: Vec<&str> = clean_cheap.iter().map(|n| n.id.as_str()).collect();
    assert_eq!(ids, vec!["jp-1x-443", "us-05x-443"]);

    // Filter: non-443 native only
    let non_443 = storage
        .query_nodes(&NodeFilter {
            is_443_native: Some(false),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(non_443.len(), 1);
    assert_eq!(non_443[0].id, "sg-1x-non443");

    // Filter: tag + keyword
    let ai_nodes = storage
        .query_nodes(&NodeFilter {
            tags: Some(vec!["ai".into()]),
            keyword: Some("hysteria2".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(ai_nodes.len(), 1);
    assert_eq!(ai_nodes[0].id, "us-05x-443");
}

#[test]
fn transaction_rollback_and_empty_refresh_protection() {
    let mut storage = Storage::open_in_memory().unwrap();
    storage.seed_builtin_probes().unwrap();
    storage
        .upsert_subscription(&sample_sub("sub-1", "Feed One"))
        .unwrap();

    let original = vec![
        sample_node("n1", "sub-1", "JP", 1.0, "vless", true, &[]),
        sample_node("n2", "sub-1", "SG", 1.0, "trojan", false, &[]),
    ];
    storage.upsert_nodes_batch(&original).unwrap();
    storage
        .insert_probe_result(&ProbeResultRecord {
            node_id: "n1".into(),
            probe_id: "builtin_latency".into(),
            tested_at: "2026-11-23T01:00:00Z".into(),
            ok: true,
            latency_ms: Some(33.0),
            ..Default::default()
        })
        .unwrap();

    // 1. Empty refresh must be rejected without deleting existing nodes
    assert!(storage.replace_subscription_nodes("sub-1", &[]).is_err());
    assert_eq!(storage.list_nodes().unwrap().len(), 2);

    // 2. Transaction failure mid-batch rolls back completely
    let rollback_res: CatResult<()> = storage.in_transaction(|tx| {
        let n3 = sample_node("n3", "sub-1", "TW", 1.0, "vless", true, &[]);
        upsert_node_with_conn(tx, &n3)?;
        // Insert node referencing non-existent subscription -> FK violation triggers rollback
        let bad = sample_node("n-bad", "sub-missing", "US", 1.0, "vless", true, &[]);
        upsert_node_with_conn(tx, &bad)?;
        Ok(())
    });
    assert!(rollback_res.is_err());
    assert!(storage.get_node("n3").unwrap().is_none());
    assert_eq!(storage.list_nodes().unwrap().len(), 2);

    // 3. Valid incremental replace preserves probe history of surviving node `n1` and removes `n2`
    let updated = vec![
        sample_node("n1", "sub-1", "JP", 0.8, "vless", true, &["updated"]),
        sample_node("n4", "sub-1", "TW", 1.0, "anytls", true, &[]),
    ];
    storage
        .replace_subscription_nodes("sub-1", &updated)
        .unwrap();
    assert!(storage.get_node("n2").unwrap().is_none());
    assert_eq!(storage.get_node("n1").unwrap().unwrap().multiplier, 0.8);
    assert_eq!(storage.latest_probe_results_for_node("n1").unwrap().len(), 1);
    assert!(storage.get_node("n4").unwrap().is_some());

    // 4. Prune old probe results bounds table growth
    for i in 0..5 {
        storage
            .insert_probe_result(&ProbeResultRecord {
                node_id: "n1".into(),
                probe_id: "builtin_latency".into(),
                tested_at: format!("2026-11-23T02:0{i}:00Z"),
                ok: true,
                latency_ms: Some(30.0 + i as f64),
                ..Default::default()
            })
            .unwrap();
    }
    let pruned = storage.prune_old_probe_results(2).unwrap();
    assert_eq!(pruned, 4); // 1 original + 5 new = 6 total, keep 2 -> delete 4
}

#[test]
fn seed_builtin_probes_idempotently_backfills_missing_builtins_without_clobbering_legacy_data() {
    let mut storage = Storage::open_in_memory().unwrap();

    // Populate a legacy portable database with subscription, node, custom probe, and history.
    storage
        .upsert_subscription(&sample_sub("sub-legacy", "Legacy Provider"))
        .unwrap();
    let legacy_node = sample_node("n-legacy", "sub-legacy", "JP", 1.0, "vless", true, &["ai"]);
    storage.upsert_node(&legacy_node).unwrap();

    // Seed only a legacy subset of built-in probes, plus a user-customized version of one built-in
    // and a user-created custom probe.
    let customized_latency = ProbeDefinition {
        id: "builtin_latency".to_string(),
        name: "User Tuned Latency".to_string(),
        kind: ProbeKind::Latency,
        target_url: "https://cp.cloudflare.com/generate_204".to_string(),
        method: "GET".to_string(),
        expected_status: Some(204),
        body_regex: None,
        payload_bytes: None,
        timeout_ms: 9500,
        builtin: true,
    };
    storage.upsert_probe_definition(&customized_latency).unwrap();

    let custom_probe = ProbeDefinition {
        id: "user_custom_unlock".to_string(),
        name: "User Custom Unlock".to_string(),
        kind: ProbeKind::UnlockRegex,
        target_url: "https://example.invalid/custom".to_string(),
        method: "GET".to_string(),
        expected_status: Some(200),
        body_regex: Some("ok".to_string()),
        payload_bytes: None,
        timeout_ms: 5000,
        builtin: false,
    };
    storage.upsert_probe_definition(&custom_probe).unwrap();

    storage
        .insert_probe_result(&ProbeResultRecord {
            node_id: "n-legacy".into(),
            probe_id: "builtin_latency".into(),
            tested_at: "2026-11-22T12:00:00Z".into(),
            ok: true,
            latency_ms: Some(42.0),
            ..Default::default()
        })
        .unwrap();

    // Run seed_builtin_probes on the legacy DB: should backfill all missing builtins without
    // deleting or overwriting any existing rows.
    let expected_defaults = ProbeDefinition::builtin_defaults();
    let inserted = storage.seed_builtin_probes().unwrap();
    assert_eq!(inserted, expected_defaults.len().saturating_sub(1));

    // Second call must be strictly idempotent.
    assert_eq!(storage.seed_builtin_probes().unwrap(), 0);

    // Every built-in default must now exist in the database.
    for def in &expected_defaults {
        assert!(
            storage.get_probe_definition(&def.id).unwrap().is_some(),
            "missing seeded builtin probe {}",
            def.id
        );
    }

    // User customization on existing builtin_latency must remain intact.
    let preserved_latency = storage.get_probe_definition("builtin_latency").unwrap().unwrap();
    assert_eq!(preserved_latency.name, "User Tuned Latency");
    assert_eq!(preserved_latency.timeout_ms, 9500);
    assert_eq!(preserved_latency, customized_latency);

    // Custom probe, legacy node, and historical probe results must remain untouched.
    assert_eq!(
        storage.get_probe_definition("user_custom_unlock").unwrap(),
        Some(custom_probe)
    );
    assert!(storage.get_node("n-legacy").unwrap().is_some());
    let hist = storage.latest_probe_results_for_node("n-legacy").unwrap();
    assert_eq!(hist.len(), 1);
    assert_eq!(hist[0].latency_ms, Some(42.0));
}

#[test]
fn seed_builtin_probes_migrates_legacy_ai_unlock_probes_and_preserves_customizations() {
    let mut storage = Storage::open_in_memory().unwrap();
    let defaults: HashMap<String, ProbeDefinition> = ProbeDefinition::builtin_defaults()
        .into_iter()
        .map(|d| (d.id.clone(), d))
        .collect();

    // Simulate legacy DB rows where built-in AI unlock probes used fixed expected_status=200
    // and legacy homepage URLs / methods without custom body_regex.
    let legacy_rows = [
        ProbeDefinition {
            id: "builtin_unlock_claude".to_string(),
            name: "Claude / Anthropic 解锁".to_string(),
            kind: ProbeKind::UnlockRegex,
            target_url: "https://claude.ai/".to_string(),
            method: "GET".to_string(),
            expected_status: Some(200),
            body_regex: None,
            payload_bytes: None,
            timeout_ms: 8000,
            builtin: true,
        },
        ProbeDefinition {
            id: "builtin_unlock_chatgpt".to_string(),
            name: "ChatGPT / OpenAI 解锁".to_string(),
            kind: ProbeKind::UnlockRegex,
            target_url: "https://chatgpt.com/".to_string(),
            method: "HEAD".to_string(),
            expected_status: Some(200),
            body_regex: Some(String::new()),
            payload_bytes: None,
            timeout_ms: 8000,
            builtin: true,
        },
        ProbeDefinition {
            id: "builtin_unlock_gemini".to_string(),
            name: "Gemini / Google AI 解锁".to_string(),
            kind: ProbeKind::UnlockRegex,
            target_url: "https://gemini.google.com/".to_string(),
            method: "HEAD".to_string(),
            expected_status: Some(200),
            body_regex: None,
            payload_bytes: None,
            timeout_ms: 8000,
            builtin: true,
        },
    ];
    for row in &legacy_rows {
        storage.upsert_probe_definition(row).unwrap();
    }

    storage.seed_builtin_probes().unwrap();

    for id in [
        "builtin_unlock_claude",
        "builtin_unlock_chatgpt",
        "builtin_unlock_gemini",
    ] {
        let migrated = storage.get_probe_definition(id).unwrap().unwrap();
        let expected = defaults.get(id).expect("default builtin exists");
        assert_eq!(migrated.expected_status, None, "{id} expected_status must be NULL");
        assert_eq!(migrated.target_url, expected.target_url, "{id} target_url must sync");
        assert_eq!(migrated.method, expected.method, "{id} method must sync");
    }

    // User customizations (non-empty body_regex OR builtin=false) must NOT be overwritten.
    let custom_regex_claude = ProbeDefinition {
        id: "builtin_unlock_claude".to_string(),
        name: "Custom Claude Regex".to_string(),
        kind: ProbeKind::UnlockRegex,
        target_url: "https://example.invalid/custom-claude".to_string(),
        method: "GET".to_string(),
        expected_status: Some(200),
        body_regex: Some("ok_marker".to_string()),
        payload_bytes: None,
        timeout_ms: 7000,
        builtin: true,
    };
    let custom_non_builtin_chatgpt = ProbeDefinition {
        id: "builtin_unlock_chatgpt".to_string(),
        name: "User Override ChatGPT".to_string(),
        kind: ProbeKind::UnlockRegex,
        target_url: "https://example.invalid/custom-chatgpt".to_string(),
        method: "POST".to_string(),
        expected_status: Some(204),
        body_regex: None,
        payload_bytes: None,
        timeout_ms: 6000,
        builtin: false,
    };
    storage.upsert_probe_definition(&custom_regex_claude).unwrap();
    storage
        .upsert_probe_definition(&custom_non_builtin_chatgpt)
        .unwrap();

    assert_eq!(storage.seed_builtin_probes().unwrap(), 0);
    assert_eq!(
        storage.get_probe_definition("builtin_unlock_claude").unwrap(),
        Some(custom_regex_claude)
    );
    assert_eq!(
        storage.get_probe_definition("builtin_unlock_chatgpt").unwrap(),
        Some(custom_non_builtin_chatgpt)
    );

    // `builtin_unlock_windsurf` MUST default to the semantic Codeium API POST definition
    // (`expected_status: None`, `timeout_ms: 9000`) and losslessly upgrade legacy official
    // `https://windsurf.com` / `https://codeium.com` rows while preserving user-customized
    // `body_regex` or custom URLs (and user edits to latency/upload/download).
    let ws = storage
        .get_probe_definition("builtin_unlock_windsurf")
        .unwrap()
        .expect("windsurf builtin exists");
    assert_eq!(ws.expected_status, None);
    assert_eq!(ws.method, "POST");
    assert_eq!(
        ws.target_url,
        "https://server.codeium.com/exa.api_server_pb.ApiServerService/GetChatMessage"
    );
    assert_eq!(ws.timeout_ms, 9000);

    let stale_ws = ProbeDefinition {
        id: "builtin_unlock_windsurf".to_string(),
        name: "Windsurf / Codeium Reachability".to_string(),
        kind: ProbeKind::UnlockRegex,
        target_url: "https://windsurf.com".to_string(),
        method: "GET".to_string(),
        expected_status: Some(200),
        body_regex: None,
        payload_bytes: None,
        timeout_ms: 8000,
        builtin: true,
    };
    storage.upsert_probe_definition(&stale_ws).unwrap();
    storage.seed_builtin_probes().unwrap();
    let realigned_ws = storage
        .get_probe_definition("builtin_unlock_windsurf")
        .unwrap()
        .unwrap();
    assert_eq!(realigned_ws.expected_status, None);
    assert_eq!(
        realigned_ws.target_url,
        "https://server.codeium.com/exa.api_server_pb.ApiServerService/GetChatMessage"
    );
    assert_eq!(realigned_ws.method, "POST");
    assert_eq!(realigned_ws.timeout_ms, 9000);

    // User-customized Windsurf regex or custom URL MUST NOT be overwritten by reseeding.
    let custom_ws_regex = ProbeDefinition {
        id: "builtin_unlock_windsurf".to_string(),
        name: "Custom Windsurf Regex".to_string(),
        kind: ProbeKind::UnlockRegex,
        target_url: "https://windsurf.com".to_string(),
        method: "GET".to_string(),
        expected_status: Some(200),
        body_regex: Some("custom_ws_marker".to_string()),
        payload_bytes: None,
        timeout_ms: 8000,
        builtin: true,
    };
    storage.upsert_probe_definition(&custom_ws_regex).unwrap();
    storage.seed_builtin_probes().unwrap();
    assert_eq!(
        storage.get_probe_definition("builtin_unlock_windsurf").unwrap(),
        Some(custom_ws_regex)
    );

    let custom_ws_url = ProbeDefinition {
        id: "builtin_unlock_windsurf".to_string(),
        name: "Custom Windsurf Endpoint".to_string(),
        kind: ProbeKind::UnlockRegex,
        target_url: "https://my-wsf-check.example.invalid/ping".to_string(),
        method: "GET".to_string(),
        expected_status: Some(200),
        body_regex: None,
        payload_bytes: None,
        timeout_ms: 7000,
        builtin: true,
    };
    storage.upsert_probe_definition(&custom_ws_url).unwrap();
    storage.seed_builtin_probes().unwrap();
    assert_eq!(
        storage.get_probe_definition("builtin_unlock_windsurf").unwrap(),
        Some(custom_ws_url)
    );

    // User-edited built-in latency/upload/download endpoints MUST survive restart seeding!
    let custom_lat = ProbeDefinition {
        id: "builtin_latency".to_string(),
        name: "Self-hosted 204".to_string(),
        kind: ProbeKind::Latency,
        target_url: "https://my-204.example.invalid/generate_204".to_string(),
        method: "HEAD".to_string(),
        expected_status: Some(200),
        body_regex: None,
        payload_bytes: None,
        timeout_ms: 3500,
        builtin: true,
    };
    let custom_up = ProbeDefinition {
        id: "builtin_upload".to_string(),
        name: "Custom Upload".to_string(),
        kind: ProbeKind::Upload,
        target_url: "https://my-speed.example.invalid/up".to_string(),
        method: "PUT".to_string(),
        expected_status: Some(201),
        body_regex: None,
        payload_bytes: Some(256 * 1024),
        timeout_ms: 10000,
        builtin: true,
    };
    let custom_claude_proxy = ProbeDefinition {
        id: "builtin_unlock_claude".to_string(),
        name: "Custom Claude Proxy".to_string(),
        kind: ProbeKind::UnlockRegex,
        target_url: "https://my-claude-mirror.example.invalid/check".to_string(),
        method: "GET".to_string(),
        expected_status: Some(204),
        body_regex: None,
        payload_bytes: None,
        timeout_ms: 7000,
        builtin: true,
    };
    storage.upsert_probe_definition(&custom_lat).unwrap();
    storage.upsert_probe_definition(&custom_up).unwrap();
    storage.upsert_probe_definition(&custom_claude_proxy).unwrap();
    assert_eq!(storage.seed_builtin_probes().unwrap(), 0);
    assert_eq!(
        storage.get_probe_definition("builtin_latency").unwrap(),
        Some(custom_lat)
    );
    assert_eq!(
        storage.get_probe_definition("builtin_upload").unwrap(),
        Some(custom_up)
    );
    assert_eq!(
        storage.get_probe_definition("builtin_unlock_claude").unwrap(),
        Some(custom_claude_proxy)
    );
}

#[test]
fn query_nodes_and_cold_read_probe_snapshot_agree_under_desc_multi_probe_rows() {
    let mut storage = Storage::open_in_memory().unwrap();
    storage.seed_builtin_probes().unwrap();
    storage
        .upsert_subscription(&sample_sub("sub-s22", "Stage22 Sub"))
        .unwrap();
    let node = sample_node("n-s22", "sub-s22", "JP", 1.0, "anytls", true, &["ai"]);
    storage.upsert_node(&node).unwrap();

    let mut google_map_old = HashMap::new();
    google_map_old.insert("gemini".to_string(), true);
    google_map_old.insert("gemini_aistudio".to_string(), true);

    let mut google_map_new = HashMap::new();
    google_map_new.insert("gemini".to_string(), true);
    google_map_new.insert("gemini_aistudio".to_string(), true);

    let mut gemini_dedicated = HashMap::new();
    gemini_dedicated.insert("gemini".to_string(), false);

    let mut ws_map = HashMap::new();
    ws_map.insert("windsurf".to_string(), true);

    storage
        .insert_probe_results_batch(&[
            // Earlier stale negative google_clean & keepalive
            ProbeResultRecord {
                node_id: "n-s22".into(),
                probe_id: "builtin_google_cn".into(),
                tested_at: "2026-11-26T10:00:00Z".into(),
                ok: false,
                google_clean: Some(false),
                cf_loc: Some("CN".into()),
                yt_gl: Some("HK".into()),
                unlocked_map: google_map_old,
                ..Default::default()
            },
            ProbeResultRecord {
                node_id: "n-s22".into(),
                probe_id: "builtin_keepalive_60s".into(),
                tested_at: "2026-11-26T10:01:00Z".into(),
                ok: false,
                keepalive_60s_ok: Some(false),
                ..Default::default()
            },
            // Current run: L0 latency first, then L1 gemini (blocked), google_cn (clean), windsurf (1423ms), L2 keepalive (ok)
            ProbeResultRecord {
                node_id: "n-s22".into(),
                probe_id: "builtin_latency".into(),
                tested_at: "2026-11-27T12:00:01Z".into(),
                ok: true,
                latency_ms: Some(41.2),
                jitter_ms: Some(1.5),
                loss_pct: Some(0.0),
                ..Default::default()
            },
            ProbeResultRecord {
                node_id: "n-s22".into(),
                probe_id: "builtin_unlock_gemini".into(),
                tested_at: "2026-11-27T12:00:02Z".into(),
                ok: false,
                latency_ms: Some(810.0),
                unlocked_map: gemini_dedicated,
                ..Default::default()
            },
            ProbeResultRecord {
                node_id: "n-s22".into(),
                probe_id: "builtin_google_cn".into(),
                tested_at: "2026-11-27T12:00:03Z".into(),
                ok: true,
                latency_ms: Some(530.0),
                cf_loc: Some("JP".into()),
                yt_gl: Some("JP".into()),
                google_clean: Some(true),
                unlocked_map: google_map_new,
                ..Default::default()
            },
            ProbeResultRecord {
                node_id: "n-s22".into(),
                probe_id: "builtin_unlock_windsurf".into(),
                tested_at: "2026-11-27T12:00:04Z".into(),
                ok: true,
                latency_ms: Some(1423.0),
                unlocked_map: ws_map,
                ..Default::default()
            },
            ProbeResultRecord {
                node_id: "n-s22".into(),
                probe_id: "builtin_keepalive_60s".into(),
                tested_at: "2026-11-27T12:00:05Z".into(),
                ok: true,
                latency_ms: Some(1800.0),
                keepalive_60s_ok: Some(true),
                ..Default::default()
            },
        ])
        .unwrap();

    let snap = storage
        .get_probe_snapshot("n-s22", None)
        .unwrap()
        .expect("cold snapshot");
    let batch = storage
        .get_probe_snapshots_batch(&["n-s22".to_string()], None)
        .unwrap();
    assert_eq!(batch.get("n-s22"), Some(&snap));

    // Top-level latency MUST stay 41.2ms (never 1423ms Windsurf or 1800ms Keepalive!)
    assert!(snap.ok);
    assert_eq!(snap.latency_ms, Some(41.2));
    assert_eq!(snap.google_clean, Some(true));
    assert_eq!(snap.keepalive_60s_ok, Some(true));
    assert_eq!(snap.unlocked_sites.get("gemini"), Some(&false));
    assert_eq!(snap.unlocked_sites.get("gemini_aistudio"), Some(&true));
    assert_eq!(snap.unlocked_sites.get("windsurf"), Some(&true));

    // query_nodes SQL filters MUST match snapshot truth 100%
    let clean_ka_ws = storage
        .query_nodes(&NodeFilter {
            google_clean_only: true,
            keepalive_60s_ok_only: true,
            unlocked_site: Some("windsurf".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(clean_ka_ws.len(), 1);
    assert_eq!(clean_ka_ws[0].id, "n-s22");

    let gemini_unlocked = storage
        .query_nodes(&NodeFilter {
            unlocked_site: Some("gemini".into()),
            ..Default::default()
        })
        .unwrap();
    assert!(
        gemini_unlocked.is_empty(),
        "builtin_unlock_gemini=false must not be overridden by newer builtin_google_cn"
    );
}

#[test]
fn migrates_v1_multi_groups_table_adding_independent_routing_column() {
    let dir = std::env::temp_dir().join(format!("catcloud-db-mig-v2-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("legacy-v1.sqlite");

    // Build a legacy v1 SQLite database whose `multi_groups` table lacks `independent_routing`.
    {
        let conn = Connection::open(&db_path).expect("create legacy v1 sqlite");
        conn.execute_batch(
            "
            CREATE TABLE multi_groups (
                id TEXT PRIMARY KEY NOT NULL,
                name TEXT NOT NULL,
                mode TEXT NOT NULL,
                match_rules_json TEXT NOT NULL DEFAULT '[]',
                member_node_ids_json TEXT NOT NULL DEFAULT '[]',
                dynamic_filter_json TEXT,
                primary_probe_id TEXT,
                hard_gates_json TEXT NOT NULL DEFAULT '[]',
                trigger_rules_json TEXT NOT NULL DEFAULT '[]',
                formula_expr TEXT NOT NULL,
                fallback_policy TEXT NOT NULL,
                fallback_pool_id TEXT,
                escalated_since TEXT,
                recover_probe_interval_sec INTEGER NOT NULL DEFAULT 120,
                switch_mode TEXT NOT NULL,
                cooldown_sec INTEGER NOT NULL DEFAULT 60,
                hysteresis_pct REAL NOT NULL DEFAULT 20.0,
                active_node_id TEXT,
                state TEXT NOT NULL DEFAULT 'idle'
            );
            INSERT INTO multi_groups (
                id, name, mode, match_rules_json, member_node_ids_json,
                formula_expr, fallback_policy, switch_mode, state
            ) VALUES (
                'grp-legacy', 'Legacy AI', 'sticky_best', '[\"@ai_domains\"]', '[]',
                'up_mbps', 'degrade_best_warn', 'force_close_old', 'healthy'
            );
            PRAGMA user_version = 1;
            ",
        )
        .expect("seed legacy v1 schema");
    }

    // Opening via `Storage::open` must idempotently migrate v1 -> v2 without losing rows
    // and default existing rows to `independent_routing = false`.
    {
        let storage = Storage::open(&db_path).expect("open & migrate v1 db");
        assert_eq!(storage.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        let mut migrated = storage
            .get_multi_group("grp-legacy")
            .unwrap()
            .expect("legacy row preserved");
        assert_eq!(migrated.name, "Legacy AI");
        assert!(!migrated.independent_routing);

        migrated.independent_routing = true;
        storage.upsert_multi_group(&migrated).unwrap();
        assert!(
            storage
                .get_multi_group("grp-legacy")
                .unwrap()
                .unwrap()
                .independent_routing
        );
    }

    // Re-opening migrated database must remain idempotent and retain `independent_routing = true`.
    {
        let storage = Storage::open(&db_path).expect("reopen migrated v2 db");
        assert_eq!(storage.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        let groups = storage.list_multi_groups().unwrap();
        assert_eq!(groups.len(), 1);
        assert!(groups[0].independent_routing);
    }

    let _ = std::fs::remove_dir_all(&dir);
}

fn sample_vless_node(
    id: &str,
    sub_id: &str,
    name: &str,
    server: &str,
    port: u16,
    uuid: &str,
    ws_path: &str,
) -> ProxyNode {
    ProxyNode {
        id: id.to_string(),
        sub_id: sub_id.to_string(),
        name: name.to_string(),
        protocol: "vless".to_string(),
        server: server.to_string(),
        port,
        raw_config: serde_json::json!({
            "name": name,
            "type": "vless",
            "server": server,
            "port": port,
            "uuid": uuid,
            "tls": true,
            "network": "ws",
            "ws-opts": { "path": ws_path }
        }),
        region_code: "JP".to_string(),
        multiplier: 1.0,
        is_443_native: port == 443,
        entry_is_cn: None,
        entry_direct_verified: false,
        preaccel_eligible: true,
        preaccel_override: None,
        affinity_relay_ids: Vec::new(),
        chain_dialer: None,
        tags: vec!["ai".to_string()],
        enabled: true,
    }
}

#[test]
fn rename_subscription_updates_name_only_without_touching_nodes_or_probes() {
    let mut storage = Storage::open_in_memory().unwrap();
    storage.seed_builtin_probes().unwrap();
    storage
        .upsert_subscription(&sample_sub("sub-ren", "Old Name"))
        .unwrap();
    let node = sample_vless_node(
        "n-ren-1",
        "sub-ren",
        "JP Node",
        "203.0.113.10",
        443,
        "00000000-0000-4000-8000-000000000001",
        "/ws",
    );
    storage.upsert_node(&node).unwrap();
    storage
        .insert_probe_result(&ProbeResultRecord {
            node_id: "n-ren-1".into(),
            probe_id: "builtin_latency".into(),
            tested_at: "2026-11-24T01:00:00Z".into(),
            ok: true,
            latency_ms: Some(42.0),
            ..Default::default()
        })
        .unwrap();

    assert!(storage.rename_subscription("sub-ren", "   ").is_err());
    assert!(storage.rename_subscription("sub-missing", "Valid").is_err());

    let renamed = storage
        .rename_subscription("sub-ren", "  Renamed Feed  ")
        .unwrap();
    assert_eq!(renamed.name, "Renamed Feed");
    assert_eq!(renamed.id, "sub-ren");
    assert_eq!(storage.get_node("n-ren-1").unwrap().unwrap().sub_id, "sub-ren");
    assert_eq!(
        storage.latest_probe_results_for_node("n-ren-1").unwrap().len(),
        1
    );
}

#[test]
fn update_subscription_nodes_with_mode_replace_latest_and_merge_dedup_preserve_probes_and_groups() {
    let mut storage = Storage::open_in_memory().unwrap();
    storage.seed_builtin_probes().unwrap();
    storage
        .upsert_subscription(&sample_sub("sub-main", "Main Feed"))
        .unwrap();

    // Seed two nodes (plus a duplicate-fingerprint legacy node to exercise remap).
    let n_keep = sample_vless_node(
        "old-keep",
        "sub-main",
        "JP Primary",
        "203.0.113.11",
        443,
        "00000000-0000-4000-8000-000000000011",
        "/p1",
    );
    let n_dup = sample_vless_node(
        "old-dup",
        "sub-main",
        "JP Primary Duplicate",
        "203.0.113.11",
        443,
        "00000000-0000-4000-8000-000000000011",
        "/p1",
    );
    let n_gone = sample_vless_node(
        "old-gone",
        "sub-main",
        "SG Vanished",
        "203.0.113.12",
        443,
        "00000000-0000-4000-8000-000000000012",
        "/p2",
    );
    storage
        .upsert_nodes_batch(&[n_keep.clone(), n_dup.clone(), n_gone.clone()])
        .unwrap();

    storage
        .insert_probe_results_batch(&[
            ProbeResultRecord {
                node_id: "old-keep".into(),
                probe_id: "builtin_latency".into(),
                tested_at: "2026-11-24T03:00:00Z".into(),
                ok: true,
                latency_ms: Some(28.0),
                ..Default::default()
            },
            ProbeResultRecord {
                node_id: "old-dup".into(),
                probe_id: "builtin_latency".into(),
                tested_at: "2026-11-24T01:00:00Z".into(),
                ok: true,
                latency_ms: Some(50.0),
                ..Default::default()
            },
        ])
        .unwrap();

    let grp = MultiGroup {
        id: "grp-upd".into(),
        name: "Update Group".into(),
        member_node_ids: vec![
            "old-dup".into(),
            "old-keep".into(),
            "old-gone".into(),
        ],
        active_node_id: Some("old-dup".into()),
        ..Default::default()
    };
    storage.upsert_multi_group(&grp).unwrap();

    // Empty incoming list must fail and leave DB untouched.
    assert!(
        storage
            .update_subscription_nodes_with_mode(
                "sub-main",
                &[],
                SubscriptionUpdateMode::ReplaceLatest
            )
            .is_err()
    );
    assert_eq!(storage.list_nodes().unwrap().len(), 3);

    // ReplaceLatest: incoming has different IDs, one matches fingerprint of old-keep/old-dup,
    // one is brand new (same IP/port but different UUID -> must NOT collide).
    let incoming_replace = vec![
        sample_vless_node(
            "fresh-id-1",
            "cap-temp",
            "JP Primary Renamed",
            "203.0.113.11",
            443,
            "00000000-0000-4000-8000-000000000011",
            "/p1",
        ),
        sample_vless_node(
            "fresh-id-2",
            "cap-temp",
            "JP Second Account",
            "203.0.113.11",
            443,
            "00000000-0000-4000-8000-000000000099",
            "/p1",
        ),
    ];

    let rep = storage
        .update_subscription_nodes_with_mode(
            "sub-main",
            &incoming_replace,
            SubscriptionUpdateMode::ReplaceLatest,
        )
        .unwrap();
    assert_eq!(rep.sub_id, "sub-main");
    assert_eq!(rep.kept_count, 1);
    assert_eq!(rep.added_count, 1);
    assert_eq!(rep.replaced_count, 2);
    assert_eq!(rep.total_count, 2);
    // Deterministic ORDER BY id ASC puts "old-dup" before "old-keep", so "old-dup" is reused
    // and "old-keep" remaps to "old-dup".
    let kept_id = rep
        .id_remap
        .values()
        .next()
        .cloned()
        .expect("duplicate vanished node must be remapped");
    assert!(storage.get_node("old-gone").unwrap().is_none());
    let kept_node = storage.get_node(&kept_id).unwrap().expect("kept node exists");
    assert_eq!(kept_node.name, "JP Primary Renamed");
    assert_eq!(kept_node.sub_id, "sub-main");

    // Newer probe from vanished duplicate (`old-keep`, 28ms at 03:00) must migrate onto `old-dup`.
    let latest_probes = storage.latest_probe_results_for_node(&kept_id).unwrap();
    assert_eq!(latest_probes.len(), 1);
    assert_eq!(latest_probes[0].latency_ms, Some(28.0));

    // Multi-group must have deduplicated kept_id, removed old-gone, and valid active_node_id.
    let updated_grp = storage.get_multi_group("grp-upd").unwrap().unwrap();
    assert_eq!(updated_grp.member_node_ids, vec![kept_id.clone()]);
    assert_eq!(updated_grp.active_node_id, Some(kept_id.clone()));

    // MergeDedup: keeps all existing nodes, updates matching fingerprint in place preserving ID
    // & probe history, and inserts only unseen fingerprints.
    let incoming_merge = vec![
        sample_vless_node(
            "brand-new-id-matching-fp",
            "other-sub",
            "JP Primary V3",
            "203.0.113.11",
            443,
            "00000000-0000-4000-8000-000000000011",
            "/p1",
        ),
        sample_vless_node(
            "fresh-id-3",
            "other-sub",
            "US New Node",
            "198.51.100.33",
            443,
            "00000000-0000-4000-8000-000000000033",
            "/us",
        ),
    ];
    let merged = storage
        .update_subscription_nodes_with_mode(
            "sub-main",
            &incoming_merge,
            SubscriptionUpdateMode::MergeDedup,
        )
        .unwrap();
    assert_eq!(merged.kept_count, 1);
    assert_eq!(merged.replaced_count, 1);
    assert_eq!(merged.added_count, 1);
    assert_eq!(merged.total_count, 3);
    assert_eq!(
        storage.get_node(&kept_id).unwrap().unwrap().name,
        "JP Primary V3"
    );
    assert_eq!(
        storage
            .latest_probe_results_for_node(&kept_id)
            .unwrap()[0]
            .latency_ms,
        Some(28.0)
    );
    assert!(storage.get_node("fresh-id-3").unwrap().is_some());
}

#[test]
fn merge_subscriptions_preserves_non_dup_ids_migrates_newer_probes_and_rewrites_groups_and_dynamic_filter() {
    let mut storage = Storage::open_in_memory().unwrap();
    storage.seed_builtin_probes().unwrap();
    storage
        .upsert_subscription(&sample_sub("sub-src", "Source Feed"))
        .unwrap();
    storage
        .upsert_subscription(&sample_sub("sub-tgt", "Target Feed"))
        .unwrap();
    storage
        .upsert_subscription(&sample_sub("sub-other", "Other Feed"))
        .unwrap();

    // Target has T_keep (203.0.113.20:443 uuid-1) and T_stay (203.0.113.21:443 uuid-2).
    let t_keep = sample_vless_node(
        "t-keep",
        "sub-tgt",
        "JP Target Shared",
        "203.0.113.20",
        443,
        "00000000-0000-4000-8000-000000000001",
        "/ws",
    );
    let t_stay = sample_vless_node(
        "t-stay",
        "sub-tgt",
        "JP Target Only",
        "203.0.113.21",
        443,
        "00000000-0000-4000-8000-000000000002",
        "/ws",
    );
    // Source has S_dup (same physical fingerprint as T_keep), S_move (unique), and
    // S_same_ip_diff_acct (same IP/port as T_keep but different UUID -> must NOT deduplicate!).
    let s_dup = sample_vless_node(
        "s-dup",
        "sub-src",
        "JP Source Shared Renamed",
        "203.0.113.20",
        443,
        "00000000-0000-4000-8000-000000000001",
        "/ws",
    );
    let s_move = sample_vless_node(
        "s-move",
        "sub-src",
        "SG Source Unique",
        "198.51.100.40",
        443,
        "00000000-0000-4000-8000-000000000003",
        "/sg",
    );
    let s_diff_acct = sample_vless_node(
        "s-diff-acct",
        "sub-src",
        "JP Shared IP Other Account",
        "203.0.113.20",
        443,
        "00000000-0000-4000-8000-000000000004",
        "/ws",
    );

    storage
        .upsert_nodes_batch(&[t_keep, t_stay, s_dup, s_move, s_diff_acct])
        .unwrap();

    // Probes:
    // - `builtin_latency`: S_dup (03:00, 18ms) is NEWER than T_keep (01:00, 65ms) -> T_keep gets 18ms.
    // - `builtin_google_cn`: T_keep (04:00, clean=true) is NEWER than S_dup (02:00, clean=false) -> T_keep keeps true.
    // - `builtin_upload`: only S_dup has it (02:30, 55 Mbps) -> T_keep inherits it.
    // - `s-move` probe must remain intact after sub_id update + source subscription deletion.
    storage
        .insert_probe_results_batch(&[
            ProbeResultRecord {
                node_id: "t-keep".into(),
                probe_id: "builtin_latency".into(),
                tested_at: "2026-11-24T01:00:00Z".into(),
                ok: true,
                latency_ms: Some(65.0),
                ..Default::default()
            },
            ProbeResultRecord {
                node_id: "s-dup".into(),
                probe_id: "builtin_latency".into(),
                tested_at: "2026-11-24T03:00:00Z".into(),
                ok: true,
                latency_ms: Some(18.0),
                ..Default::default()
            },
            ProbeResultRecord {
                node_id: "t-keep".into(),
                probe_id: "builtin_google_cn".into(),
                tested_at: "2026-11-24T04:00:00Z".into(),
                ok: true,
                google_clean: Some(true),
                ..Default::default()
            },
            ProbeResultRecord {
                node_id: "s-dup".into(),
                probe_id: "builtin_google_cn".into(),
                tested_at: "2026-11-24T02:00:00Z".into(),
                ok: false,
                google_clean: Some(false),
                ..Default::default()
            },
            ProbeResultRecord {
                node_id: "s-dup".into(),
                probe_id: "builtin_upload".into(),
                tested_at: "2026-11-24T02:30:00Z".into(),
                ok: true,
                up_mbps: Some(55.0),
                ..Default::default()
            },
            ProbeResultRecord {
                node_id: "s-move".into(),
                probe_id: "builtin_latency".into(),
                tested_at: "2026-11-24T01:30:00Z".into(),
                ok: true,
                latency_ms: Some(25.0),
                ..Default::default()
            },
        ])
        .unwrap();

    let grp = MultiGroup {
        id: "grp-merge".into(),
        name: "AI Pool".into(),
        member_node_ids: vec![
            "s-dup".into(),
            "t-keep".into(),
            "s-move".into(),
        ],
        active_node_id: Some("s-dup".into()),
        dynamic_filter: Some(DynamicFilterSpec {
            sub_ids: vec![
                "sub-src".into(),
                "sub-tgt".into(),
                "sub-other".into(),
            ],
            ..Default::default()
        }),
        ..Default::default()
    };
    storage.upsert_multi_group(&grp).unwrap();

    // Guard: merging into self or missing IDs must fail cleanly.
    assert!(
        storage
            .merge_subscriptions("sub-src", "sub-src", None, true, false)
            .is_err()
    );
    assert!(
        storage
            .merge_subscriptions("sub-missing", "sub-tgt", None, true, false)
            .is_err()
    );

    let res = storage
        .merge_subscriptions(
            "sub-src",
            "sub-tgt",
            Some("Unified Migrated Pool"),
            true,
            true,
        )
        .unwrap();

    assert_eq!(res.source_sub_id, "sub-src");
    assert_eq!(res.target_sub_id, "sub-tgt");
    assert_eq!(res.moved_count, 2); // s-move + s-diff-acct
    assert_eq!(res.deduplicated_count, 1); // s-dup -> t-keep
    assert_eq!(res.total_count, 4);
    assert_eq!(res.id_remap.get("s-dup").map(String::as_str), Some("t-keep"));

    // Source subscription deleted; target renamed & converted to `migrated`.
    assert!(storage.get_subscription("sub-src").unwrap().is_none());
    let tgt_sub = storage.get_subscription("sub-tgt").unwrap().unwrap();
    assert_eq!(tgt_sub.name, "Unified Migrated Pool");
    assert_eq!(tgt_sub.kind, SubscriptionKind::Migrated);

    // Non-duplicate source nodes survived in place with original IDs and probe history.
    let moved = storage.get_node("s-move").unwrap().expect("s-move must survive");
    assert_eq!(moved.sub_id, "sub-tgt");
    assert_eq!(
        storage
            .latest_probe_results_for_node("s-move")
            .unwrap()[0]
            .latency_ms,
        Some(25.0)
    );
    let diff_acct = storage
        .get_node("s-diff-acct")
        .unwrap()
        .expect("distinct account on same IP/port must not be deduplicated");
    assert_eq!(diff_acct.sub_id, "sub-tgt");
    assert!(storage.get_node("s-dup").unwrap().is_none());

    // T_keep received newer latency (18ms), missing upload (55Mbps), and kept newer google_clean (true).
    let snap = storage.get_probe_snapshot("t-keep", None).unwrap().unwrap();
    assert_eq!(snap.probe_ping("builtin_latency"), Some(18.0));
    assert_eq!(snap.probe_up("builtin_upload"), Some(55.0));
    assert_eq!(snap.google_clean, Some(true));

    // Multi-group members deduplicated, active_node_id remapped, dynamic_filter.sub_ids rewritten.
    let updated_grp = storage.get_multi_group("grp-merge").unwrap().unwrap();
    assert_eq!(
        updated_grp.member_node_ids,
        vec!["t-keep".to_string(), "s-move".to_string()]
    );
    assert_eq!(updated_grp.active_node_id.as_deref(), Some("t-keep"));
    assert_eq!(
        updated_grp.dynamic_filter.unwrap().sub_ids,
        vec!["sub-tgt".to_string(), "sub-other".to_string()]
    );
}

#[test]
fn migrates_v2_preaccel_relays_to_v3_and_preserves_speed_metrics_across_probe_updates() {
    let dir = std::env::temp_dir().join(format!("catcloud-db-mig-v3-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("legacy-v2.sqlite");

    // Build a legacy v2 SQLite database whose `preaccel_relays` table lacks
    // `last_up_mbps` and `last_down_mbps`.
    {
        let conn = Connection::open(&db_path).expect("create legacy v2 sqlite");
        conn.execute_batch(
            "
            CREATE TABLE preaccel_relays (
                id TEXT PRIMARY KEY NOT NULL,
                name TEXT NOT NULL,
                provider TEXT NOT NULL DEFAULT '',
                region TEXT NOT NULL DEFAULT '',
                server TEXT NOT NULL,
                port INTEGER NOT NULL DEFAULT 443,
                protocol TEXT NOT NULL,
                password TEXT NOT NULL DEFAULT '',
                sni TEXT,
                skip_cert_verify INTEGER NOT NULL DEFAULT 1,
                priority INTEGER NOT NULL DEFAULT 100,
                expires_at TEXT,
                enabled INTEGER NOT NULL DEFAULT 1,
                last_probe_ms REAL,
                last_mbps REAL
            );
            INSERT INTO preaccel_relays (
                id, name, provider, region, server, port, protocol,
                password, sni, skip_cert_verify, priority, enabled,
                last_probe_ms, last_mbps
            ) VALUES (
                'relay-v2-legacy', 'Legacy Relay 443', 'cloud-v2', 'CN-East',
                '203.0.113.10', 443, 'anytls', 'placeholder-pass', NULL, 1, 10, 1,
                22.5, 45.0
            );
            PRAGMA user_version = 2;
            ",
        )
        .expect("seed legacy v2 schema");
    }

    // First open: migrates v2 -> v3 idempotently without losing legacy rows.
    {
        let storage = Storage::open(&db_path).expect("open & migrate v2 db");
        assert_eq!(storage.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        let relay = storage
            .get_preaccel_relay("relay-v2-legacy")
            .unwrap()
            .expect("legacy relay preserved");
        assert_eq!(relay.last_probe_ms, Some(22.5));
        assert_eq!(relay.last_mbps, Some(45.0));
        assert_eq!(relay.last_up_mbps, None);
        assert_eq!(relay.last_down_mbps, None);

        // Update speed metrics (updates latency, up, down, and mirrors up into last_mbps).
        assert!(
            storage
                .update_preaccel_speed_metrics(
                    "relay-v2-legacy",
                    Some(18.2),
                    Some(64.5),
                    Some(195.8),
                )
                .unwrap()
        );
        let after_speed = storage
            .get_preaccel_relay("relay-v2-legacy")
            .unwrap()
            .unwrap();
        assert_eq!(after_speed.last_probe_ms, Some(18.2));
        assert_eq!(after_speed.last_up_mbps, Some(64.5));
        assert_eq!(after_speed.last_down_mbps, Some(195.8));
        assert_eq!(after_speed.last_mbps, Some(64.5));

        // COALESCE semantics: passing None preserves previously recorded values.
        assert!(
            storage
                .update_preaccel_speed_metrics("relay-v2-legacy", Some(16.0), None, Some(210.0))
                .unwrap()
        );
        let after_partial = storage
            .get_preaccel_relay("relay-v2-legacy")
            .unwrap()
            .unwrap();
        assert_eq!(after_partial.last_probe_ms, Some(16.0));
        assert_eq!(after_partial.last_up_mbps, Some(64.5));
        assert_eq!(after_partial.last_down_mbps, Some(210.0));
        assert_eq!(after_partial.last_mbps, Some(64.5));

        // Legacy latency probe update MUST NOT wipe out `last_up_mbps` / `last_down_mbps`.
        assert!(
            storage
                .update_preaccel_probe_metrics("relay-v2-legacy", Some(14.0), None)
                .unwrap()
        );
        let after_probe = storage
            .get_preaccel_relay("relay-v2-legacy")
            .unwrap()
            .unwrap();
        assert_eq!(after_probe.last_probe_ms, Some(14.0));
        assert_eq!(after_probe.last_mbps, None);
        assert_eq!(after_probe.last_up_mbps, Some(64.5));
        assert_eq!(after_probe.last_down_mbps, Some(210.0));
    }

    // Re-opening must be idempotent and retain all v3 columns and values.
    {
        let storage = Storage::open(&db_path).expect("reopen migrated v3 db");
        assert_eq!(storage.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        let relays = storage.list_preaccel_relays(false).unwrap();
        assert_eq!(relays.len(), 1);
        assert_eq!(relays[0].last_up_mbps, Some(64.5));
        assert_eq!(relays[0].last_down_mbps, Some(210.0));
        assert!(!relays[0].supports_ipv6);
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn migrates_v3_preaccel_relays_to_v4_with_supports_ipv6_default_and_roundtrip() {
    let dir = std::env::temp_dir().join(format!("catcloud-db-mig-v4-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("legacy-v3.sqlite");

    // Seed a legacy v3 database lacking `preaccel_relays.supports_ipv6`.
    {
        let conn = Connection::open(&db_path).expect("create legacy v3 sqlite");
        conn.execute_batch(
            "
            CREATE TABLE preaccel_relays (
                id TEXT PRIMARY KEY NOT NULL,
                name TEXT NOT NULL,
                provider TEXT NOT NULL DEFAULT '',
                region TEXT NOT NULL DEFAULT '',
                server TEXT NOT NULL,
                port INTEGER NOT NULL DEFAULT 443,
                protocol TEXT NOT NULL,
                password TEXT NOT NULL DEFAULT '',
                sni TEXT,
                skip_cert_verify INTEGER NOT NULL DEFAULT 1,
                priority INTEGER NOT NULL DEFAULT 100,
                expires_at TEXT,
                enabled INTEGER NOT NULL DEFAULT 1,
                last_probe_ms REAL,
                last_mbps REAL,
                last_up_mbps REAL,
                last_down_mbps REAL
            );
            INSERT INTO preaccel_relays (
                id, name, provider, region, server, port, protocol,
                password, sni, skip_cert_verify, priority, enabled,
                last_probe_ms, last_mbps, last_up_mbps, last_down_mbps
            ) VALUES (
                'relay-v3-legacy', 'Legacy V3 Relay', 'cloud-v3', 'CN-South',
                '198.51.100.33', 443, 'anytls', 'placeholder-pass', NULL, 1, 10, 1,
                19.5, 95.0, 95.0, 190.0
            );
            PRAGMA user_version = 3;
            ",
        )
        .expect("seed legacy v3 schema");
    }

    // First open: migrates v3 -> latest schema idempotently with supports_ipv6 defaulting to false.
    {
        let storage = Storage::open(&db_path).expect("open & migrate v3 db");
        assert_eq!(storage.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        let mut relay = storage
            .get_preaccel_relay("relay-v3-legacy")
            .unwrap()
            .expect("legacy v3 relay preserved");
        assert!(!relay.supports_ipv6);
        assert_eq!(relay.last_up_mbps, Some(95.0));

        // Flip supports_ipv6 = true and verify roundtrip via get & list.
        relay.supports_ipv6 = true;
        storage.upsert_preaccel_relay(&relay).unwrap();
        let updated = storage
            .get_preaccel_relay("relay-v3-legacy")
            .unwrap()
            .unwrap();
        assert!(updated.supports_ipv6);
    }

    // Re-opening migrated database is idempotent and preserves supports_ipv6 == true.
    {
        let storage = Storage::open(&db_path).expect("reopen migrated v4 db");
        assert_eq!(storage.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        let relays = storage.list_preaccel_relays(true).unwrap();
        assert_eq!(relays.len(), 1);
        assert!(relays[0].supports_ipv6);
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn backup_db_snapshot_and_apply_atomic_commits_rolls_back_and_preserves_probe_results() {
    let mut storage = Storage::open_in_memory().unwrap();
    storage.seed_builtin_probes().unwrap();
    storage
        .upsert_subscription(&sample_sub("sub-bak", "Backup Sub"))
        .unwrap();
    storage
        .upsert_node(&sample_node("n-bak", "sub-bak", "JP", 1.0, "anytls", true, &[]))
        .unwrap();
    storage
        .insert_probe_result(&ProbeResultRecord {
            node_id: "n-bak".into(),
            probe_id: "builtin_latency".into(),
            tested_at: "2026-11-27T10:00:00Z".into(),
            ok: true,
            latency_ms: Some(36.0),
            ..Default::default()
        })
        .unwrap();

    let orig_group = MultiGroup {
        id: "grp-orig".into(),
        name: "Original Group".into(),
        member_node_ids: vec!["n-bak".into()],
        ..Default::default()
    };
    let orig_relay = PreAccelRelay {
        id: "relay-orig".into(),
        name: "Original Relay".into(),
        server: "203.0.113.10".into(),
        port: 443,
        protocol: "anytls".into(),
        password: "pw-orig".into(),
        enabled: true,
        ..Default::default()
    };
    storage.upsert_multi_group(&orig_group).unwrap();
    storage.upsert_preaccel_relay(&orig_relay).unwrap();

    let snap_before = storage.capture_backup_db_snapshot().unwrap();
    assert_eq!(snap_before.groups.len(), 1);
    assert_eq!(snap_before.relays.len(), 1);
    assert!(snap_before.probes.len() >= 9);

    // 1. Mid-batch error (empty relay ID) MUST roll back all writes including the new group.
    let new_group = MultiGroup {
        id: "grp-new".into(),
        name: "New Group".into(),
        ..Default::default()
    };
    let bad_relay = PreAccelRelay {
        id: "   ".into(),
        name: "Broken Relay".into(),
        ..Default::default()
    };
    assert!(
        storage
            .apply_backup_entities_atomic(&[new_group.clone()], &[bad_relay], &[], false)
            .is_err()
    );
    assert_eq!(storage.capture_backup_db_snapshot().unwrap(), snap_before);

    // 2. Valid atomic restore adds new group/relay/probe and heals stale built-in Windsurf.
    let new_relay = PreAccelRelay {
        id: "relay-new".into(),
        name: "New Relay".into(),
        server: "198.51.100.20".into(),
        port: 443,
        protocol: "anytls".into(),
        password: "pw-new".into(),
        enabled: true,
        ..Default::default()
    };
    let stale_ws = ProbeDefinition {
        id: "builtin_unlock_windsurf".into(),
        name: "Windsurf".into(),
        kind: ProbeKind::UnlockRegex,
        target_url: "https://windsurf.com".into(),
        method: "GET".into(),
        expected_status: Some(200),
        body_regex: None,
        payload_bytes: None,
        timeout_ms: 8000,
        builtin: true,
    };
    let extra_probe = ProbeDefinition {
        id: "custom_backup_probe".into(),
        name: "Backup Custom".into(),
        kind: ProbeKind::Latency,
        target_url: "https://example.invalid/204".into(),
        method: "GET".into(),
        expected_status: Some(204),
        body_regex: None,
        payload_bytes: None,
        timeout_ms: 5000,
        builtin: false,
    };
    storage
        .apply_backup_entities_atomic(
            &[new_group],
            &[new_relay],
            &[stale_ws, extra_probe],
            false,
        )
        .unwrap();
    assert!(storage.get_multi_group("grp-new").unwrap().is_some());
    assert!(storage.get_preaccel_relay("relay-new").unwrap().is_some());
    assert!(storage.get_probe_definition("custom_backup_probe").unwrap().is_some());
    let healed_ws = storage
        .get_probe_definition("builtin_unlock_windsurf")
        .unwrap()
        .unwrap();
    assert_eq!(healed_ws.expected_status, None);
    assert_eq!(healed_ws.method, "POST");
    assert_eq!(
        healed_ws.target_url,
        "https://server.codeium.com/exa.api_server_pb.ApiServerService/GetChatMessage"
    );
    assert_eq!(healed_ws.timeout_ms, 9000);

    // 3. Rollback with `replace_all = true` restores exact prior snapshot, removes added IDs,
    //    and MUST NOT cascade-delete existing `probe_results` for surviving probes!
    storage
        .apply_backup_entities_atomic(
            &snap_before.groups,
            &snap_before.relays,
            &snap_before.probes,
            true,
        )
        .unwrap();
    assert_eq!(storage.capture_backup_db_snapshot().unwrap(), snap_before);
    assert!(storage.get_multi_group("grp-new").unwrap().is_none());
    assert!(storage.get_preaccel_relay("relay-new").unwrap().is_none());
    assert!(storage.get_probe_definition("custom_backup_probe").unwrap().is_none());
    let surviving_results = storage.latest_probe_results_for_node("n-bak").unwrap();
    assert_eq!(surviving_results.len(), 1);
    assert_eq!(surviving_results[0].latency_ms, Some(36.0));
}

#[test]
fn probe_results_mixed_timezone_rfc3339_normalized_for_sqlite_cold_read_order() {
    let mut storage = Storage::open_in_memory().unwrap();
    storage.seed_builtin_probes().unwrap();
    storage
        .upsert_subscription(&sample_sub("sub-tz", "TZ Sub"))
        .unwrap();
    storage
        .upsert_node(&sample_node("n-tz", "sub-tz", "JP", 1.0, "anytls", true, &[]))
        .unwrap();

    // Older instant written with +08:00 (lexicographically greater: "21:00:01+08:00" > "13:00:05Z"!)
    // Newer instant written with Z (13:00:05Z is 4 seconds AFTER 21:00:01+08:00 == 13:00:01Z).
    storage
        .insert_probe_results_batch(&[
            ProbeResultRecord {
                node_id: "n-tz".into(),
                probe_id: "builtin_latency".into(),
                tested_at: "2026-11-27T21:00:01+08:00".into(),
                ok: false,
                latency_ms: None,
                ..Default::default()
            },
            ProbeResultRecord {
                node_id: "n-tz".into(),
                probe_id: "builtin_latency".into(),
                tested_at: "2026-11-27T13:00:05Z".into(),
                ok: true,
                latency_ms: Some(27.5),
                ..Default::default()
            },
            ProbeResultRecord {
                node_id: "n-tz".into(),
                probe_id: "builtin_google_cn".into(),
                tested_at: "2026-11-27T21:00:01.9+08:00".into(),
                ok: false,
                google_clean: Some(false),
                ..Default::default()
            },
            ProbeResultRecord {
                node_id: "n-tz".into(),
                probe_id: "builtin_google_cn".into(),
                tested_at: "2026-11-27T13:00:05.12Z".into(),
                ok: true,
                google_clean: Some(true),
                ..Default::default()
            },
        ])
        .unwrap();

    let latest = storage.latest_probe_results_for_node("n-tz").unwrap();
    let lat_row = latest
        .iter()
        .find(|r| r.probe_id == "builtin_latency")
        .expect("latest latency row");
    assert!(lat_row.ok);
    assert_eq!(lat_row.latency_ms, Some(27.5));
    assert_eq!(lat_row.tested_at, "2026-11-27T13:00:05.000000Z");

    let snap = storage
        .get_probe_snapshot("n-tz", None)
        .unwrap()
        .expect("cold snapshot");
    assert!(snap.ok);
    assert_eq!(snap.latency_ms, Some(27.5));
    assert_eq!(snap.google_clean, Some(true));

    let batch = storage
        .get_probe_snapshots_batch(&["n-tz".to_string()], None)
        .unwrap();
    assert_eq!(batch.get("n-tz"), Some(&snap));

    let filtered = storage
        .query_nodes(&NodeFilter {
            google_clean_only: true,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].id, "n-tz");
}

#[test]
fn delete_subscription_and_delete_node_atomically_purge_ghost_members_active_and_dynamic_sub_ids()
{
    let storage = Storage::open_in_memory().unwrap();
    storage
        .upsert_subscription(&sample_sub("sub-a", "Airport A"))
        .unwrap();
    storage
        .upsert_subscription(&sample_sub("sub-b", "Airport B"))
        .unwrap();
    storage
        .upsert_node(&sample_node("n-a1", "sub-a", "JP", 1.0, "anytls", true, &[]))
        .unwrap();
    storage
        .upsert_node(&sample_node("n-a2", "sub-a", "SG", 1.0, "anytls", true, &[]))
        .unwrap();
    storage
        .upsert_node(&sample_node("n-b1", "sub-b", "US", 1.0, "vless", true, &[]))
        .unwrap();
    storage
        .upsert_node(&sample_node("n-b2", "sub-b", "HK", 1.0, "vless", true, &[]))
        .unwrap();

    let grp_mixed = MultiGroup {
        id: "grp-mixed".into(),
        name: "Mixed Group".into(),
        member_node_ids: vec!["n-a1".into(), "n-a2".into(), "n-b1".into()],
        active_node_id: Some("n-a1".into()),
        ..MultiGroup::default()
    };
    let grp_only_a = MultiGroup {
        id: "grp-only-a".into(),
        name: "Only A".into(),
        member_node_ids: vec!["n-a1".into(), "n-a2".into()],
        active_node_id: Some("n-a2".into()),
        ..MultiGroup::default()
    };
    let grp_dyn = MultiGroup {
        id: "grp-dyn".into(),
        name: "Dynamic Pool".into(),
        member_node_ids: vec!["n-a1".into(), "n-b2".into()],
        active_node_id: Some("n-a1".into()),
        dynamic_filter: Some(DynamicFilterSpec {
            sub_ids: vec!["sub-a".into(), "sub-b".into()],
            ..DynamicFilterSpec::default()
        }),
        ..MultiGroup::default()
    };
    storage.upsert_multi_group(&grp_mixed).unwrap();
    storage.upsert_multi_group(&grp_only_a).unwrap();
    storage.upsert_multi_group(&grp_dyn).unwrap();

    // 1. Deleting `sub-a` must atomically purge all ghost member IDs, dangling active_node_id,
    //    and deleted `sub-a` from `dynamic_filter.sub_ids`.
    assert!(storage.delete_subscription("sub-a").unwrap());

    let mixed_after = storage.get_multi_group("grp-mixed").unwrap().unwrap();
    assert_eq!(mixed_after.member_node_ids, vec!["n-b1".to_string()]);
    assert_eq!(mixed_after.active_node_id, None);

    let only_a_after = storage.get_multi_group("grp-only-a").unwrap().unwrap();
    assert!(only_a_after.member_node_ids.is_empty());
    assert_eq!(only_a_after.active_node_id, None);

    let dyn_after = storage.get_multi_group("grp-dyn").unwrap().unwrap();
    assert_eq!(dyn_after.member_node_ids, vec!["n-b2".to_string()]);
    assert_eq!(dyn_after.active_node_id, None);
    assert_eq!(
        dyn_after
            .dynamic_filter
            .as_ref()
            .expect("dynamic filter retained")
            .sub_ids,
        vec!["sub-b".to_string()]
    );

    // 2. Deleting a single surviving node `n-b1` must also purge it from member_node_ids and active_node_id.
    let mut mixed_with_active = mixed_after;
    mixed_with_active.active_node_id = Some("n-b1".into());
    storage.upsert_multi_group(&mixed_with_active).unwrap();

    assert!(storage.delete_node("n-b1").unwrap());
    let mixed_final = storage.get_multi_group("grp-mixed").unwrap().unwrap();
    assert!(mixed_final.member_node_ids.is_empty());
    assert_eq!(mixed_final.active_node_id, None);
}

#[test]
fn ensure_default_group_if_empty_refills_default_group_after_deleting_all_subscriptions_and_reimporting()
{
    let storage = Storage::open_in_memory().unwrap();
    storage
        .upsert_subscription(&sample_sub("sub-1", "First Sub"))
        .unwrap();
    storage
        .upsert_node(&sample_node("n-1", "sub-1", "JP", 1.0, "anytls", true, &[]))
        .unwrap();

    // Initial creation builds "默认路线" populated with enabled nodes.
    let created_id = storage
        .ensure_default_group_if_empty()
        .unwrap()
        .expect("should create initial default group");
    let g0 = storage.get_multi_group(&created_id).unwrap().unwrap();
    assert_eq!(g0.name, "默认路线");
    assert_eq!(g0.member_node_ids, vec!["n-1".to_string()]);
    assert_eq!(g0.active_node_id.as_deref(), Some("n-1"));

    // Delete all subscriptions -> default group becomes empty with 0 ghost nodes.
    assert!(storage.delete_subscription("sub-1").unwrap());
    let g_empty = storage.get_multi_group(&created_id).unwrap().unwrap();
    assert!(g_empty.member_node_ids.is_empty());
    assert_eq!(g_empty.active_node_id, None);
    assert_eq!(storage.ensure_default_group_if_empty().unwrap(), None);

    // Re-import a new subscription -> existing clean "默认路线" is refilled in place (no duplicate group).
    storage
        .upsert_subscription(&sample_sub("sub-2", "Second Sub"))
        .unwrap();
    storage
        .upsert_node(&sample_node("n-2", "sub-2", "SG", 1.0, "vless", true, &[]))
        .unwrap();
    storage
        .upsert_node(&sample_node("n-3", "sub-2", "US", 1.0, "vless", true, &[]))
        .unwrap();

    let refilled_id = storage
        .ensure_default_group_if_empty()
        .unwrap()
        .expect("should refill existing default group");
    assert_eq!(refilled_id, created_id);
    let all_groups = storage.list_multi_groups().unwrap();
    assert_eq!(all_groups.len(), 1);
    let g_refilled = &all_groups[0];
    assert_eq!(g_refilled.member_node_ids.len(), 2);
    assert!(g_refilled.member_node_ids.contains(&"n-2".to_string()));
    assert!(g_refilled.member_node_ids.contains(&"n-3".to_string()));
    assert!(
        g_refilled
            .active_node_id
            .as_deref()
            .is_some_and(|aid| aid == "n-2" || aid == "n-3")
    );
}

#[test]
fn ensure_default_group_if_empty_never_pollutes_match_rules_independent_or_dynamic_filter_empty_groups()
{
    // Case A: Only custom match_rules / independent_routing empty groups exist ->
    // must NOT pollute them; creates a separate clean "默认路线" instead.
    let storage_a = Storage::open_in_memory().unwrap();
    storage_a
        .upsert_subscription(&sample_sub("sub-x", "Sub X"))
        .unwrap();
    storage_a
        .upsert_node(&sample_node("n-x1", "sub-x", "JP", 1.0, "anytls", true, &[]))
        .unwrap();
    let ruled_empty = MultiGroup {
        id: "grp-ai-rules".into(),
        name: "AI 专用".into(),
        match_rules: vec!["DOMAIN-SUFFIX,openai.com".into()],
        member_node_ids: Vec::new(),
        active_node_id: None,
        ..MultiGroup::default()
    };
    let indep_empty = MultiGroup {
        id: "grp-indep".into(),
        name: "默认路线 独立路由".into(),
        independent_routing: true,
        member_node_ids: Vec::new(),
        active_node_id: None,
        ..MultiGroup::default()
    };
    storage_a.upsert_multi_group(&ruled_empty).unwrap();
    storage_a.upsert_multi_group(&indep_empty).unwrap();

    let created_id = storage_a
        .ensure_default_group_if_empty()
        .unwrap()
        .expect("should create clean default group without touching ruled/independent groups");
    assert_ne!(created_id, "grp-ai-rules");
    assert_ne!(created_id, "grp-indep");

    let ai_after = storage_a.get_multi_group("grp-ai-rules").unwrap().unwrap();
    assert!(ai_after.member_node_ids.is_empty());
    assert_eq!(ai_after.active_node_id, None);

    let indep_after = storage_a.get_multi_group("grp-indep").unwrap().unwrap();
    assert!(indep_after.member_node_ids.is_empty());
    assert_eq!(indep_after.active_node_id, None);

    let created = storage_a.get_multi_group(&created_id).unwrap().unwrap();
    assert_eq!(created.name, "默认路线");
    assert_eq!(created.member_node_ids, vec!["n-x1".to_string()]);
    assert_eq!(created.active_node_id.as_deref(), Some("n-x1"));

    // Case B: A group with `dynamic_filter` exists -> do not touch any group or create a new one.
    let storage_b = Storage::open_in_memory().unwrap();
    storage_b
        .upsert_subscription(&sample_sub("sub-y", "Sub Y"))
        .unwrap();
    storage_b
        .upsert_node(&sample_node("n-y1", "sub-y", "SG", 1.0, "vless", true, &[]))
        .unwrap();
    let dyn_group = MultiGroup {
        id: "grp-dynamic".into(),
        name: "动态筛选组".into(),
        member_node_ids: Vec::new(),
        dynamic_filter: Some(DynamicFilterSpec {
            region_codes: vec!["SG".into()],
            ..DynamicFilterSpec::default()
        }),
        ..MultiGroup::default()
    };
    let static_empty = MultiGroup {
        id: "grp-static-empty".into(),
        name: "默认路线".into(),
        member_node_ids: Vec::new(),
        ..MultiGroup::default()
    };
    storage_b.upsert_multi_group(&dyn_group).unwrap();
    storage_b.upsert_multi_group(&static_empty).unwrap();

    assert_eq!(storage_b.ensure_default_group_if_empty().unwrap(), None);
    assert!(
        storage_b
            .get_multi_group("grp-dynamic")
            .unwrap()
            .unwrap()
            .member_node_ids
            .is_empty()
    );
    assert!(
        storage_b
            .get_multi_group("grp-static-empty")
            .unwrap()
            .unwrap()
            .member_node_ids
            .is_empty()
    );
}

#[test]
fn migrates_v4_probe_results_to_v5_and_upgrades_legacy_windsurf_probe_losslessly() {
    let dir = std::env::temp_dir().join(format!("catcloud-db-mig-v5-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("legacy-v4.sqlite");

    // Build a realistic v4 database whose `probe_results` lacks the 4 IP purity columns and
    // whose `builtin_unlock_windsurf` still uses the legacy `GET https://windsurf.com == 200`.
    {
        let conn = Connection::open(&db_path).expect("create legacy v4 sqlite");
        conn.execute_batch(
            "
            CREATE TABLE subscriptions (
                id TEXT PRIMARY KEY NOT NULL,
                name TEXT NOT NULL,
                kind TEXT NOT NULL,
                url_or_cmd TEXT NOT NULL,
                refresh_interval_sec INTEGER NOT NULL DEFAULT 3600,
                traffic_used INTEGER NOT NULL DEFAULT 0,
                traffic_total INTEGER NOT NULL DEFAULT 0,
                expires_at TEXT,
                etag TEXT,
                last_ok_at TEXT,
                last_error TEXT,
                enabled INTEGER NOT NULL DEFAULT 1,
                updated_at TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE nodes (
                id TEXT PRIMARY KEY NOT NULL,
                sub_id TEXT NOT NULL,
                name TEXT NOT NULL,
                protocol TEXT NOT NULL,
                server TEXT NOT NULL,
                port INTEGER NOT NULL,
                raw_json TEXT NOT NULL,
                region_code TEXT NOT NULL DEFAULT 'UNK',
                multiplier REAL NOT NULL DEFAULT 1.0,
                is_443_native INTEGER NOT NULL DEFAULT 0,
                preaccel_eligible INTEGER NOT NULL DEFAULT 1,
                preaccel_override INTEGER,
                tags_json TEXT NOT NULL DEFAULT '[]',
                enabled INTEGER NOT NULL DEFAULT 1,
                FOREIGN KEY (sub_id) REFERENCES subscriptions(id) ON DELETE CASCADE
            );
            CREATE TABLE probe_definitions (
                id TEXT PRIMARY KEY NOT NULL,
                name TEXT NOT NULL,
                kind TEXT NOT NULL,
                target_url TEXT NOT NULL,
                method TEXT NOT NULL DEFAULT 'GET',
                expected_status INTEGER,
                body_regex TEXT,
                payload_bytes INTEGER,
                timeout_ms INTEGER NOT NULL DEFAULT 8000,
                builtin INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE probe_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                node_id TEXT NOT NULL,
                probe_id TEXT NOT NULL,
                tested_at TEXT NOT NULL,
                ok INTEGER NOT NULL DEFAULT 0,
                latency_ms REAL,
                jitter_ms REAL,
                loss_pct REAL,
                up_mbps REAL,
                down_mbps REAL,
                cf_loc TEXT,
                yt_gl TEXT,
                google_clean INTEGER,
                keepalive_60s_ok INTEGER,
                unlocked_map_json TEXT NOT NULL DEFAULT '{}',
                detail TEXT,
                FOREIGN KEY (node_id) REFERENCES nodes(id) ON DELETE CASCADE,
                FOREIGN KEY (probe_id) REFERENCES probe_definitions(id) ON DELETE CASCADE
            );
            INSERT INTO subscriptions (id, name, kind, url_or_cmd) VALUES ('sub-v4', 'V4 Sub', 'url', 'https://example.invalid/sub');
            INSERT INTO nodes (id, sub_id, name, protocol, server, port, raw_json, region_code)
                VALUES ('n-v4', 'sub-v4', 'TW Legacy', 'trojan', '198.51.100.44', 443, '{}', 'TW');
            INSERT INTO probe_definitions (id, name, kind, target_url, method, expected_status, body_regex, timeout_ms, builtin)
                VALUES ('builtin_unlock_windsurf', 'Windsurf / Codeium Reachability', 'unlock_regex', 'https://windsurf.com/', 'GET', 200, NULL, 8000, 1);
            INSERT INTO probe_results (node_id, probe_id, tested_at, ok, latency_ms, unlocked_map_json, detail)
                VALUES ('n-v4', 'builtin_unlock_windsurf', '2026-11-27T12:00:00.000000Z', 1, 280.0, '{\"windsurf\":true}', 'site=windsurf, status=200, status_ok=true, regex_ok=true');
            PRAGMA user_version = 4;
            ",
        )
        .expect("seed legacy v4 schema");
    }

    // 1. Open migrates v4 -> v5 losslessly; legacy probe row reads back with 4 IP fields None.
    {
        let mut storage = Storage::open(&db_path).expect("open & migrate v4 db");
        assert_eq!(storage.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        let legacy_rows = storage.latest_probe_results_for_node("n-v4").unwrap();
        assert_eq!(legacy_rows.len(), 1);
        assert!(legacy_rows[0].ok);
        assert_eq!(legacy_rows[0].ip_clean, None);
        assert_eq!(legacy_rows[0].ip_risk_level, None);
        assert_eq!(legacy_rows[0].ip_asn, None);
        assert_eq!(legacy_rows[0].ip_risk_flags, None);

        // 2. Seeding built-in probes upgrades legacy `builtin_unlock_windsurf` to semantic POST.
        storage.seed_builtin_probes().unwrap();
        let ws_def = storage
            .get_probe_definition("builtin_unlock_windsurf")
            .unwrap()
            .expect("windsurf def present");
        assert_eq!(ws_def.name, "Windsurf / Devin AI 纯净解锁");
        assert_eq!(
            ws_def.target_url,
            "https://server.codeium.com/exa.api_server_pb.ApiServerService/GetChatMessage"
        );
        assert_eq!(ws_def.method, "POST");
        assert_eq!(ws_def.expected_status, None);
        assert_eq!(ws_def.timeout_ms, 9000);

        // 3. Inserting a v5 semantic Windsurf result round-trips all 4 IP purity columns via
        //    both `latest_probe_results_for_node` and `get_probe_snapshots_batch`.
        let mut unlocked = HashMap::new();
        unlocked.insert("windsurf".to_string(), false);
        storage
            .insert_probe_result(&ProbeResultRecord {
                node_id: "n-v4".into(),
                probe_id: "builtin_unlock_windsurf".into(),
                tested_at: "2026-11-28T06:00:00Z".into(),
                ok: false,
                latency_ms: Some(145.0),
                unlocked_map: unlocked,
                detail: Some(
                    "semantic_windsurf: unlocked=false, reason=high_risk_proxy_ip, api=ok(status=415), ip_risk=proxy_risk, flags=[proxy,datacenter], asn=AS38136 Akari Networks, cc=TW"
                        .into(),
                ),
                ip_clean: Some(false),
                ip_risk_level: Some("proxy_risk".into()),
                ip_asn: Some("AS38136 Akari Networks".into()),
                ip_risk_flags: Some("proxy,datacenter".into()),
                ..Default::default()
            })
            .unwrap();

        let latest = storage.latest_probe_results_for_node("n-v4").unwrap();
        assert_eq!(latest.len(), 1);
        assert!(!latest[0].ok);
        assert_eq!(latest[0].ip_clean, Some(false));
        assert_eq!(latest[0].ip_risk_level.as_deref(), Some("proxy_risk"));
        assert_eq!(latest[0].ip_asn.as_deref(), Some("AS38136 Akari Networks"));
        assert_eq!(latest[0].ip_risk_flags.as_deref(), Some("proxy,datacenter"));

        let batch = storage
            .get_probe_snapshots_batch(&["n-v4".to_string()], None)
            .unwrap();
        let snap = batch.get("n-v4").expect("snapshot present");
        assert_eq!(snap.ip_clean, Some(false));
        assert_eq!(snap.ip_risk_level.as_deref(), Some("proxy_risk"));
        assert_eq!(snap.ip_asn.as_deref(), Some("AS38136 Akari Networks"));
        assert_eq!(snap.ip_risk_flags.as_deref(), Some("proxy,datacenter"));
        assert_eq!(snap.unlocked_sites.get("windsurf"), Some(&false));
    }

    // 4. Re-opening migrated v5 DB is idempotent and retains all 4 IP columns.
    {
        let storage = Storage::open(&db_path).expect("reopen migrated v5 db");
        assert_eq!(storage.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        let snap = storage
            .get_probe_snapshot("n-v4", None)
            .unwrap()
            .expect("persisted snapshot");
        assert_eq!(snap.ip_clean, Some(false));
        assert_eq!(snap.ip_risk_level.as_deref(), Some("proxy_risk"));
        assert_eq!(snap.ip_asn.as_deref(), Some("AS38136 Akari Networks"));
        assert_eq!(snap.ip_risk_flags.as_deref(), Some("proxy,datacenter"));
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn node_summary_lightweight_projections_memory_pragmas_and_compact_memory_work() {
    let dir = std::env::temp_dir().join(format!("catcloud-db-summary-{}", Uuid::new_v4()));
    let db_path = dir.join("summary.sqlite");
    let mut storage = Storage::open(&db_path).expect("open sqlite for summary test");

    // 1. Verify H4 SQLite memory-cap PRAGMAs without breaking existing WAL/FK/busy_timeout.
    let cache_size: i64 = storage
        .connection()
        .query_row("PRAGMA cache_size;", [], |r| r.get(0))
        .unwrap();
    let mmap_size: i64 = storage
        .connection()
        .query_row("PRAGMA mmap_size;", [], |r| r.get(0))
        .unwrap();
    let wal_auto: i64 = storage
        .connection()
        .query_row("PRAGMA wal_autocheckpoint;", [], |r| r.get(0))
        .unwrap();
    assert_eq!(cache_size, -1024);
    assert_eq!(mmap_size, 0);
    assert_eq!(wal_auto, 200);
    assert_eq!(storage.journal_mode().unwrap().to_ascii_lowercase(), "wal");
    assert!(storage.foreign_keys_enabled().unwrap());
    assert_eq!(storage.busy_timeout_ms().unwrap(), 5000);

    // 2. Empty database checks.
    assert!(!storage.has_enabled_nodes().unwrap());
    assert!(storage.list_node_ids().unwrap().is_empty());
    assert!(storage.list_node_summaries().unwrap().is_empty());
    assert_eq!(storage.get_node_name("missing").unwrap(), None);

    storage
        .upsert_subscription(&sample_sub("sub-s1", "Summary Feed"))
        .unwrap();

    // 3. Disabled-only node keeps `has_enabled_nodes() == false`.
    let mut disabled_node = sample_node("n-off", "sub-s1", "US", 1.0, "trojan", false, &[]);
    disabled_node.enabled = false;
    disabled_node.server = "198.51.100.11".to_string();
    storage.upsert_node(&disabled_node).unwrap();
    assert!(!storage.has_enabled_nodes().unwrap());
    assert_eq!(
        storage.get_node_name("n-off").unwrap().as_deref(),
        Some("US-trojan-n-off")
    );

    // 4. Insert IPv6-only (`raw_json["ip-version"] == "ipv6-only"`), dual-stack, and forced-override nodes.
    let mut v6_node = sample_node("n-v6", "sub-s1", "JP", 1.0, "vless", false, &["ai"]);
    v6_node.server = "203.0.113.12".to_string();
    v6_node.preaccel_eligible = true;
    v6_node.preaccel_override = Some(false);
    v6_node.raw_config = serde_json::json!({
        "name": v6_node.name,
        "type": "vless",
        "server": "203.0.113.12",
        "port": 20443,
        "ip-version": "ipv6-only"
    });

    let mut dual_node = sample_node("n-dual", "sub-s1", "HK", 0.5, "anytls", true, &[]);
    dual_node.server = "198.51.100.22".to_string();
    dual_node.preaccel_eligible = false;
    dual_node.preaccel_override = Some(true);
    dual_node.raw_config = serde_json::json!({
        "name": dual_node.name,
        "type": "anytls",
        "server": "198.51.100.22",
        "port": 443,
        "ip-version": "dual"
    });

    // Node with empty `server` column but valid IPv6 in `raw_json["server"]`.
    let mut fallback_srv_node = sample_node("n-fb", "sub-s1", "SG", 1.5, "ss", false, &[]);
    fallback_srv_node.server = String::new();
    fallback_srv_node.raw_config = serde_json::json!({
        "name": fallback_srv_node.name,
        "type": "ss",
        "server": "2001:db8::99",
        "port": 20443
    });

    storage
        .upsert_nodes_batch(&[v6_node.clone(), dual_node.clone(), fallback_srv_node.clone()])
        .unwrap();

    // Corrupt one row's `raw_json` directly in SQLite to verify dirty-data resilience.
    storage
        .connection()
        .execute(
            "UPDATE nodes SET raw_json = '{not-valid-json' WHERE id = ?1",
            params!["n-off"],
        )
        .unwrap();

    assert!(storage.has_enabled_nodes().unwrap());
    assert_eq!(
        storage.list_node_ids().unwrap(),
        vec![
            "n-dual".to_string(),
            "n-fb".to_string(),
            "n-off".to_string(),
            "n-v6".to_string()
        ]
    );
    assert_eq!(
        storage.get_node_name("n-v6").unwrap().as_deref(),
        Some("JP-vless-n-v6")
    );

    let full_nodes = storage.list_nodes().unwrap();
    let summaries = storage.list_node_summaries().unwrap();
    assert_eq!(summaries.len(), full_nodes.len());
    let full_ids: Vec<&str> = full_nodes.iter().map(|n| n.id.as_str()).collect();
    let summary_ids: Vec<&str> = summaries.iter().map(|n| n.id.as_str()).collect();
    assert_eq!(summary_ids, full_ids);

    let sum_v6 = summaries.iter().find(|n| n.id == "n-v6").unwrap();
    assert_eq!(sum_v6.sub_id, "sub-s1");
    assert_eq!(sum_v6.region_code, "JP");
    assert!(sum_v6.enabled);
    assert_eq!(sum_v6.protocol, "vless");
    assert_eq!(sum_v6.server, "203.0.113.12");
    assert_eq!(sum_v6.port, 20443);
    assert_eq!(sum_v6.multiplier, 1.0);
    assert!(!sum_v6.is_443_native);
    assert!(sum_v6.preaccel_eligible);
    assert_eq!(sum_v6.preaccel_override, Some(false));
    assert_eq!(sum_v6.raw_ip_version.as_deref(), Some("ipv6-only"));
    assert!(crate::models::is_ipv6_only_node_fields(
        &sum_v6.server,
        sum_v6.raw_ip_version.as_deref()
    ));
    assert!(sum_v6.is_ipv6_only());

    let sum_dual = summaries.iter().find(|n| n.id == "n-dual").unwrap();
    assert_eq!(sum_dual.raw_ip_version.as_deref(), Some("dual"));
    assert!(!sum_dual.is_ipv6_only());
    assert!(!sum_dual.preaccel_eligible);
    assert_eq!(sum_dual.preaccel_override, Some(true));
    assert!(sum_dual.should_apply_preaccel(true));

    let sum_fb = summaries.iter().find(|n| n.id == "n-fb").unwrap();
    assert_eq!(sum_fb.server, "2001:db8::99");
    assert!(sum_fb.is_ipv6_only());

    let sum_dirty = summaries.iter().find(|n| n.id == "n-off").unwrap();
    assert_eq!(sum_dirty.raw_ip_version, None);
    assert!(!sum_dirty.enabled);

    // 5. `compact_memory()` flushes prepared statement cache, checkpoints WAL, and shrinks memory
    //    cleanly without breaking subsequent cached queries.
    storage.compact_memory();
    assert!(storage.has_enabled_nodes().unwrap());
    assert_eq!(storage.list_node_summaries().unwrap().len(), 4);
    assert_eq!(
        storage.get_node_name("n-dual").unwrap().as_deref(),
        Some("HK-anytls-n-dual")
    );

    drop(storage);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn migrates_v5_preaccel_relays_to_v6_and_supports_tristate_ref_node_and_upsert_preservation() {
    let dir = std::env::temp_dir().join(format!("catcloud-db-mig-v6-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("legacy-v5.sqlite");

    // Seed a legacy v5 database whose `preaccel_relays` table lacks `last_speed_ref_node`.
    {
        let conn = Connection::open(&db_path).expect("create legacy v5 sqlite");
        conn.execute_batch(
            "
            CREATE TABLE preaccel_relays (
                id TEXT PRIMARY KEY NOT NULL,
                name TEXT NOT NULL,
                provider TEXT NOT NULL DEFAULT '',
                region TEXT NOT NULL DEFAULT '',
                server TEXT NOT NULL,
                port INTEGER NOT NULL DEFAULT 443,
                protocol TEXT NOT NULL,
                password TEXT NOT NULL DEFAULT '',
                sni TEXT,
                skip_cert_verify INTEGER NOT NULL DEFAULT 1,
                priority INTEGER NOT NULL DEFAULT 100,
                expires_at TEXT,
                enabled INTEGER NOT NULL DEFAULT 1,
                last_probe_ms REAL,
                last_mbps REAL,
                last_up_mbps REAL,
                last_down_mbps REAL,
                supports_ipv6 INTEGER NOT NULL DEFAULT 0
            );
            INSERT INTO preaccel_relays (
                id, name, provider, region, server, port, protocol,
                password, sni, skip_cert_verify, priority, enabled,
                last_probe_ms, last_mbps, last_up_mbps, last_down_mbps, supports_ipv6
            ) VALUES (
                'relay-v5-legacy', 'Legacy V5 Relay', 'cloud-v5', 'CN-East',
                '198.51.100.55', 443, 'anytls', 'placeholder-pass', NULL, 1, 10, 1,
                22.4, 88.0, 88.0, 175.0, 1
            );
            PRAGMA user_version = 5;
            ",
        )
        .expect("seed legacy v5 schema");
    }

    // 1. Open and migrate v5 -> v6 losslessly; existing row defaults `last_speed_ref_node` to None.
    {
        let storage = Storage::open(&db_path).expect("open & migrate v5 db");
        assert_eq!(storage.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        let relay = storage
            .get_preaccel_relay("relay-v5-legacy")
            .unwrap()
            .expect("legacy v5 relay preserved");
        assert_eq!(relay.last_probe_ms, Some(22.4));
        assert_eq!(relay.last_up_mbps, Some(88.0));
        assert_eq!(relay.last_down_mbps, Some(175.0));
        assert!(relay.supports_ipv6);
        assert_eq!(relay.last_speed_ref_node, None);

        // 2. Tri-state `update_preaccel_speed_metrics_with_ref`:
        //    a) Some(Some(name)) persists trimmed reference node name.
        assert!(
            storage
                .update_preaccel_speed_metrics_with_ref(
                    "relay-v5-legacy",
                    Some(21.2),
                    Some(42.5),
                    Some(120.0),
                    Some(Some("  TW-Taipei-01  ")),
                )
                .unwrap()
        );
        let after_write = storage.get_preaccel_relay("relay-v5-legacy").unwrap().unwrap();
        assert_eq!(after_write.last_probe_ms, Some(21.2));
        assert_eq!(after_write.last_up_mbps, Some(42.5));
        assert_eq!(after_write.last_down_mbps, Some(120.0));
        assert_eq!(
            after_write.last_speed_ref_node.as_deref(),
            Some("TW-Taipei-01")
        );

        //    b) None (and legacy `update_preaccel_speed_metrics`) preserves existing reference node name.
        assert!(
            storage
                .update_preaccel_speed_metrics("relay-v5-legacy", Some(19.8), None, None)
                .unwrap()
        );
        let after_rtt = storage.get_preaccel_relay("relay-v5-legacy").unwrap().unwrap();
        assert_eq!(after_rtt.last_probe_ms, Some(19.8));
        assert_eq!(after_rtt.last_up_mbps, Some(42.5));
        assert_eq!(
            after_rtt.last_speed_ref_node.as_deref(),
            Some("TW-Taipei-01")
        );

        //    c) `upsert_preaccel_relay` with `last_speed_ref_node: None` (e.g. priority/toggle edit)
        //       preserves existing persisted `last_speed_ref_node` via COALESCE.
        let mut edited = after_rtt.clone();
        edited.priority = 5;
        edited.enabled = false;
        edited.last_speed_ref_node = None;
        storage.upsert_preaccel_relay(&edited).unwrap();
        let after_upsert = storage.get_preaccel_relay("relay-v5-legacy").unwrap().unwrap();
        assert_eq!(after_upsert.priority, 5);
        assert!(!after_upsert.enabled);
        assert_eq!(
            after_upsert.last_speed_ref_node.as_deref(),
            Some("TW-Taipei-01")
        );

        //    c2) `upsert_preaccel_relay` clearing speed metrics OR changing endpoint must NOT resurrect
        //        stale `last_speed_ref_node` in SQLite.
        let mut cleared_speed_upsert = after_upsert.clone();
        cleared_speed_upsert.last_up_mbps = None;
        cleared_speed_upsert.last_down_mbps = None;
        cleared_speed_upsert.last_mbps = None;
        cleared_speed_upsert.last_speed_ref_node = None;
        storage.upsert_preaccel_relay(&cleared_speed_upsert).unwrap();
        assert_eq!(
            storage
                .get_preaccel_relay("relay-v5-legacy")
                .unwrap()
                .unwrap()
                .last_speed_ref_node,
            None
        );

        // Re-seed metrics + ref, then change server with `last_speed_ref_node: None`.
        let mut reseeded = after_upsert.clone();
        reseeded.last_speed_ref_node = Some("TW-Taipei-01".to_string());
        storage.upsert_preaccel_relay(&reseeded).unwrap();
        let mut changed_server = reseeded.clone();
        changed_server.server = "203.0.113.88".to_string();
        changed_server.last_speed_ref_node = None;
        storage.upsert_preaccel_relay(&changed_server).unwrap();
        assert_eq!(
            storage
                .get_preaccel_relay("relay-v5-legacy")
                .unwrap()
                .unwrap()
                .last_speed_ref_node,
            None
        );
        // Restore original server & ref before testing `Some(None)` explicit clear.
        storage.upsert_preaccel_relay(&reseeded).unwrap();

        //    d) Some(None) clears `last_speed_ref_node` to None (single-hop direct relay speed test).
        assert!(
            storage
                .update_preaccel_speed_metrics_with_ref(
                    "relay-v5-legacy",
                    None,
                    Some(180.0),
                    Some(195.0),
                    Some(None),
                )
                .unwrap()
        );
        let after_clear = storage.get_preaccel_relay("relay-v5-legacy").unwrap().unwrap();
        assert_eq!(after_clear.last_up_mbps, Some(180.0));
        assert_eq!(after_clear.last_down_mbps, Some(195.0));
        assert_eq!(after_clear.last_speed_ref_node, None);

        //    e) Some(Some("   ")) normalizes blank input to None; valid name overwrites again.
        assert!(
            storage
                .update_preaccel_speed_metrics_with_ref(
                    "relay-v5-legacy",
                    None,
                    None,
                    None,
                    Some(Some("JP-Tokyo-02")),
                )
                .unwrap()
        );
        assert_eq!(
            storage
                .get_preaccel_relay("relay-v5-legacy")
                .unwrap()
                .unwrap()
                .last_speed_ref_node
                .as_deref(),
            Some("JP-Tokyo-02")
        );
        assert!(
            storage
                .update_preaccel_speed_metrics_with_ref(
                    "relay-v5-legacy",
                    None,
                    None,
                    None,
                    Some(Some("   ")),
                )
                .unwrap()
        );
        assert_eq!(
            storage
                .get_preaccel_relay("relay-v5-legacy")
                .unwrap()
                .unwrap()
                .last_speed_ref_node,
            None
        );
    }

    // 3. Re-opening migrated v6 database is idempotent.
    {
        let storage = Storage::open(&db_path).expect("reopen migrated v6 db");
        assert_eq!(storage.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        let relays = storage.list_preaccel_relays(false).unwrap();
        assert_eq!(relays.len(), 1);
        assert_eq!(relays[0].id, "relay-v5-legacy");
        assert_eq!(relays[0].last_speed_ref_node, None);
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn seed_builtin_probes_upgrades_legacy_512k_upload_without_touching_custom() {
    let mut storage = Storage::open_in_memory().unwrap();
    storage.seed_builtin_probes().unwrap();
    let initial = storage.get_probe_definition("builtin_upload").unwrap().unwrap();
    assert_eq!(initial.payload_bytes, Some(2 * 1024 * 1024));

    // Simulate legacy 512 KiB default row -> must upgrade cleanly to 2 MiB.
    storage
        .conn
        .execute(
            "UPDATE probe_definitions SET payload_bytes = 524288 WHERE id = 'builtin_upload'",
            [],
        )
        .unwrap();
    storage.seed_builtin_probes().unwrap();
    let upgraded = storage.get_probe_definition("builtin_upload").unwrap().unwrap();
    assert_eq!(upgraded.payload_bytes, Some(2 * 1024 * 1024));

    // User-customized payload size (e.g. 1 MiB) must NOT be clobbered.
    storage
        .conn
        .execute(
            "UPDATE probe_definitions SET payload_bytes = 1048576 WHERE id = 'builtin_upload'",
            [],
        )
        .unwrap();
    storage.seed_builtin_probes().unwrap();
    let custom = storage.get_probe_definition("builtin_upload").unwrap().unwrap();
    assert_eq!(custom.payload_bytes, Some(1024 * 1024));
}

#[test]
fn merge_subscriptions_with_policy_reconciles_traffic_and_expiry() {
    let storage = Storage::open_in_memory().unwrap();
    let make_sub = |id: &str, name: &str, used: u64, total: u64, exp: Option<&str>| {
        SubscriptionRecord {
            id: id.to_string(),
            name: name.to_string(),
            kind: SubscriptionKind::Url,
            url_or_cmd: format!("https://example.invalid/{id}"),
            refresh_interval_sec: 3600,
            traffic_used_bytes: used,
            traffic_total_bytes: total,
            expires_at: exp.map(str::to_string),
            etag: None,
            last_ok_at: None,
            last_error: None,
            enabled: true,
            ..Default::default()
        }
    };

    // 1. KeepSource transfers source quota onto target without traffic.
    storage
        .upsert_subscription(&make_sub("s1", "Tag", 60, 250, Some("2027-02-22T00:00:00Z")))
        .unwrap();
    storage
        .upsert_subscription(&make_sub("t1", "Luoyun", 0, 0, None))
        .unwrap();
    storage
        .merge_subscriptions_with_policy(
            "s1",
            "t1",
            None,
            true,
            false,
            MergeTrafficPolicy::KeepSource,
        )
        .unwrap();
    let t1 = storage.get_subscription("t1").unwrap().unwrap();
    assert_eq!(t1.traffic_used_bytes, 60);
    assert_eq!(t1.traffic_total_bytes, 250);
    assert_eq!(t1.expires_at.as_deref(), Some("2027-02-22T00:00:00Z"));

    // 2. SumTraffic sums quota and picks the earlier expiry date.
    storage
        .upsert_subscription(&make_sub("s2", "Shark", 20, 200, Some("2026-12-12T00:00:00Z")))
        .unwrap();
    storage
        .merge_subscriptions_with_policy(
            "s2",
            "t1",
            None,
            true,
            false,
            MergeTrafficPolicy::SumTraffic,
        )
        .unwrap();
    let t1_sum = storage.get_subscription("t1").unwrap().unwrap();
    assert_eq!(t1_sum.traffic_used_bytes, 80);
    assert_eq!(t1_sum.traffic_total_bytes, 450);
    assert_eq!(t1_sum.expires_at.as_deref(), Some("2026-12-12T00:00:00Z"));

    // 3. Clear resets traffic and expiry.
    storage
        .upsert_subscription(&make_sub("s3", "Extra", 10, 50, None))
        .unwrap();
    storage
        .merge_subscriptions_with_policy(
            "s3",
            "t1",
            None,
            true,
            false,
            MergeTrafficPolicy::Clear,
        )
        .unwrap();
    let t1_cleared = storage.get_subscription("t1").unwrap().unwrap();
    assert_eq!(t1_cleared.traffic_used_bytes, 0);
    assert_eq!(t1_cleared.traffic_total_bytes, 0);
    assert_eq!(t1_cleared.expires_at, None);
}

#[test]
fn v7_to_v8_entry_is_cn_migration_and_bulk_host_update_preserve_overrides() {
    let storage = Storage::open_in_memory().unwrap();
    assert_eq!(storage.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
    storage
        .upsert_subscription(&SubscriptionRecord {
            id: "sub-443".to_string(),
            name: "Sub443".to_string(),
            kind: SubscriptionKind::Url,
            url_or_cmd: "https://example.invalid/sub".to_string(),
            enabled: true,
            ..Default::default()
        })
        .unwrap();

    let mut cn_iepl = ProxyNode {
        id: "n-cn-443".to_string(),
        sub_id: "sub-443".to_string(),
        name: "HK-IEPL".to_string(),
        protocol: "vless".to_string(),
        server: "CN-IEPL.EXAMPLE.INVALID".to_string(),
        port: 443,
        is_443_native: true,
        enabled: true,
        ..Default::default()
    };
    let overseas_443 = ProxyNode {
        id: "n-os-443".to_string(),
        sub_id: "sub-443".to_string(),
        name: "TW-HiNet".to_string(),
        protocol: "vless".to_string(),
        server: "OVERSEAS-443.EXAMPLE.INVALID".to_string(),
        port: 443,
        is_443_native: true,
        enabled: true,
        ..Default::default()
    };
    let hy2_443 = ProxyNode {
        id: "n-hy2-443".to_string(),
        sub_id: "sub-443".to_string(),
        name: "TW-HY2".to_string(),
        protocol: "hysteria2".to_string(),
        server: "hy2.example.invalid".to_string(),
        port: 443,
        is_443_native: true,
        enabled: true,
        ..Default::default()
    };
    storage.upsert_node(&cn_iepl).unwrap();
    storage.upsert_node(&overseas_443).unwrap();
    storage.upsert_node(&hy2_443).unwrap();

    // Pure UDP nodes are excluded from 443 geo lookup.
    let needing = storage.list_443_servers_needing_geo(false).unwrap();
    assert_eq!(needing.len(), 2);
    assert!(needing.contains(&"cn-iepl.example.invalid".to_string()));
    assert!(needing.contains(&"overseas-443.example.invalid".to_string()));

    let mut verdicts = HashMap::new();
    verdicts.insert("cn-iepl.example.invalid".to_string(), true);
    verdicts.insert("overseas-443.example.invalid".to_string(), false);
    let updated = storage.update_nodes_entry_is_cn_by_server(&verdicts).unwrap();
    assert_eq!(updated, 2);

    // Idempotent second call changes 0 rows (prevents hot-reload loops).
    assert_eq!(
        storage.update_nodes_entry_is_cn_by_server(&verdicts).unwrap(),
        0
    );
    assert!(storage.list_443_servers_needing_geo(false).unwrap().is_empty());

    let cn_loaded = storage.get_node("n-cn-443").unwrap().unwrap();
    let os_loaded = storage.get_node("n-os-443").unwrap().unwrap();
    assert_eq!(cn_loaded.entry_is_cn, Some(true));
    assert_eq!(os_loaded.entry_is_cn, Some(false));
    assert!(!cn_loaded.should_apply_preaccel(true));
    assert!(os_loaded.should_apply_preaccel(true));

    // NodeSummary projection mirrors entry_is_cn accurately.
    let summaries = storage.list_node_summaries().unwrap();
    let sum_cn = summaries.iter().find(|s| s.id == "n-cn-443").unwrap();
    let sum_os = summaries.iter().find(|s| s.id == "n-os-443").unwrap();
    assert_eq!(sum_cn.entry_is_cn, Some(true));
    assert!(!sum_cn.should_apply_preaccel(true));
    assert_eq!(sum_os.entry_is_cn, Some(false));
    assert!(sum_os.should_apply_preaccel(true));

    // Re-upserting same node with entry_is_cn=None preserves cached classification if server unchanged.
    cn_iepl.name = "HK-IEPL-Renamed".to_string();
    cn_iepl.entry_is_cn = None;
    storage.upsert_node(&cn_iepl).unwrap();
    assert_eq!(storage.get_node("n-cn-443").unwrap().unwrap().entry_is_cn, Some(true));
}

#[test]
fn v027_entry_is_cn_2_survives_upsert_and_subscription_refresh() {
    let storage = Storage::open_in_memory().unwrap();
    let sub = SubscriptionRecord {
        id: "sub-direct-2".to_string(),
        name: "Direct-Non443".to_string(),
        kind: SubscriptionKind::Url,
        url_or_cmd: "https://example.invalid/direct.yaml".to_string(),
        enabled: true,
        ..Default::default()
    };
    storage.upsert_subscription(&sub).unwrap();

    let mut node = ProxyNode {
        id: "n-direct-1".to_string(),
        sub_id: "sub-direct-2".to_string(),
        name: "Edge-12022".to_string(),
        protocol: "ss".to_string(),
        server: "edge-direct.example.invalid".to_string(),
        port: 12022,
        is_443_native: false,
        preaccel_eligible: true,
        enabled: true,
        ..Default::default()
    };
    storage.upsert_node(&node).unwrap();

    // Mark probe-verified direct entry (`entry_is_cn = 2`).
    let marked = storage
        .mark_nodes_entry_direct_by_server(&["edge-direct.example.invalid".to_string()])
        .unwrap();
    assert_eq!(marked, 1);

    // Read-modify-write (e.g. toggling per-node preaccel_override) passes `Some(true)` -> `1`
    // into `upsert_node`, which must NOT downgrade `2 -> 1`.
    let mut loaded = storage.get_node("n-direct-1").unwrap().unwrap();
    assert_eq!(loaded.entry_is_cn, Some(true));
    loaded.preaccel_override = Some(true);
    storage.upsert_node(&loaded).unwrap();

    // Subscription refresh (both ReplaceLatest & MergeDedup, including a new node on same host)
    // must preserve `entry_is_cn = 2`.
    node.entry_is_cn = None;
    let node2 = ProxyNode {
        id: "n-direct-2".to_string(),
        sub_id: "sub-direct-2".to_string(),
        name: "Edge-20197".to_string(),
        protocol: "ss".to_string(),
        server: "EDGE-DIRECT.EXAMPLE.INVALID.".to_string(),
        port: 20197,
        is_443_native: false,
        preaccel_eligible: true,
        enabled: true,
        ..Default::default()
    };
    storage
        .update_subscription_nodes_with_mode(
            "sub-direct-2",
            &[node.clone(), node2.clone()],
            SubscriptionUpdateMode::ReplaceLatest,
        )
        .unwrap();
    storage
        .update_subscription_nodes_with_mode(
            "sub-direct-2",
            &[node.clone(), node2],
            SubscriptionUpdateMode::MergeDedup,
        )
        .unwrap();

    // Subsequent GeoIP refresh claiming the host is overseas (`false`) must NOT overwrite `2`.
    let mut geo_verdicts = HashMap::new();
    geo_verdicts.insert("edge-direct.example.invalid".to_string(), false);
    let overwritten = storage
        .update_nodes_entry_is_cn_by_server(&geo_verdicts)
        .unwrap();
    assert_eq!(overwritten, 0);
    assert_eq!(
        storage.get_node("n-direct-1").unwrap().unwrap().entry_is_cn,
        Some(true)
    );
    assert_eq!(
        storage.get_node("n-direct-2").unwrap().unwrap().entry_is_cn,
        Some(true)
    );
}

#[test]
fn recent_google_dirty_history_counts_confirmed_excludes_transient_survives_prune_and_handles_tz() {
    let mut storage = Storage::open_in_memory().unwrap();
    storage.seed_builtin_probes().unwrap();
    storage
        .upsert_subscription(&sample_sub("sub-g", "Google Sub"))
        .unwrap();
    storage
        .upsert_node(&sample_node("n-g1", "sub-g", "TW", 1.0, "vless", true, &[]))
        .unwrap();

    let now = chrono::Utc::now();

    // Unit checks on `is_confirmed_google_dirty_record`
    assert!(is_confirmed_google_dirty_record(
        Some(0),
        Some("TW"),
        Some("google_clean=false, reasons=[google_redirect_to_hk_or_cn:https://www.google.com.hk/url?pref=hkredirect]")
    ));
    assert!(is_confirmed_google_dirty_record(
        Some(0),
        Some("HK"),
        None
    ));
    assert!(is_confirmed_google_dirty_record(
        Some(0),
        Some("CN"),
        Some("google_clean=false")
    ));
    assert!(is_confirmed_google_dirty_record(
        Some(0),
        None,
        Some("google_clean=false, reasons=[google_redirect_to_sorry:https://www.google.com/sorry/index]")
    ));
    assert!(is_confirmed_google_dirty_record(
        Some(0),
        None,
        Some("google_clean=false, reasons=[google_http_restricted:403]")
    ));
    assert!(!is_confirmed_google_dirty_record(
        Some(1),
        Some("HK"),
        Some("google_redirect_to_hk_or_cn")
    ));
    assert!(!is_confirmed_google_dirty_record(
        Some(0),
        Some("TW"),
        Some("google_clean=false, google_risk_mismatch=false, reasons=[no_google_ground_truth]")
    ));
    assert!(!is_confirmed_google_dirty_record(
        Some(0),
        Some("TW"),
        Some("google_clean=false, google_risk_mismatch=false, reasons=[google_http_server_error:503]")
    ));
    assert!(!is_confirmed_google_dirty_record(
        Some(0),
        None,
        Some("request_failed: connect timed out (dns)")
    ));

    // 1. Insert 2 confirmed dirty records within 24h using raw SQL with mixed `+00:00` and `Z`,
    //    plus 1 confirmed dirty record 24h05m ago (must be excluded by exact 24h cutoff),
    //    plus 3 transient/5xx `google_clean=0` records within 24h (must NOT be counted).
    let ts_dirty_older_plus00 = (now - chrono::Duration::hours(23) - chrono::Duration::minutes(30))
        .to_rfc3339_opts(chrono::SecondsFormat::Micros, false); // `+00:00`
    let ts_dirty_newer_z = (now - chrono::Duration::hours(2))
        .to_rfc3339_opts(chrono::SecondsFormat::Micros, true); // `Z`
    let ts_dirty_expired_24h05m = (now - chrono::Duration::hours(24) - chrono::Duration::minutes(5))
        .to_rfc3339_opts(chrono::SecondsFormat::Micros, false); // outside 24h, inside 25h SQL window

    let raw_insert_sql = "
        INSERT INTO probe_results (
            node_id, probe_id, tested_at, ok, google_clean, yt_gl, unlocked_map_json, detail
        ) VALUES (?1, 'builtin_google_cn', ?2, 0, 0, ?3, '{}', ?4)
    ";
    storage
        .connection()
        .execute(
            raw_insert_sql,
            params![
                "n-g1",
                ts_dirty_expired_24h05m,
                "TW",
                "google_clean=false, reasons=[google_redirect_to_hk_or_cn:https://www.google.com.hk/]"
            ],
        )
        .unwrap();
    storage
        .connection()
        .execute(
            raw_insert_sql,
            params![
                "n-g1",
                ts_dirty_older_plus00,
                "TW",
                "google_clean=false, reasons=[google_redirect_to_hk_or_cn:https://www.google.com.hk/url?pref=hkredirect]"
            ],
        )
        .unwrap();
    storage
        .connection()
        .execute(
            raw_insert_sql,
            params![
                "n-g1",
                ts_dirty_newer_z,
                "TW",
                "google_clean=false, reasons=[google_redirect_to_sorry:https://www.google.com/sorry/index]"
            ],
        )
        .unwrap();

    // Transient / non-confirmed google_clean=0 rows inside 24h
    for (mins_ago, detail) in [
        (90, "google_clean=false, reasons=[no_google_ground_truth]"),
        (80, "google_clean=false, reasons=[google_http_server_error:502]"),
        (70, "request_failed: timeout while connecting"),
    ] {
        storage
            .insert_probe_result(&ProbeResultRecord {
                node_id: "n-g1".into(),
                probe_id: "builtin_google_cn".into(),
                tested_at: (now - chrono::Duration::minutes(mins_ago)).to_rfc3339(),
                ok: false,
                google_clean: Some(false),
                detail: Some(detail.into()),
                ..Default::default()
            })
            .unwrap();
    }

    // 2. Insert 25 newer clean `builtin_google_cn` rows (simulating periodic checks washing
    //    the latest state green) + 1 latest `builtin_latency` row, then run
    //    `prune_old_probe_results(20)` and verify 24h confirmed dirty history survives intact!
    for i in 0..25 {
        storage
            .insert_probe_result(&ProbeResultRecord {
                node_id: "n-g1".into(),
                probe_id: "builtin_google_cn".into(),
                tested_at: (now - chrono::Duration::minutes(50 - i)).to_rfc3339(),
                ok: true,
                google_clean: Some(true),
                yt_gl: Some("TW".into()),
                detail: Some("google_clean=true, cf_loc=TW, yt_gl=TW".into()),
                ..Default::default()
            })
            .unwrap();
    }
    storage
        .insert_probe_result(&ProbeResultRecord {
            node_id: "n-g1".into(),
            probe_id: "builtin_latency".into(),
            tested_at: (now - chrono::Duration::seconds(10)).to_rfc3339(),
            ok: true,
            latency_ms: Some(32.5),
            ..Default::default()
        })
        .unwrap();

    let _pruned = storage.prune_old_probe_results(20).unwrap();

    let snap = storage
        .get_probe_snapshot("n-g1", None)
        .unwrap()
        .expect("snapshot exists");
    assert!(snap.ok);
    assert_eq!(snap.google_clean, Some(true));
    assert_eq!(
        snap.recent_google_dirty_count, 2,
        "24h confirmed dirty count must survive prune(20) and exclude expired/transient rows"
    );
    assert_eq!(
        snap.last_google_dirty_at.as_deref(),
        Some(ts_dirty_newer_z.as_str()),
        "last_google_dirty_at must pick newest confirmed dirty timestamp by UTC instant"
    );

    let batch = storage
        .get_probe_snapshots_batch(&["n-g1".to_string()], None)
        .unwrap();
    assert_eq!(batch.get("n-g1"), Some(&snap));
}

#[test]
fn repair_misclassified_cn_region_codes_fixes_tw_hk_mo_and_preserves_mainland() {
    let storage = Storage::open_in_memory().unwrap();
    storage
        .upsert_subscription(&SubscriptionRecord {
            id: "sub-cn-fix".into(),
            name: "CN Flag Fix Test".into(),
            kind: SubscriptionKind::Url,
            url_or_cmd: "https://example.invalid/sub".into(),
            enabled: true,
            ..Default::default()
        })
        .unwrap();

    let make_node = |id: &str, name: &str| ProxyNode {
        id: id.into(),
        sub_id: "sub-cn-fix".into(),
        name: name.into(),
        protocol: "trojan".into(),
        server: format!("{id}.example.invalid"),
        port: 443,
        raw_config: serde_json::json!({ "type": "trojan" }),
        region_code: "CN".into(),
        multiplier: 1.0,
        enabled: true,
        ..Default::default()
    };

    for node in [
        make_node("n-tw", "🇨🇳 台湾 04 [Home] | 2x [A]"),
        make_node("n-hk", "🇨🇳 香港 01 [BGP]"),
        make_node("n-mo", "🇨🇳 澳门 01"),
        make_node("n-cn", "🇨🇳 上海回国 01"),
    ] {
        storage.upsert_node(&node).unwrap();
    }

    let fixed = storage.repair_misclassified_cn_region_codes().unwrap();
    assert_eq!(fixed, 3);
    assert_eq!(storage.get_node("n-tw").unwrap().unwrap().region_code, "TW");
    assert_eq!(storage.get_node("n-hk").unwrap().unwrap().region_code, "HK");
    assert_eq!(storage.get_node("n-mo").unwrap().unwrap().region_code, "MO");
    assert_eq!(storage.get_node("n-cn").unwrap().unwrap().region_code, "CN");

    // Second run must be a 0-write idempotent no-op.
    assert_eq!(storage.repair_misclassified_cn_region_codes().unwrap(), 0);
}

#[test]
fn repair_misclassified_uk_gb_capacity_nodes_preserves_true_uk_and_manual_tags() {
    let storage = Storage::open_in_memory().unwrap();
    storage
        .upsert_subscription(&SubscriptionRecord {
            id: "sub-gb-fix".into(),
            name: "GB Fix Test".into(),
            kind: SubscriptionKind::Url,
            url_or_cmd: "https://example.invalid/gb".into(),
            enabled: true,
            ..Default::default()
        })
        .unwrap();

    let make_node = |id: &str, name: &str, region: &str| ProxyNode {
        id: id.into(),
        sub_id: "sub-gb-fix".into(),
        name: name.into(),
        protocol: "trojan".into(),
        server: format!("{id}.example.invalid"),
        port: 443,
        raw_config: serde_json::json!({ "type": "trojan" }),
        region_code: region.into(),
        multiplier: 1.0,
        enabled: true,
        ..Default::default()
    };

    for node in [
        make_node("n-cap-1", "剩余流量：120 GB", "UK"),
        make_node("n-cap-2", "套餐：100GB/月", "UK"),
        make_node("n-cap-3", "官网剩余 45.2 GB", "GB"),
        make_node("n-manual", "Custom-VIP-01", "UK"),
        make_node("n-gb-real", "GB-01 专线", "UK"),
        make_node("n-gb-flag", "🇬🇧 伦敦 01", "UK"),
        make_node("n-gb-bracket", "[GB] 住宅 02", "UK"),
    ] {
        storage.upsert_node(&node).unwrap();
    }

    let fixed = storage.repair_misclassified_cn_region_codes().unwrap();
    assert_eq!(fixed, 3);
    assert_eq!(storage.get_node("n-cap-1").unwrap().unwrap().region_code, "UNK");
    assert_eq!(storage.get_node("n-cap-2").unwrap().unwrap().region_code, "UNK");
    assert_eq!(storage.get_node("n-cap-3").unwrap().unwrap().region_code, "UNK");
    assert_eq!(storage.get_node("n-manual").unwrap().unwrap().region_code, "UK");
    assert_eq!(storage.get_node("n-gb-real").unwrap().unwrap().region_code, "UK");
    assert_eq!(storage.get_node("n-gb-flag").unwrap().unwrap().region_code, "UK");
    assert_eq!(storage.get_node("n-gb-bracket").unwrap().unwrap().region_code, "UK");
    assert_eq!(storage.repair_misclassified_cn_region_codes().unwrap(), 0);
}

#[test]
fn subscription_v9_traffic_only_expected_url_guard_and_settings_lock() {
    let storage = Storage::open_in_memory().unwrap();
    assert_eq!(storage.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);

    let sub = SubscriptionRecord {
        id: "sub-t1".into(),
        name: "Alpha".into(),
        kind: SubscriptionKind::Url,
        url_or_cmd: "https://old.example.invalid/sub".into(),
        traffic_used_bytes: 500,
        traffic_total_bytes: 1000,
        expires_at: Some("2027-01-01T00:00:00Z".into()),
        etag: Some("etag-old".into()),
        last_ok_at: Some("2026-12-03T00:00:00Z".into()),
        last_error: Some("old node error".into()),
        enabled: true,
        ..Default::default()
    };
    storage.upsert_subscription(&sub).unwrap();

    // Traffic-only update supports zero reset (`used=0`) and explicit expire clear (`Some(None)`)
    // without touching `last_ok_at`, `last_error`, or `etag`.
    let updated = storage
        .update_subscription_traffic_only(
            "sub-t1",
            Some("https://old.example.invalid/sub"),
            Some(0),
            Some(2000),
            Some(None),
            Some("2026-12-05T03:00:00Z"),
            None,
        )
        .unwrap();
    assert!(updated);
    let cur = storage.get_subscription("sub-t1").unwrap().unwrap();
    assert_eq!(cur.traffic_used_bytes, 0);
    assert_eq!(cur.traffic_total_bytes, 2000);
    assert_eq!(cur.expires_at, None);
    assert_eq!(cur.traffic_updated_at.as_deref(), Some("2026-12-05T03:00:00Z"));
    assert_eq!(cur.traffic_error, None);
    assert_eq!(cur.last_ok_at.as_deref(), Some("2026-12-03T00:00:00Z"));
    assert_eq!(cur.last_error.as_deref(), Some("old node error"));
    assert_eq!(cur.etag.as_deref(), Some("etag-old"));

    // Replacing URL clears etag / last_error / traffic_error and locks nodes in place.
    let (edited, url_changed) = storage
        .update_subscription_settings(
            "sub-t1",
            Some("Alpha Renamed"),
            Some("https://new.example.invalid/sub"),
            Some(true),
        )
        .unwrap();
    assert!(url_changed);
    assert_eq!(edited.name, "Alpha Renamed");
    assert_eq!(edited.url_or_cmd, "https://new.example.invalid/sub");
    assert!(edited.nodes_locked);
    assert_eq!(edited.etag, None);
    assert_eq!(edited.last_error, None);
    assert_eq!(edited.traffic_error, None);

    // Stale in-flight probe carrying the OLD URL must be rejected by expected_url guard.
    let stale_write = storage
        .update_subscription_traffic_only(
            "sub-t1",
            Some("https://old.example.invalid/sub"),
            None,
            None,
            None,
            None,
            Some("HTTP 401"),
        )
        .unwrap();
    assert!(!stale_write);
    assert_eq!(
        storage.get_subscription("sub-t1").unwrap().unwrap().traffic_error,
        None
    );

    // Merging into a locked target subscription must be rejected.
    storage
        .upsert_subscription(&SubscriptionRecord {
            id: "sub-src".into(),
            name: "Src".into(),
            kind: SubscriptionKind::Url,
            url_or_cmd: "https://src.example.invalid/sub".into(),
            enabled: true,
            ..Default::default()
        })
        .unwrap();
    let merge_err = storage
        .merge_subscriptions_with_policy(
            "sub-src",
            "sub-t1",
            None,
            true,
            false,
            MergeTrafficPolicy::KeepTarget,
        )
        .unwrap_err();
    assert!(merge_err.to_string().contains("已锁定节点"));

    // Merging FROM a locked source into an unlocked target must ALSO be rejected.
    let src_merge_err = storage
        .merge_subscriptions_with_policy(
            "sub-t1",
            "sub-src",
            None,
            true,
            false,
            MergeTrafficPolicy::KeepTarget,
        )
        .unwrap_err();
    assert!(src_merge_err.to_string().contains("已锁定节点"));

    // Direct node overwrite via update_subscription_nodes_with_mode must reject locked targets.
    let dummy_node = ProxyNode {
        id: "n-dummy".into(),
        sub_id: "sub-t1".into(),
        name: "Dummy".into(),
        protocol: "trojan".into(),
        server: "198.51.100.1".into(),
        port: 443,
        raw_config: serde_json::json!({ "type": "trojan" }),
        enabled: true,
        ..Default::default()
    };
    let lock_write_err = storage
        .update_subscription_nodes_with_mode(
            "sub-t1",
            &[dummy_node.clone()],
            SubscriptionUpdateMode::MergeDedup,
        )
        .unwrap_err();
    assert!(lock_write_err.to_string().contains("已锁定节点"));

    // ConditionalPool with dynamic_filter=None and empty member_node_ids must NOT be
    // overwritten into a static node list by ensure_default_group_if_empty.
    storage
        .upsert_node(&ProxyNode {
            sub_id: "sub-src".into(),
            ..dummy_node
        })
        .unwrap();
    let cond_pool = MultiGroup {
        id: "g-cond-pool".into(),
        name: "AutoPool".into(),
        mode: MultiGroupMode::ConditionalPool,
        member_node_ids: Vec::new(),
        dynamic_filter: None,
        ..Default::default()
    };
    storage.upsert_multi_group(&cond_pool).unwrap();
    assert_eq!(storage.ensure_default_group_if_empty().unwrap(), None);
    assert!(
        storage
            .get_multi_group("g-cond-pool")
            .unwrap()
            .unwrap()
            .member_node_ids
            .is_empty()
    );
}

#[test]
fn v9_to_v10_migration_backup_affinities_and_instability_remap_on_merge() {
    use crate::models::{HostRelayAffinity, NodeInstabilityEventKind};

    let dir = std::env::temp_dir().join(format!("catcloud-v10-test-{}", Uuid::new_v4()));
    let db_path = dir.join("catcloud.sqlite");

    // 1. Open and downgrade `user_version = 9` after dropping v10 tables to test real v9 -> v10 migration.
    {
        let storage = Storage::open(&db_path).expect("open initial");
        storage
            .conn
            .execute_batch(
                "
                DROP TABLE IF EXISTS host_relay_affinity;
                DROP TABLE IF EXISTS node_instability_events;
                PRAGMA user_version = 9;
                ",
            )
            .unwrap();
    }

    // 2. Reopen: must migrate cleanly to v10 and support both tables.
    let mut storage = Storage::open(&db_path).expect("reopen migrate v9->v10");
    assert_eq!(storage.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);

    let sub_a = SubscriptionRecord {
        id: "sub-a".into(),
        name: "Sub A".into(),
        kind: SubscriptionKind::Url,
        url_or_cmd: "https://a.example.invalid".into(),
        enabled: true,
        ..Default::default()
    };
    let sub_b = SubscriptionRecord {
        id: "sub-b".into(),
        name: "Sub B".into(),
        kind: SubscriptionKind::Url,
        url_or_cmd: "https://b.example.invalid".into(),
        enabled: true,
        ..Default::default()
    };
    storage.upsert_subscription(&sub_a).unwrap();
    storage.upsert_subscription(&sub_b).unwrap();

    // Two duplicate physical nodes across sub_a and sub_b; instability event on source must migrate on merge.
    let n_tgt = sample_vless_node("n-tgt", "sub-a", "TW-01", "203.0.113.55", 443, "uuid-1", "/ws");
    let n_src = sample_vless_node("n-src", "sub-b", "TW-01", "203.0.113.55", 443, "uuid-1", "/ws");
    storage.upsert_node(&n_tgt).unwrap();
    storage.upsert_node(&n_src).unwrap();
    storage
        .record_node_instability_event(
            "n-src",
            NodeInstabilityEventKind::SessionStorm,
            "merge storm preserve",
        )
        .unwrap();

    let merge_res = storage
        .merge_subscriptions("sub-b", "sub-a", None, true, false)
        .expect("merge subs");
    assert_eq!(merge_res.deduplicated_count, 1);
    let migrated_snap = storage
        .get_probe_snapshot("n-tgt", None)
        .unwrap()
        .expect("migrated instability snapshot on target");
    assert_eq!(migrated_snap.recent_6h_storm_count, 1);

    // 3. Backup restore with `apply_backup_entities_atomic_with_affinities` prunes unkept relay IDs.
    let r1 = PreAccelRelay {
        id: "r-keep".into(),
        name: "Keep".into(),
        provider: "demo".into(),
        region: "CN".into(),
        server: "203.0.113.10".into(),
        port: 443,
        protocol: "anytls".into(),
        password: "pwd".into(),
        sni: None,
        skip_cert_verify: true,
        priority: 1,
        expires_at: None,
        enabled: true,
        last_probe_ms: None,
        last_mbps: None,
        last_up_mbps: None,
        last_down_mbps: None,
        last_direct_up_mbps: None,
        last_direct_down_mbps: None,
        last_speed_ref_node: None,
        supports_ipv6: false,
    };
    let aff = HostRelayAffinity {
        host_key: "198.51.100.170".into(),
        relay_ids: vec!["r-keep".into(), "r-gone".into()],
        tested_relay_hosts: vec!["203.0.113.10".into()],
        updated_at: "2026-12-07T00:00:00Z".into(),
    };
    storage
        .apply_backup_entities_atomic_with_affinities(
            &[],
            &[r1],
            &[],
            Some(&[aff]),
            true,
        )
        .expect("apply backup with affinities");
    let loaded = storage
        .get_host_relay_affinity("198.51.100.170")
        .unwrap()
        .expect("affinity restored");
    assert_eq!(loaded.relay_ids, vec!["r-keep".to_string()]);
    assert_eq!(loaded.tested_relay_hosts, vec!["203.0.113.10".to_string()]);

    // 4. Unprobed node with synthetic instability snapshot MUST NOT masquerade as probed/ok
    //    and MUST rank behind a clean unprobed node in `pick_smart_default_node_id` & `evaluator`.
    let n_clean_unprobed =
        sample_vless_node("n-clean-u", "sub-a", "TW-02-Clean", "203.0.113.56", 443, "uuid-2", "/ws");
    storage.upsert_node(&n_clean_unprobed).unwrap();
    let snaps = storage
        .get_probe_snapshots_batch(&["n-tgt".into(), "n-clean-u".into()], None)
        .unwrap();
    let storm_synth = snaps.get("n-tgt").expect("synthetic snapshot");
    assert!(!storm_synth.ok, "synthetic snapshot must have ok=false");
    assert!(storm_synth.tested_at.is_empty(), "synthetic snapshot must not fake tested_at");
    assert!(!storm_synth.has_real_probe_data());
    let picked = crate::models::pick_smart_default_node_id(
        &[n_tgt.clone(), n_clean_unprobed.clone()],
        Some(&snaps),
    );
    assert_eq!(
        picked.as_deref(),
        Some("n-clean-u"),
        "clean unprobed node must beat unprobed storm node"
    );

    // 5. Same-subscription ReplaceLatest remap (duplicate fingerprint -> surviving ID) preserves instability.
    let n_dup_old =
        sample_vless_node("n-dup-old", "sub-a", "TW-01-Dup", "203.0.113.55", 443, "uuid-1", "/ws");
    storage.upsert_node(&n_dup_old).unwrap();
    storage
        .record_node_instability_event(
            "n-dup-old",
            NodeInstabilityEventKind::TotalOutage,
            "replace_latest remap preserve",
        )
        .unwrap();
    let refresh_res = storage
        .update_subscription_nodes_with_mode(
            "sub-a",
            &[n_tgt.clone(), n_clean_unprobed.clone()],
            SubscriptionUpdateMode::ReplaceLatest,
        )
        .expect("replace latest refresh");
    assert_eq!(
        refresh_res.id_remap.get("n-dup-old").map(String::as_str),
        Some("n-tgt")
    );
    let after_refresh_snap = storage
        .get_probe_snapshot("n-tgt", None)
        .unwrap()
        .expect("preserved instability after ReplaceLatest");
    assert!(after_refresh_snap.recent_instability_count >= 2);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn update_preaccel_probe_rtt_only_preserves_failed_sentinel_and_one_way_zero_marks_degraded() {
    let dir = std::env::temp_dir().join(format!(
        "catcloud-preaccel-rtt-only-sentinel-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let storage = Storage::open(&dir.join("catcloud.sqlite")).expect("open storage");
    let relay = PreAccelRelay {
        id: "r-udp-dead".to_string(),
        name: "Dead UDP".to_string(),
        protocol: "hysteria2".to_string(),
        server: "198.51.100.88".to_string(),
        port: 443,
        enabled: true,
        priority: 1,
        ..Default::default()
    };
    storage.upsert_preaccel_relay(&relay).unwrap();
    storage
        .mark_preaccel_relay_probe_failed("r-udp-dead", None)
        .unwrap();

    // Updating direct RTT only during a reference-node outage MUST keep 0.0 Mbps failed sentinel.
    assert!(storage.update_preaccel_probe_rtt_only("r-udp-dead", 21.5).unwrap());
    let after_rtt = storage.get_preaccel_relay("r-udp-dead").unwrap().unwrap();
    assert_eq!(after_rtt.last_probe_ms, Some(21.5));
    assert_eq!(after_rtt.last_up_mbps, Some(0.0));
    assert_eq!(after_rtt.last_down_mbps, Some(0.0));
    assert!(crate::preaccel::generator::is_relay_throughput_degraded(&after_rtt));

    // One-way dead e2e (upload = 0.0 sentinel, download = 14.2 Mbps) MUST keep `last_mbps = 0.0`
    // and stay degraded instead of being masked by download speed.
    storage
        .replace_preaccel_e2e_speed_metrics(
            "r-udp-dead",
            Some(22.0),
            Some(RELAY_FAILED_SPEED_SENTINEL_MBPS),
            Some(14.2),
            Some(Some("TW-Ref")),
        )
        .unwrap();
    let one_way = storage.get_preaccel_relay("r-udp-dead").unwrap().unwrap();
    assert_eq!(one_way.last_up_mbps, Some(0.0));
    assert_eq!(one_way.last_down_mbps, Some(14.2));
    assert_eq!(one_way.last_mbps, Some(0.0));
    assert!(crate::preaccel::generator::is_relay_throughput_degraded(&one_way));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn v10_to_v11_migration_adds_chain_dialer_target_losslessly_and_backup_clears_dangling() {
    let dir = std::env::temp_dir().join(format!("catcloud-v11-mig-test-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let db_path = dir.join("catcloud.sqlite");

    // 1. Create an authentic v10 database (no `chain_dialer_target` column on `nodes`).
    {
        let conn = rusqlite::Connection::open(&db_path).expect("open raw v10 sqlite");
        conn.execute_batch(
            "
            PRAGMA foreign_keys = ON;
            CREATE TABLE subscriptions (
                id TEXT PRIMARY KEY NOT NULL,
                name TEXT NOT NULL,
                kind TEXT NOT NULL,
                url_or_cmd TEXT NOT NULL,
                refresh_interval_sec INTEGER NOT NULL DEFAULT 3600,
                traffic_used INTEGER NOT NULL DEFAULT 0,
                traffic_total INTEGER NOT NULL DEFAULT 0,
                expires_at TEXT,
                etag TEXT,
                last_ok_at TEXT,
                last_error TEXT,
                enabled INTEGER NOT NULL DEFAULT 1,
                traffic_updated_at TEXT,
                traffic_error TEXT,
                nodes_locked INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
            );
            CREATE TABLE nodes (
                id TEXT PRIMARY KEY NOT NULL,
                sub_id TEXT NOT NULL,
                name TEXT NOT NULL,
                protocol TEXT NOT NULL,
                server TEXT NOT NULL,
                port INTEGER NOT NULL,
                raw_json TEXT NOT NULL,
                region_code TEXT NOT NULL DEFAULT 'UNK',
                multiplier REAL NOT NULL DEFAULT 1.0,
                is_443_native INTEGER NOT NULL DEFAULT 0,
                entry_is_cn INTEGER,
                preaccel_eligible INTEGER NOT NULL DEFAULT 1,
                preaccel_override INTEGER,
                tags_json TEXT NOT NULL DEFAULT '[]',
                enabled INTEGER NOT NULL DEFAULT 1,
                updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                FOREIGN KEY (sub_id) REFERENCES subscriptions(id) ON DELETE CASCADE
            );
            CREATE TABLE probe_definitions (
                id TEXT PRIMARY KEY NOT NULL,
                name TEXT NOT NULL,
                kind TEXT NOT NULL,
                target_url TEXT NOT NULL,
                method TEXT NOT NULL DEFAULT 'GET',
                expected_status INTEGER,
                body_regex TEXT,
                payload_bytes INTEGER,
                timeout_ms INTEGER NOT NULL DEFAULT 8000,
                builtin INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE probe_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                node_id TEXT NOT NULL,
                probe_id TEXT NOT NULL,
                tested_at TEXT NOT NULL,
                ok INTEGER NOT NULL DEFAULT 0,
                latency_ms REAL,
                jitter_ms REAL,
                loss_pct REAL,
                up_mbps REAL,
                down_mbps REAL,
                cf_loc TEXT,
                yt_gl TEXT,
                google_clean INTEGER,
                keepalive_60s_ok INTEGER,
                unlocked_map_json TEXT NOT NULL DEFAULT '{}',
                detail TEXT,
                ip_clean INTEGER,
                ip_risk_level TEXT,
                ip_asn TEXT,
                ip_risk_flags TEXT,
                FOREIGN KEY (node_id) REFERENCES nodes(id) ON DELETE CASCADE,
                FOREIGN KEY (probe_id) REFERENCES probe_definitions(id) ON DELETE CASCADE
            );
            CREATE TABLE multi_groups (
                id TEXT PRIMARY KEY NOT NULL,
                name TEXT NOT NULL,
                mode TEXT NOT NULL,
                match_rules_json TEXT NOT NULL DEFAULT '[]',
                member_node_ids_json TEXT NOT NULL DEFAULT '[]',
                dynamic_filter_json TEXT,
                primary_probe_id TEXT,
                hard_gates_json TEXT NOT NULL DEFAULT '[]',
                trigger_rules_json TEXT NOT NULL DEFAULT '[]',
                formula_expr TEXT NOT NULL,
                fallback_policy TEXT NOT NULL,
                fallback_pool_id TEXT,
                escalated_since TEXT,
                recover_probe_interval_sec INTEGER NOT NULL DEFAULT 120,
                switch_mode TEXT NOT NULL,
                cooldown_sec INTEGER NOT NULL DEFAULT 60,
                hysteresis_pct REAL NOT NULL DEFAULT 20.0,
                active_node_id TEXT,
                state TEXT NOT NULL DEFAULT 'idle',
                independent_routing INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE preaccel_relays (
                id TEXT PRIMARY KEY NOT NULL,
                name TEXT NOT NULL,
                provider TEXT NOT NULL DEFAULT '',
                region TEXT NOT NULL DEFAULT '',
                server TEXT NOT NULL,
                port INTEGER NOT NULL DEFAULT 443,
                protocol TEXT NOT NULL,
                password TEXT NOT NULL DEFAULT '',
                sni TEXT,
                skip_cert_verify INTEGER NOT NULL DEFAULT 1,
                priority INTEGER NOT NULL DEFAULT 100,
                expires_at TEXT,
                enabled INTEGER NOT NULL DEFAULT 1,
                last_probe_ms REAL,
                last_mbps REAL,
                last_up_mbps REAL,
                last_down_mbps REAL,
                supports_ipv6 INTEGER NOT NULL DEFAULT 0,
                last_speed_ref_node TEXT,
                last_direct_up_mbps REAL,
                last_direct_down_mbps REAL
            );
            CREATE TABLE host_relay_affinity (
                host_key TEXT PRIMARY KEY NOT NULL,
                relay_ids_json TEXT NOT NULL DEFAULT '[]',
                tested_relay_hosts_json TEXT NOT NULL DEFAULT '[]',
                updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
            );
            CREATE TABLE node_instability_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                node_id TEXT NOT NULL,
                event_kind TEXT NOT NULL,
                detail TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                FOREIGN KEY (node_id) REFERENCES nodes(id) ON DELETE CASCADE
            );
            INSERT INTO subscriptions (id, name, kind, url_or_cmd)
            VALUES ('sub-v10', 'Legacy v10', 'url', 'https://v10.example.invalid/sub');
            INSERT INTO nodes (id, sub_id, name, protocol, server, port, raw_json, region_code, multiplier, is_443_native)
            VALUES
                ('n-hk', 'sub-v10', 'HK-Relay', 'vless', 'hk.example.invalid', 443, '{\"name\":\"HK-Relay\",\"type\":\"vless\"}', 'HK', 1.0, 1),
                ('n-tw', 'sub-v10', 'TW-Home', 'vless', 'tw.example.invalid', 443, '{\"name\":\"TW-Home\",\"type\":\"vless\"}', 'TW', 2.0, 1);
            PRAGMA user_version = 10;
            ",
        )
        .expect("seed v10 db");
    }

    // 2. Open with Storage::open -> migrates v10 -> v11 losslessly.
    {
        let mut storage = Storage::open(&db_path).expect("migrate v10->v11");
        assert_eq!(storage.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        assert!(CURRENT_SCHEMA_VERSION >= 11);

        let hk = storage.get_node("n-hk").unwrap().expect("n-hk preserved");
        let tw = storage.get_node("n-tw").unwrap().expect("n-tw preserved");
        assert_eq!(hk.name, "HK-Relay");
        assert_eq!(hk.chain_dialer, None);
        assert_eq!(tw.multiplier, 2.0);
        assert_eq!(tw.chain_dialer, None);

        // Bind TW -> HK and verify backup restore cleans dangling group/self references.
        let relay_grp = MultiGroup {
            id: "g-hk-relay".into(),
            name: "HK Relays".into(),
            member_node_ids: vec!["n-hk".into()],
            ..Default::default()
        };
        storage.upsert_multi_group(&relay_grp).unwrap();
        storage
            .set_nodes_chain_dialer_batch(&[(
                "n-tw".into(),
                Some(ChainDialerTarget::Group {
                    group_id: "g-hk-relay".into(),
                }),
            )])
            .unwrap();
        assert_eq!(
            storage.get_node("n-tw").unwrap().unwrap().chain_dialer,
            Some(ChainDialerTarget::Group {
                group_id: "g-hk-relay".into(),
            })
        );

        // Replacing all multi_groups with an empty list deletes `g-hk-relay` and must clear `n-tw.chain_dialer`.
        storage
            .apply_backup_entities_atomic_with_affinities(&[], &[], &[], None, true)
            .expect("atomic backup replace_all");
        assert_eq!(
            storage.get_node("n-tw").unwrap().unwrap().chain_dialer,
            None
        );

        // Persist a valid node binding so reopen verifies idempotency and durability.
        storage
            .set_nodes_chain_dialer_batch(&[(
                "n-tw".into(),
                Some(ChainDialerTarget::Node {
                    node_id: "n-hk".into(),
                }),
            )])
            .unwrap();
    }

    // 3. Reopen is idempotent and retains chain_dialer_target.
    {
        let storage = Storage::open(&db_path).expect("reopen v11 db");
        assert_eq!(storage.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        assert_eq!(
            storage.get_node("n-tw").unwrap().unwrap().chain_dialer,
            Some(ChainDialerTarget::Node {
                node_id: "n-hk".into(),
            })
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn chain_dialer_batch_updates_rollback_summaries_and_rename_node() {
    let storage = Storage::open_in_memory().unwrap();
    storage.upsert_subscription(&sample_sub("sub-c", "ChainSub")).unwrap();
    let n_hk = sample_node("n-hk", "sub-c", "HK", 1.0, "vless", true, &[]);
    let n_tw1 = sample_node("n-tw1", "sub-c", "TW", 1.0, "vless", true, &[]);
    let n_tw2 = sample_node("n-tw2", "sub-c", "TW", 1.0, "vless", true, &[]);
    storage.upsert_node(&n_hk).unwrap();
    storage.upsert_node(&n_tw1).unwrap();
    storage.upsert_node(&n_tw2).unwrap();

    let g_hk = MultiGroup {
        id: "g-hk".into(),
        name: "HK Relay Pool".into(),
        member_node_ids: vec!["n-hk".into()],
        ..Default::default()
    };
    storage.upsert_multi_group(&g_hk).unwrap();

    // Batch set Node & Group targets atomically and capture previous snapshot.
    let target_node = ChainDialerTarget::Node {
        node_id: "n-hk".into(),
    };
    let target_group = ChainDialerTarget::Group {
        group_id: "g-hk".into(),
    };
    let prev = storage
        .set_nodes_chain_dialer_batch(&[
            ("n-tw1".into(), Some(target_node.clone())),
            ("n-tw2".into(), Some(target_group.clone())),
        ])
        .unwrap();
    assert_eq!(
        prev,
        vec![("n-tw1".into(), None), ("n-tw2".into(), None)]
    );

    // Verify get_node, list_nodes, and list_node_summaries all return chain_dialer accurately.
    assert_eq!(
        storage.get_node("n-tw1").unwrap().unwrap().chain_dialer,
        Some(target_node.clone())
    );
    assert_eq!(
        storage.get_node("n-tw2").unwrap().unwrap().chain_dialer,
        Some(target_group.clone())
    );
    let nodes = storage.list_nodes().unwrap();
    assert_eq!(
        nodes.iter().find(|n| n.id == "n-tw1").unwrap().chain_dialer,
        Some(target_node.clone())
    );
    let summaries = storage.list_node_summaries().unwrap();
    assert_eq!(
        summaries.iter().find(|s| s.id == "n-tw1").unwrap().chain_dialer,
        Some(target_node.clone())
    );
    assert_eq!(
        summaries.iter().find(|s| s.id == "n-tw2").unwrap().chain_dialer,
        Some(target_group.clone())
    );
    assert_eq!(
        summaries.iter().find(|s| s.id == "n-hk").unwrap().chain_dialer,
        None
    );

    // Invalid empty target mid-batch must roll back the entire batch atomically.
    let err = storage
        .set_nodes_chain_dialer_batch(&[
            ("n-tw1".into(), None),
            (
                "n-tw2".into(),
                Some(ChainDialerTarget::Node {
                    node_id: "   ".into(),
                }),
            ),
        ])
        .unwrap_err();
    assert!(err.to_string().contains("不能为空"));
    assert_eq!(
        storage.get_node("n-tw1").unwrap().unwrap().chain_dialer,
        Some(target_node.clone())
    );

    // Rollback using captured previous snapshot restores both nodes to None atomically.
    let prev_before_rollback = storage.set_nodes_chain_dialer_batch(&prev).unwrap();
    assert_eq!(
        prev_before_rollback,
        vec![
            ("n-tw1".into(), Some(target_node)),
            ("n-tw2".into(), Some(target_group)),
        ]
    );
    assert_eq!(storage.get_node("n-tw1").unwrap().unwrap().chain_dialer, None);
    assert_eq!(storage.get_node("n-tw2").unwrap().unwrap().chain_dialer, None);

    // rename_node synchronizes both `nodes.name` and `raw_json.name`.
    assert!(storage.rename_node("n-tw1", "TW-HiNet-经HK").unwrap());
    let renamed = storage.get_node("n-tw1").unwrap().unwrap();
    assert_eq!(renamed.name, "TW-HiNet-经HK");
    assert_eq!(
        renamed.raw_config.get("name").and_then(|v| v.as_str()),
        Some("TW-HiNet-经HK")
    );
    assert!(!storage.rename_node("n-missing", "Ghost").unwrap());
    assert!(storage.rename_node("n-tw1", "   ").is_err());
}

#[test]
fn subscription_refreshes_and_merges_preserve_remap_prevent_self_loop_and_clear_deleted_relays() {
    let mut storage = Storage::open_in_memory().unwrap();
    storage.upsert_subscription(&sample_sub("sub-1", "MainSub")).unwrap();
    storage.upsert_subscription(&sample_sub("sub-2", "LandingSub")).unwrap();

    // --- Part A: `replace_subscription_nodes` ---
    let hk_old = sample_vless_node("hk-old", "sub-1", "HK-1", "hk1.example.invalid", 443, "u-hk", "/hk");
    let drop_relay = sample_vless_node("hk-drop", "sub-1", "HK-Drop", "drop.example.invalid", 443, "u-drop", "/drop");
    let mut tw_same = sample_vless_node("tw-same", "sub-1", "TW-Same", "tw1.example.invalid", 443, "u-tw1", "/tw1");
    tw_same.chain_dialer = Some(ChainDialerTarget::Node {
        node_id: "hk-old".into(),
    });
    let mut tw_drop = sample_vless_node("tw-drop", "sub-1", "TW-Drop", "tw2.example.invalid", 443, "u-tw2", "/tw2");
    tw_drop.chain_dialer = Some(ChainDialerTarget::Node {
        node_id: "hk-drop".into(),
    });
    // Two duplicate physical nodes where one points to the other: collapsing them must NOT create self-loop.
    let dup_a = sample_vless_node("dup-a", "sub-1", "JP-Dup-A", "jp.example.invalid", 443, "u-jp", "/jp");
    let mut dup_b = sample_vless_node("dup-b", "sub-1", "JP-Dup-B", "jp.example.invalid", 443, "u-jp", "/jp");
    dup_b.chain_dialer = Some(ChainDialerTarget::Node {
        node_id: "dup-a".into(),
    });

    // Cross-subscription landing node pointing to `hk-old`.
    let mut ext_tw = sample_vless_node("ext-tw", "sub-2", "TW-Ext", "ext.example.invalid", 443, "u-ext", "/ext");
    ext_tw.chain_dialer = Some(ChainDialerTarget::Node {
        node_id: "hk-old".into(),
    });

    for n in [&hk_old, &drop_relay, &tw_same, &tw_drop, &dup_a, &dup_b, &ext_tw] {
        storage.upsert_node(n).unwrap();
    }

    // Refresh `sub-1`: `hk-old` gets renamed ID `hk-new` (same fingerprint), `hk-drop` vanishes,
    // `tw-same` & `tw-drop` keep IDs (incoming `chain_dialer = None`), `dup-a` & `dup-b` collapse into `jp-new`.
    let hk_new = sample_vless_node("hk-new", "sub-1", "HK-1-v2", "hk1.example.invalid", 443, "u-hk", "/hk");
    let tw_same_fresh = sample_vless_node("tw-same", "sub-1", "TW-Same-v2", "tw1.example.invalid", 443, "u-tw1", "/tw1");
    let tw_drop_fresh = sample_vless_node("tw-drop", "sub-1", "TW-Drop-v2", "tw2.example.invalid", 443, "u-tw2", "/tw2");
    let jp_new = sample_vless_node("jp-new", "sub-1", "JP-Merged", "jp.example.invalid", 443, "u-jp", "/jp");

    storage
        .replace_subscription_nodes("sub-1", &[hk_new, tw_same_fresh, tw_drop_fresh, jp_new])
        .expect("replace_subscription_nodes");

    // `tw-same` and cross-sub `ext-tw` both remapped `hk-old -> hk-new`!
    assert_eq!(
        storage.get_node("tw-same").unwrap().unwrap().chain_dialer,
        Some(ChainDialerTarget::Node {
            node_id: "hk-new".into(),
        })
    );
    assert_eq!(
        storage.get_node("ext-tw").unwrap().unwrap().chain_dialer,
        Some(ChainDialerTarget::Node {
            node_id: "hk-new".into(),
        })
    );
    // `tw-drop` pointed to vanished `hk-drop` -> cleared to None.
    assert_eq!(
        storage.get_node("tw-drop").unwrap().unwrap().chain_dialer,
        None
    );
    // `jp-new` collapsed `dup-a` + `dup-b (chain -> dup-a)` -> self-loop prevented -> None.
    assert_eq!(
        storage.get_node("jp-new").unwrap().unwrap().chain_dialer,
        None
    );

    // --- Part B: `update_subscription_nodes_with_mode` (ReplaceLatest & MergeDedup) ---
    // Add duplicate `hk-dup` and point `tw-drop` -> `hk-dup`, plus add `hk-ephemeral` and point `ext-tw` -> `hk-ephemeral`.
    let hk_dup = sample_vless_node("hk-dup", "sub-1", "HK-Dup", "hk1.example.invalid", 443, "u-hk", "/hk");
    let hk_eph = sample_vless_node("hk-eph", "sub-1", "HK-Eph", "eph.example.invalid", 443, "u-eph", "/eph");
    storage.upsert_node(&hk_dup).unwrap();
    storage.upsert_node(&hk_eph).unwrap();
    storage
        .set_nodes_chain_dialer_batch(&[
            (
                "tw-drop".into(),
                Some(ChainDialerTarget::Node {
                    node_id: "hk-dup".into(),
                }),
            ),
            (
                "ext-tw".into(),
                Some(ChainDialerTarget::Node {
                    node_id: "hk-eph".into(),
                }),
            ),
        ])
        .unwrap();

    // ReplaceLatest keeps `hk-new` (reusing exact id), drops `hk-dup` (remapped -> `hk-new`) and `hk-eph` (removed).
    let refresh_in = vec![
        sample_vless_node("hk-new", "sub-1", "HK-1-v3", "hk1.example.invalid", 443, "u-hk", "/hk"),
        sample_vless_node("tw-same", "sub-1", "TW-Same-v3", "tw1.example.invalid", 443, "u-tw1", "/tw1"),
        sample_vless_node("tw-drop", "sub-1", "TW-Drop-v3", "tw2.example.invalid", 443, "u-tw2", "/tw2"),
        sample_vless_node("jp-new", "sub-1", "JP-v3", "jp.example.invalid", 443, "u-jp", "/jp"),
    ];
    let rl_res = storage
        .update_subscription_nodes_with_mode("sub-1", &refresh_in, SubscriptionUpdateMode::ReplaceLatest)
        .expect("ReplaceLatest");
    assert_eq!(rl_res.id_remap.get("hk-dup").map(String::as_str), Some("hk-new"));
    assert_eq!(
        storage.get_node("tw-same").unwrap().unwrap().chain_dialer,
        Some(ChainDialerTarget::Node {
            node_id: "hk-new".into(),
        })
    );
    assert_eq!(
        storage.get_node("tw-drop").unwrap().unwrap().chain_dialer,
        Some(ChainDialerTarget::Node {
            node_id: "hk-new".into(),
        })
    );
    assert_eq!(
        storage.get_node("ext-tw").unwrap().unwrap().chain_dialer,
        None,
        "deleted upstream relay must clear cross-sub chain_dialer"
    );

    // MergeDedup Pass 1 (exact ID) & Pass 2 (fingerprint match with different incoming ID) both preserve chain_dialer.
    let md_in = vec![
        sample_vless_node("tw-same", "sub-1", "TW-Same-Pass1", "tw1.example.invalid", 443, "u-tw1", "/tw1"),
        sample_vless_node("tw-drop-newid", "sub-1", "TW-Drop-Pass2", "tw2.example.invalid", 443, "u-tw2", "/tw2"),
    ];
    storage
        .update_subscription_nodes_with_mode("sub-1", &md_in, SubscriptionUpdateMode::MergeDedup)
        .expect("MergeDedup");
    assert_eq!(
        storage.get_node("tw-same").unwrap().unwrap().chain_dialer,
        Some(ChainDialerTarget::Node {
            node_id: "hk-new".into(),
        })
    );
    assert_eq!(
        storage.get_node("tw-drop").unwrap().unwrap().chain_dialer,
        Some(ChainDialerTarget::Node {
            node_id: "hk-new".into(),
        })
    );

    // --- Part C: `merge_subscriptions_with_policy` ---
    storage.upsert_subscription(&sample_sub("sub-src", "SourceMerge")).unwrap();
    // Duplicate of `jp-new` carrying a `chain_dialer -> hk-new` (while `jp-new` currently has None): must inherit!
    let mut src_jp_dup = sample_vless_node("src-jp", "sub-src", "JP-SrcDup", "jp.example.invalid", 443, "u-jp", "/jp");
    src_jp_dup.chain_dialer = Some(ChainDialerTarget::Node {
        node_id: "hk-new".into(),
    });
    // Duplicate of `hk-new` referenced by `ext-tw`: merging must remap `ext-tw` from `src-hk` -> `hk-new`.
    let src_hk_dup = sample_vless_node("src-hk", "sub-src", "HK-SrcDup", "hk1.example.invalid", 443, "u-hk", "/hk");
    storage.upsert_node(&src_jp_dup).unwrap();
    storage.upsert_node(&src_hk_dup).unwrap();
    storage
        .set_nodes_chain_dialer_batch(&[(
            "ext-tw".into(),
            Some(ChainDialerTarget::Node {
                node_id: "src-hk".into(),
            }),
        )])
        .unwrap();

    let merge_res = storage
        .merge_subscriptions_with_policy(
            "sub-src",
            "sub-1",
            None,
            true,
            false,
            MergeTrafficPolicy::KeepTarget,
        )
        .expect("merge_subscriptions_with_policy");
    assert_eq!(merge_res.deduplicated_count, 2);
    assert_eq!(
        storage.get_node("jp-new").unwrap().unwrap().chain_dialer,
        Some(ChainDialerTarget::Node {
            node_id: "hk-new".into(),
        }),
        "kept node without chain_dialer must inherit from deduplicated source node"
    );
    assert_eq!(
        storage.get_node("ext-tw").unwrap().unwrap().chain_dialer,
        Some(ChainDialerTarget::Node {
            node_id: "hk-new".into(),
        }),
        "referencer pointing to deduplicated source node must remap to kept node"
    );
}

#[test]
fn delete_multi_group_delete_subscription_and_delete_node_cascade_clear_chain_dialers() {
    let storage = Storage::open_in_memory().unwrap();
    storage.upsert_subscription(&sample_sub("sub-relay", "RelaySub")).unwrap();
    storage.upsert_subscription(&sample_sub("sub-land", "LandSub")).unwrap();

    let r1 = sample_node("r1", "sub-relay", "HK", 1.0, "vless", true, &[]);
    let r2 = sample_node("r2", "sub-relay", "HK", 1.0, "vless", true, &[]);
    let l1 = sample_node("l1", "sub-land", "TW", 1.0, "vless", true, &[]);
    let l2 = sample_node("l2", "sub-land", "TW", 1.0, "vless", true, &[]);
    let l3 = sample_node("l3", "sub-land", "TW", 1.0, "vless", true, &[]);
    for n in [&r1, &r2, &l1, &l2, &l3] {
        storage.upsert_node(n).unwrap();
    }

    let g_relay = MultiGroup {
        id: "g-relay".into(),
        name: "HK Relay Group".into(),
        member_node_ids: vec!["r1".into(), "r2".into()],
        active_node_id: Some("r1".into()),
        ..Default::default()
    };
    storage.upsert_multi_group(&g_relay).unwrap();

    storage
        .set_nodes_chain_dialer_batch(&[
            (
                "l1".into(),
                Some(ChainDialerTarget::Group {
                    group_id: "g-relay".into(),
                }),
            ),
            (
                "l2".into(),
                Some(ChainDialerTarget::Node {
                    node_id: "r1".into(),
                }),
            ),
            (
                "l3".into(),
                Some(ChainDialerTarget::Node {
                    node_id: "r2".into(),
                }),
            ),
        ])
        .unwrap();

    // 1. Snapshot group referencers, delete multi-group -> `l1` cleared; verify snapshot restores if needed.
    let grp_refs = storage.list_chain_referencers_for_group("g-relay").unwrap();
    assert_eq!(
        grp_refs,
        vec![(
            "l1".into(),
            Some(ChainDialerTarget::Group {
                group_id: "g-relay".into(),
            }),
        )]
    );
    assert!(storage.delete_multi_group("g-relay").unwrap());
    assert_eq!(storage.get_node("l1").unwrap().unwrap().chain_dialer, None);

    // Re-create a group containing `r1` as active member so `delete_node_with_chain_cleanup` tests group cleanup too.
    let g_use = MultiGroup {
        id: "g-use".into(),
        name: "Active Group".into(),
        member_node_ids: vec!["r1".into(), "r2".into()],
        active_node_id: Some("r1".into()),
        ..Default::default()
    };
    storage.upsert_multi_group(&g_use).unwrap();

    // 2. `delete_node_with_chain_cleanup("r1")` clears `l2.chain_dialer`, removes `r1` from `g-use`, and returns snapshot.
    let affected = storage.delete_node_with_chain_cleanup("r1").unwrap();
    assert_eq!(
        affected,
        vec![(
            "l2".into(),
            Some(ChainDialerTarget::Node {
                node_id: "r1".into(),
            }),
        )]
    );
    assert!(storage.get_node("r1").unwrap().is_none());
    assert_eq!(storage.get_node("l2").unwrap().unwrap().chain_dialer, None);
    let g_use_after = storage.get_multi_group("g-use").unwrap().unwrap();
    assert_eq!(g_use_after.member_node_ids, vec!["r2".to_string()]);
    assert_eq!(g_use_after.active_node_id, None);

    // 3. `delete_subscription("sub-relay")` removes `r2` and cascades NULL onto `l3.chain_dialer`.
    assert!(storage.delete_subscription("sub-relay").unwrap());
    assert_eq!(storage.get_node("l3").unwrap().unwrap().chain_dialer, None);

    // 4. Legacy `delete_node` also cascades chain_dialer cleanup identically.
    let r3 = sample_node("r3", "sub-land", "SG", 1.0, "vless", true, &[]);
    storage.upsert_node(&r3).unwrap();
    storage
        .set_nodes_chain_dialer_batch(&[(
            "l1".into(),
            Some(ChainDialerTarget::Node {
                node_id: "r3".into(),
            }),
        )])
        .unwrap();
    assert!(storage.delete_node("r3").unwrap());
    assert_eq!(storage.get_node("l1").unwrap().unwrap().chain_dialer, None);
}

#[test]
fn ensure_local_chain_clones_subscription_is_idempotent_locked_and_self_healing() {
    let storage = Storage::open_in_memory().unwrap();

    let first = storage.ensure_local_chain_clones_subscription().unwrap();
    assert_eq!(first.id, LOCAL_CHAIN_CLONES_SUB_ID);
    assert_eq!(first.name, LOCAL_CHAIN_CLONES_SUB_NAME);
    assert_eq!(first.kind, SubscriptionKind::Migrated);
    assert_eq!(first.url_or_cmd, LOCAL_CHAIN_CLONES_SUB_URL);
    assert!(first.nodes_locked);
    assert!(first.enabled);

    // Second call is strictly idempotent.
    let second = storage.ensure_local_chain_clones_subscription().unwrap();
    assert_eq!(second, first);

    // Locked clone subscription rejects overwrite refreshes.
    let dummy = sample_node("n-c1", LOCAL_CHAIN_CLONES_SUB_ID, "TW", 1.0, "vless", true, &[]);
    let err = storage
        .update_subscription_nodes_with_mode(
            LOCAL_CHAIN_CLONES_SUB_ID,
            &[dummy],
            SubscriptionUpdateMode::ReplaceLatest,
        )
        .unwrap_err();
    assert!(err.to_string().contains("已锁定节点"));

    // Even if tampered with (`nodes_locked = false`), calling ensure heals protection flags.
    let mut tampered = first.clone();
    tampered.nodes_locked = false;
    tampered.enabled = false;
    storage.upsert_subscription(&tampered).unwrap();
    let healed = storage.ensure_local_chain_clones_subscription().unwrap();
    assert!(healed.nodes_locked);
    assert!(healed.enabled);
    assert_eq!(healed.kind, SubscriptionKind::Migrated);
    assert_eq!(healed.url_or_cmd, LOCAL_CHAIN_CLONES_SUB_URL);
}

#[test]
fn fingerprint_collision_never_inherits_self_loop_in_replace_or_replace_latest() {
    let mut storage = Storage::open_in_memory().unwrap();
    storage
        .upsert_subscription(&sample_sub("sub-fp", "FingerprintSub"))
        .unwrap();

    // Case 1: `replace_subscription_nodes`
    // Surviving `old-1` has no chain_dialer; duplicate-fingerprint `old-2` points to `old-1` and
    // vanishes on refresh. Refreshing with only `old-1` MUST NOT inherit `Node(old-1)` self-loop.
    let old_1 = sample_vless_node("old-1", "sub-fp", "HK-Orig", "fp1.example.invalid", 443, "u-fp1", "/fp1");
    let mut old_2 = sample_vless_node("old-2", "sub-fp", "HK-Dup", "fp1.example.invalid", 443, "u-fp1", "/fp1");
    old_2.chain_dialer = Some(ChainDialerTarget::Node {
        node_id: "old-1".into(),
    });
    storage.upsert_node(&old_1).unwrap();
    storage.upsert_node(&old_2).unwrap();

    let incoming_1 = sample_vless_node("old-1", "sub-fp", "HK-Orig-v2", "fp1.example.invalid", 443, "u-fp1", "/fp1");
    storage
        .replace_subscription_nodes("sub-fp", &[incoming_1])
        .expect("replace_subscription_nodes");
    assert_eq!(
        storage.get_node("old-1").unwrap().unwrap().chain_dialer,
        None,
        "surviving node without chain_dialer must never inherit self-loop from vanished same-fingerprint sibling"
    );

    // Case 2: `update_subscription_nodes_with_mode(ReplaceLatest)` with identical collision pattern.
    let mut old_2_again = sample_vless_node("old-2", "sub-fp", "HK-Dup-Again", "fp1.example.invalid", 443, "u-fp1", "/fp1");
    old_2_again.chain_dialer = Some(ChainDialerTarget::Node {
        node_id: "old-1".into(),
    });
    storage.upsert_node(&old_2_again).unwrap();

    let incoming_rl = sample_vless_node("old-1", "sub-fp", "HK-Orig-v3", "fp1.example.invalid", 443, "u-fp1", "/fp1");
    storage
        .update_subscription_nodes_with_mode(
            "sub-fp",
            &[incoming_rl],
            SubscriptionUpdateMode::ReplaceLatest,
        )
        .expect("ReplaceLatest");
    assert_eq!(
        storage.get_node("old-1").unwrap().unwrap().chain_dialer,
        None,
        "ReplaceLatest must never inherit self-loop onto surviving node on fingerprint collision"
    );

    // Case 3: Genuine new ID replacing a single vanished node with valid upstream still inherits,
    // while a dangling target is cleaned by `clear_dangling_chain_dialers_in_tx`.
    let relay = sample_vless_node("relay-ok", "sub-fp", "SG-Relay", "sg.example.invalid", 443, "u-sg", "/sg");
    let mut old_land = sample_vless_node("land-old", "sub-fp", "TW-Old", "tw.example.invalid", 443, "u-tw", "/tw");
    old_land.chain_dialer = Some(ChainDialerTarget::Node {
        node_id: "relay-ok".into(),
    });
    storage.upsert_node(&relay).unwrap();
    storage.upsert_node(&old_land).unwrap();

    let relay_fresh = sample_vless_node("relay-ok", "sub-fp", "SG-Relay-v2", "sg.example.invalid", 443, "u-sg", "/sg");
    let land_new_id = sample_vless_node("land-new", "sub-fp", "TW-New", "tw.example.invalid", 443, "u-tw", "/tw");
    storage
        .replace_subscription_nodes("sub-fp", &[relay_fresh, land_new_id])
        .expect("replace_subscription_nodes inherits valid chain on new id");
    assert_eq!(
        storage.get_node("land-new").unwrap().unwrap().chain_dialer,
        Some(ChainDialerTarget::Node {
            node_id: "relay-ok".into(),
        })
    );
}

#[test]
fn reconcile_chain_dialer_single_step_remap_prevents_chained_and_swapped_double_rewrite() {
    use super::helpers::reconcile_chain_dialer_on_node_changes_in_tx;
    use std::collections::{HashMap, HashSet};

    let storage = Storage::open_in_memory().unwrap();
    storage
        .upsert_subscription(&sample_sub("sub-rm", "RemapSub"))
        .unwrap();

    for id in ["A", "B", "C", "X", "Y", "D", "land-a", "land-b", "land-x", "land-y", "land-d"] {
        let node = sample_node(id, "sub-rm", "HK", 1.0, "vless", true, &[]);
        storage.upsert_node(&node).unwrap();
    }

    storage
        .set_nodes_chain_dialer_batch(&[
            (
                "land-a".into(),
                Some(ChainDialerTarget::Node {
                    node_id: "A".into(),
                }),
            ),
            (
                "land-b".into(),
                Some(ChainDialerTarget::Node {
                    node_id: "B".into(),
                }),
            ),
            (
                "land-x".into(),
                Some(ChainDialerTarget::Node {
                    node_id: "X".into(),
                }),
            ),
            (
                "land-y".into(),
                Some(ChainDialerTarget::Node {
                    node_id: "Y".into(),
                }),
            ),
            (
                "land-d".into(),
                Some(ChainDialerTarget::Node {
                    node_id: "D".into(),
                }),
            ),
            // Self-loop guard: row `B` currently points to `A`; remapping `A -> B` must clear `B` to None.
            (
                "B".into(),
                Some(ChainDialerTarget::Node {
                    node_id: "A".into(),
                }),
            ),
        ])
        .unwrap();

    // Simultaneous chained remap (`A -> B, B -> C`), swap remap (`X -> Y, Y -> X`), and removal (`D`).
    let mut id_remap = HashMap::new();
    id_remap.insert("A".to_string(), "B".to_string());
    id_remap.insert("B".to_string(), "C".to_string());
    id_remap.insert("X".to_string(), "Y".to_string());
    id_remap.insert("Y".to_string(), "X".to_string());
    let mut removed_ids = HashSet::new();
    removed_ids.insert("D".to_string());

    let tx = storage.conn.unchecked_transaction().unwrap();
    let changed = reconcile_chain_dialer_on_node_changes_in_tx(&tx, &id_remap, &removed_ids)
        .expect("single-step reconcile");
    tx.commit().unwrap();
    assert_eq!(changed, 6);

    // Chained remap: `land-a` MUST land on `B` (NEVER double-rewritten to `C`!), `land-b` -> `C`.
    assert_eq!(
        storage.get_node("land-a").unwrap().unwrap().chain_dialer,
        Some(ChainDialerTarget::Node {
            node_id: "B".into(),
        })
    );
    assert_eq!(
        storage.get_node("land-b").unwrap().unwrap().chain_dialer,
        Some(ChainDialerTarget::Node {
            node_id: "C".into(),
        })
    );
    // Swap remap: `land-x` -> `Y` and `land-y` -> `X` without colliding!
    assert_eq!(
        storage.get_node("land-x").unwrap().unwrap().chain_dialer,
        Some(ChainDialerTarget::Node {
            node_id: "Y".into(),
        })
    );
    assert_eq!(
        storage.get_node("land-y").unwrap().unwrap().chain_dialer,
        Some(ChainDialerTarget::Node {
            node_id: "X".into(),
        })
    );
    // Removed ID cleared to None, and self-loop (`B -> A` with `A -> B`) cleared to None.
    assert_eq!(storage.get_node("land-d").unwrap().unwrap().chain_dialer, None);
    assert_eq!(storage.get_node("B").unwrap().unwrap().chain_dialer, None);
}

#[test]
fn replace_subscription_nodes_preserve_broken_chain_refs_keeps_intent_and_reports_landings() {
    let mut storage = Storage::open_in_memory().unwrap();
    storage
        .upsert_subscription(&sample_sub("sub-front", "FrontSub"))
        .unwrap();
    storage
        .upsert_subscription(&sample_sub("sub-land", "LandSub"))
        .unwrap();

    // Front nodes in `sub-front`:
    // - `hk-drop`: will vanish on refresh
    // - `hk-rename-old`: will change ID to `hk-rename-new` with identical fingerprint
    // - `hk-self-target`: will remap to same ID as a same-sub node that pointed to it (self-loop test)
    let hk_drop = sample_vless_node("hk-drop", "sub-front", "HK-Drop", "drop.example.invalid", 443, "u-drop", "/drop");
    let hk_rename_old = sample_vless_node("hk-rename-old", "sub-front", "HK-Rename", "ren.example.invalid", 443, "u-ren", "/ren");
    let mut same_sub_land = sample_vless_node("same-land", "sub-front", "TW-SameSub", "same.example.invalid", 443, "u-same", "/same");
    same_sub_land.chain_dialer = Some(ChainDialerTarget::Node {
        node_id: "hk-drop".into(),
    });
    storage.upsert_node(&hk_drop).unwrap();
    storage.upsert_node(&hk_rename_old).unwrap();
    storage.upsert_node(&same_sub_land).unwrap();

    // Cross-sub landing nodes in `sub-land`:
    // - `land-broken` points to `hk-drop` (vanishes -> MUST preserve chain intent, NOT downgrade to None!)
    // - `land-remapped` points to `hk-rename-old` (remaps to `hk-rename-new` -> NOT reported as broken!)
    let mut land_broken = sample_vless_node("land-broken", "sub-land", "TW-HiNet", "tw1.example.invalid", 443, "u-tw1", "/tw1");
    land_broken.chain_dialer = Some(ChainDialerTarget::Node {
        node_id: "hk-drop".into(),
    });
    let mut land_remapped = sample_vless_node("land-remapped", "sub-land", "JP-Home", "jp1.example.invalid", 443, "u-jp1", "/jp1");
    land_remapped.chain_dialer = Some(ChainDialerTarget::Node {
        node_id: "hk-rename-old".into(),
    });
    storage.upsert_node(&land_broken).unwrap();
    storage.upsert_node(&land_remapped).unwrap();

    // Refresh `sub-front` with `preserve_broken_chain_refs = true`: `hk-drop` is removed, `hk-rename-old` -> `hk-rename-new`, `same-land` survives.
    let hk_rename_new = sample_vless_node("hk-rename-new", "sub-front", "HK-Rename-v2", "ren.example.invalid", 443, "u-ren", "/ren");
    let same_land_fresh = sample_vless_node("same-land", "sub-front", "TW-SameSub-v2", "same.example.invalid", 443, "u-same", "/same");
    let report = storage
        .replace_subscription_nodes_with_chain_policy(
            "sub-front",
            &[hk_rename_new, same_land_fresh],
            true,
        )
        .expect("replace_subscription_nodes_with_chain_policy(true)");

    assert_eq!(report.node_count, 2);
    // Both cross-sub `land-broken` and same-sub `same-land` MUST preserve their chain_dialer target
    // and appear in `preserved_broken_chain_landing_ids` instead of silently downgrading to direct!
    assert_eq!(
        storage.get_node("land-broken").unwrap().unwrap().chain_dialer,
        Some(ChainDialerTarget::Node {
            node_id: "hk-drop".into(),
        })
    );
    assert_eq!(
        storage.get_node("same-land").unwrap().unwrap().chain_dialer,
        Some(ChainDialerTarget::Node {
            node_id: "hk-drop".into(),
        })
    );
    assert!(
        report
            .preserved_broken_chain_landing_ids
            .contains(&"land-broken".to_string())
    );
    assert!(
        report
            .preserved_broken_chain_landing_ids
            .contains(&"same-land".to_string())
    );
    assert!(
        !report
            .preserved_broken_chain_landing_ids
            .contains(&"land-remapped".to_string())
    );

    // Remapped upstream still resolves seamlessly to the new ID.
    assert_eq!(
        storage.get_node("land-remapped").unwrap().unwrap().chain_dialer,
        Some(ChainDialerTarget::Node {
            node_id: "hk-rename-new".into(),
        })
    );

    // Verify `collect_broken_chain_node_ids` immediately recognizes both preserved broken landings
    // so group selection & watchdog will automatically exclude them until re-bound.
    let all_nodes = storage.list_nodes().unwrap();
    let all_groups = storage.list_multi_groups().unwrap();
    let broken = crate::models::collect_broken_chain_node_ids(&all_nodes, &all_groups);
    assert!(broken.contains("land-broken"));
    assert!(broken.contains("same-land"));
    assert!(!broken.contains("land-remapped"));
}

#[test]
fn schema_v11_to_v12_backfills_legacy_raw_dialer_proxy_and_skips_ambiguous_or_cyclic() {
    let dir = std::env::temp_dir().join(format!(
        "catcloud_v11_v12_backfill_{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("legacy_v11.sqlite");

    // Seed a real v11 database with chain_dialer_target = NULL and raw_json dialer-proxy entries.
    {
        let conn = rusqlite::Connection::open(&db_path).expect("create v11 db");
        conn.execute_batch(
            "
            PRAGMA foreign_keys = ON;
            CREATE TABLE subscriptions (
                id TEXT PRIMARY KEY NOT NULL,
                name TEXT NOT NULL,
                kind TEXT NOT NULL,
                url_or_cmd TEXT NOT NULL,
                refresh_interval_sec INTEGER NOT NULL DEFAULT 3600,
                traffic_used INTEGER NOT NULL DEFAULT 0,
                traffic_total INTEGER NOT NULL DEFAULT 0,
                expires_at TEXT,
                etag TEXT,
                last_ok_at TEXT,
                last_error TEXT,
                enabled INTEGER NOT NULL DEFAULT 1,
                traffic_updated_at TEXT,
                traffic_error TEXT,
                nodes_locked INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
            );
            CREATE TABLE nodes (
                id TEXT PRIMARY KEY NOT NULL,
                sub_id TEXT NOT NULL,
                name TEXT NOT NULL,
                protocol TEXT NOT NULL,
                server TEXT NOT NULL,
                port INTEGER NOT NULL,
                raw_json TEXT NOT NULL,
                region_code TEXT NOT NULL DEFAULT 'UNK',
                multiplier REAL NOT NULL DEFAULT 1.0,
                is_443_native INTEGER NOT NULL DEFAULT 0,
                entry_is_cn INTEGER,
                preaccel_eligible INTEGER NOT NULL DEFAULT 1,
                preaccel_override INTEGER,
                chain_dialer_target TEXT,
                tags_json TEXT NOT NULL DEFAULT '[]',
                enabled INTEGER NOT NULL DEFAULT 1,
                updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                FOREIGN KEY (sub_id) REFERENCES subscriptions(id) ON DELETE CASCADE
            );
            CREATE TABLE multi_groups (
                id TEXT PRIMARY KEY NOT NULL,
                name TEXT NOT NULL,
                mode TEXT NOT NULL,
                match_rules_json TEXT NOT NULL DEFAULT '[]',
                member_node_ids_json TEXT NOT NULL DEFAULT '[]',
                dynamic_filter_json TEXT,
                primary_probe_id TEXT NOT NULL DEFAULT 'builtin_l0',
                hard_gates_json TEXT NOT NULL DEFAULT '[]',
                trigger_rules_json TEXT NOT NULL DEFAULT '[]',
                formula_expr TEXT NOT NULL DEFAULT '',
                fallback_policy TEXT NOT NULL DEFAULT 'best_effort',
                fallback_pool_id TEXT,
                escalated_since TEXT,
                recover_probe_interval_sec INTEGER NOT NULL DEFAULT 120,
                switch_mode TEXT NOT NULL DEFAULT 'auto',
                cooldown_sec INTEGER NOT NULL DEFAULT 90,
                hysteresis_pct REAL NOT NULL DEFAULT 15.0,
                active_node_id TEXT,
                state TEXT NOT NULL DEFAULT 'healthy',
                independent_routing INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE probe_definitions (
                id TEXT PRIMARY KEY NOT NULL,
                name TEXT NOT NULL,
                kind TEXT NOT NULL,
                target_url TEXT NOT NULL,
                method TEXT NOT NULL,
                expected_status INTEGER,
                body_regex TEXT,
                payload_bytes INTEGER,
                timeout_ms INTEGER NOT NULL,
                builtin INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE probe_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                node_id TEXT NOT NULL,
                probe_id TEXT NOT NULL,
                ok INTEGER NOT NULL,
                latency_ms REAL,
                jitter_ms REAL,
                up_mbps REAL,
                down_mbps REAL,
                ip_risk_level TEXT,
                ip_country TEXT,
                status_code INTEGER,
                google_clean INTEGER,
                keepalive_ok INTEGER,
                unlocked_json TEXT NOT NULL DEFAULT '{}',
                error_msg TEXT,
                tested_at TEXT NOT NULL
            );
            CREATE TABLE preaccel_relays (
                id TEXT PRIMARY KEY NOT NULL,
                name TEXT NOT NULL,
                provider TEXT NOT NULL,
                region TEXT NOT NULL,
                server TEXT NOT NULL,
                port INTEGER NOT NULL,
                protocol TEXT NOT NULL,
                password TEXT NOT NULL,
                sni TEXT,
                skip_cert_verify INTEGER NOT NULL DEFAULT 0,
                priority INTEGER NOT NULL DEFAULT 100,
                expires_at TEXT,
                enabled INTEGER NOT NULL DEFAULT 1,
                supports_ipv6 INTEGER NOT NULL DEFAULT 0,
                last_probe_ms REAL,
                last_mbps REAL,
                last_up_mbps REAL,
                last_down_mbps REAL,
                last_direct_up_mbps REAL,
                last_direct_down_mbps REAL,
                last_speed_ref_node TEXT
            );
            CREATE TABLE host_relay_affinity (
                host_key TEXT PRIMARY KEY NOT NULL,
                relay_ids_json TEXT NOT NULL DEFAULT '[]',
                tested_relay_hosts_json TEXT NOT NULL DEFAULT '[]',
                updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
            );
            CREATE TABLE node_instability_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                node_id TEXT NOT NULL,
                event_kind TEXT NOT NULL,
                detail TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );
            INSERT INTO subscriptions (id, name, kind, url_or_cmd) VALUES
                ('sub-1', 'Sub1', 'file', 'local://1'),
                ('sub-2', 'Sub2', 'file', 'local://2');
            INSERT INTO multi_groups (id, name, mode, member_node_ids_json) VALUES
                ('g-front', 'HK-Relay-Pool', 'sticky_best', '[\"n-front\"]');
            INSERT INTO nodes (id, sub_id, name, protocol, server, port, raw_json) VALUES
                ('n-front', 'sub-1', 'FrontHop-VLESS', 'vless', '198.51.100.10', 443,
                 '{\"name\":\"FrontHop-VLESS\",\"type\":\"vless\",\"server\":\"198.51.100.10\",\"port\":443}'),
                ('n-land-hyphen', 'sub-1', 'Landing-SS', 'ss', '203.0.113.20', 8443,
                 '{\"name\":\"Landing-SS\",\"type\":\"ss\",\"server\":\"203.0.113.20\",\"port\":8443,\"dialer-proxy\":\"FrontHop-VLESS\"}'),
                ('n-land-underscore', 'sub-1', 'Landing-Under', 'ss', '203.0.113.21', 8443,
                 '{\"name\":\"Landing-Under\",\"type\":\"ss\",\"server\":\"203.0.113.21\",\"port\":8443,\"dialer_proxy\":\"FrontHop-VLESS\"}'),
                ('n-land-group', 'sub-2', 'Landing-ViaGroup', 'ss', '203.0.113.22', 8443,
                 '{\"name\":\"Landing-ViaGroup\",\"type\":\"ss\",\"server\":\"203.0.113.22\",\"port\":8443,\"dialer-proxy\":\"HK-Relay-Pool\"}'),
                ('n-dup-a', 'sub-1', 'DupFront', 'ss', '198.51.100.11', 443,
                 '{\"name\":\"DupFront\",\"type\":\"ss\"}'),
                ('n-dup-b', 'sub-1', 'DupFront', 'ss', '198.51.100.12', 443,
                 '{\"name\":\"DupFront\",\"type\":\"ss\"}'),
                ('n-ambig', 'sub-1', 'Landing-Ambig', 'ss', '203.0.113.23', 8443,
                 '{\"name\":\"Landing-Ambig\",\"type\":\"ss\",\"dialer-proxy\":\"DupFront\"}'),
                ('n-missing', 'sub-1', 'Landing-Missing', 'ss', '203.0.113.24', 8443,
                 '{\"name\":\"Landing-Missing\",\"type\":\"ss\",\"dialer-proxy\":\"NoSuchRelay\"}'),
                ('n-cyc-a', 'sub-1', 'CycA', 'ss', '203.0.113.25', 8443,
                 '{\"name\":\"CycA\",\"type\":\"ss\",\"dialer-proxy\":\"CycB\"}'),
                ('n-cyc-b', 'sub-1', 'CycB', 'ss', '203.0.113.26', 8443,
                 '{\"name\":\"CycB\",\"type\":\"ss\",\"dialer-proxy\":\"CycA\"}'),
                ('n-direct', 'sub-1', 'DirectNode', 'ss', '203.0.113.27', 8443,
                 '{\"name\":\"DirectNode\",\"type\":\"ss\",\"dialer-proxy\":\"DIRECT\"}');
            PRAGMA user_version = 11;
            ",
        )
        .expect("seed v11 db");
    }

    let storage = Storage::open(&db_path).expect("migrate v11 -> current");
    assert_eq!(CURRENT_SCHEMA_VERSION, 13);
    assert_eq!(storage.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);

    assert_eq!(
        storage.get_node("n-land-hyphen").unwrap().unwrap().chain_dialer,
        Some(ChainDialerTarget::Node { node_id: "n-front".into() })
    );
    assert_eq!(
        storage.get_node("n-land-underscore").unwrap().unwrap().chain_dialer,
        Some(ChainDialerTarget::Node { node_id: "n-front".into() })
    );
    assert_eq!(
        storage.get_node("n-land-group").unwrap().unwrap().chain_dialer,
        Some(ChainDialerTarget::Group { group_id: "g-front".into() })
    );
    assert_eq!(storage.get_node("n-ambig").unwrap().unwrap().chain_dialer, None);
    assert_eq!(storage.get_node("n-missing").unwrap().unwrap().chain_dialer, None);
    assert_eq!(storage.get_node("n-direct").unwrap().unwrap().chain_dialer, None);
    // For the 2-node cycle, neither edge may be persisted (both remain None while raw_json stays untouched).
    let cyc_a = storage.get_node("n-cyc-a").unwrap().unwrap().chain_dialer;
    let cyc_b = storage.get_node("n-cyc-b").unwrap().unwrap().chain_dialer;
    assert!(
        cyc_a.is_none() && cyc_b.is_none(),
        "v12 backfill must reject both edges of a 2-node cycle, got a={cyc_a:?}, b={cyc_b:?}"
    );
    // Successfully backfilled rows must have raw_json dialer keys stripped so subsequent
    // clears/deletes can never resurrect stale raw_config["dialer-proxy"].
    assert_eq!(
        storage.get_node("n-land-hyphen").unwrap().unwrap().legacy_raw_dialer_proxy(),
        None
    );
    assert_eq!(
        storage.get_node("n-land-underscore").unwrap().unwrap().legacy_raw_dialer_proxy(),
        None
    );
    assert_eq!(
        storage.get_node("n-land-group").unwrap().unwrap().legacy_raw_dialer_proxy(),
        None
    );

    // NodeSummary projects legacy_dialer_proxy for unbackfilled ambiguous/missing legacy nodes,
    // while ignoring DIRECT.
    let summaries = storage.list_node_summaries().unwrap();
    let s_missing = summaries.iter().find(|s| s.id == "n-missing").unwrap();
    assert_eq!(s_missing.legacy_dialer_proxy.as_deref(), Some("NoSuchRelay"));
    assert!(s_missing.has_effective_chain_dialer());
    assert!(!s_missing.should_apply_preaccel(true));
    let s_direct = summaries.iter().find(|s| s.id == "n-direct").unwrap();
    assert_eq!(s_direct.legacy_dialer_proxy, None);
    assert!(!s_direct.has_effective_chain_dialer());

    // Clearing chain_dialer must also strip raw_json["dialer-proxy"] / dialer_proxy so it never resurrects!
    storage
        .set_nodes_chain_dialer_batch(&[
            ("n-land-hyphen".into(), None),
            ("n-land-underscore".into(), None),
        ])
        .unwrap();
    let cleared_h = storage.get_node("n-land-hyphen").unwrap().unwrap();
    assert_eq!(cleared_h.chain_dialer, None);
    assert_eq!(cleared_h.legacy_raw_dialer_proxy(), None);
    assert!(!cleared_h.has_effective_chain_dialer());
    let cleared_u = storage.get_node("n-land-underscore").unwrap().unwrap();
    assert_eq!(cleared_u.chain_dialer, None);
    assert_eq!(cleared_u.legacy_raw_dialer_proxy(), None);

    drop(storage);
    // Reopen at v12 MUST remain idempotent and NOT resurrect cleared nodes.
    let storage2 = Storage::open(&db_path).expect("reopen v12 db");
    let cleared_after_reopen = storage2.get_node("n-land-hyphen").unwrap().unwrap();
    assert_eq!(cleared_after_reopen.chain_dialer, None);
    assert!(!cleared_after_reopen.has_effective_chain_dialer());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn subscription_import_and_refresh_backfill_legacy_dialer_while_preserving_user_override() {
    let mut storage = Storage::open_in_memory().unwrap();
    storage
        .upsert_subscription(&sample_sub("sub-clash", "Clash-Sub"))
        .unwrap();

    let yaml = r#"
proxies:
  - name: FrontHop-VLESS
    type: vless
    server: 198.51.100.10
    port: 443
    uuid: 00000000-0000-4000-8000-000000000001
    tls: true
  - name: AltFront-VLESS
    type: vless
    server: 198.51.100.11
    port: 443
    uuid: 00000000-0000-4000-8000-000000000002
    tls: true
  - name: Landing-SS-NonCN
    type: ss
    server: 203.0.113.20
    port: 8443
    cipher: aes-256-gcm
    password: secret
    dialer-proxy: FrontHop-VLESS
"#;
    let parsed = crate::subscription::parser::parse_subscription_payload("sub-clash", yaml.as_bytes(), None)
        .expect("parse clash yaml");
    let report = storage
        .replace_subscription_nodes_with_chain_policy("sub-clash", &parsed.nodes, true)
        .expect("import clash yaml nodes");
    assert_eq!(report.node_count, 3);

    let all = storage.list_nodes().unwrap();
    let front = all.iter().find(|n| n.name == "FrontHop-VLESS").unwrap();
    let alt_front = all.iter().find(|n| n.name == "AltFront-VLESS").unwrap();
    let landing = all.iter().find(|n| n.name == "Landing-SS-NonCN").unwrap();
    assert_eq!(
        landing.chain_dialer,
        Some(ChainDialerTarget::Node {
            node_id: front.id.clone(),
        }),
        "importing standard Clash YAML with dialer-proxy must automatically populate chain_dialer_target"
    );

    // User manually rebinds landing -> AltFront-VLESS; subsequent subscription refresh must preserve it!
    storage
        .set_nodes_chain_dialer_batch(&[(
            landing.id.clone(),
            Some(ChainDialerTarget::Node {
                node_id: alt_front.id.clone(),
            }),
        )])
        .unwrap();
    storage
        .replace_subscription_nodes_with_chain_policy("sub-clash", &parsed.nodes, true)
        .expect("refresh clash yaml nodes");
    let landing_after_refresh = storage.get_node(&landing.id).unwrap().unwrap();
    assert_eq!(
        landing_after_refresh.chain_dialer,
        Some(ChainDialerTarget::Node {
            node_id: alt_front.id.clone(),
        }),
        "subscription refresh must preserve user's manual chain_dialer binding"
    );
}

#[test]
fn legacy_chain_no_zombie_resurrection_on_group_delete_rebind_clear_and_rollback() {
    let mut storage = Storage::open_in_memory().unwrap();
    storage
        .upsert_subscription(&sample_sub("sub-z", "ZombieGuard"))
        .unwrap();

    // (a) Group delete must NOT resurrect legacy raw_config["dialer-proxy"].
    let front_a = sample_vless_node("f-a", "sub-z", "FrontA", "fa.example.invalid", 443, "u-fa", "/fa");
    let front_b = sample_vless_node("f-b", "sub-z", "FrontB", "fb.example.invalid", 443, "u-fb", "/fb");
    storage.upsert_node(&front_a).unwrap();
    storage.upsert_node(&front_b).unwrap();

    let hk_pool = MultiGroup {
        id: "g-hk-pool".into(),
        name: "HK-Pool".into(),
        mode: MultiGroupMode::StickyBest,
        member_node_ids: vec!["f-a".into()],
        active_node_id: Some("f-a".into()),
        ..Default::default()
    };
    storage.upsert_multi_group(&hk_pool).unwrap();

    let mut land_grp = sample_vless_node("land-grp", "sub-z", "Land-Grp", "lg.example.invalid", 8443, "u-lg", "/lg");
    land_grp.raw_config["dialer-proxy"] = serde_json::json!("HK-Pool");
    storage.upsert_nodes_batch(&[land_grp]).unwrap();
    assert_eq!(
        storage.get_node("land-grp").unwrap().unwrap().chain_dialer,
        Some(ChainDialerTarget::Group {
            group_id: "g-hk-pool".into(),
        })
    );
    storage.delete_multi_group("g-hk-pool").unwrap();
    let after_del = storage.get_node("land-grp").unwrap().unwrap();
    assert_eq!(after_del.chain_dialer, None);
    assert_eq!(after_del.legacy_raw_dialer_proxy(), None);
    assert!(!after_del.has_effective_chain_dialer());

    // (b) Rebind legacy node (FrontA -> FrontB), then drop FrontB with preserve_broken=false:
    // must clear cleanly to direct instead of resurrecting FrontA.
    let mut land_rebind = sample_vless_node("land-rb", "sub-z", "Land-Rebind", "lrb.example.invalid", 8443, "u-lrb", "/lrb");
    land_rebind.raw_config["dialer-proxy"] = serde_json::json!("FrontA");
    storage.upsert_nodes_batch(&[land_rebind]).unwrap();
    assert_eq!(
        storage.get_node("land-rb").unwrap().unwrap().chain_dialer,
        Some(ChainDialerTarget::Node {
            node_id: "f-a".into(),
        })
    );
    storage
        .set_nodes_chain_dialer_batch(&[(
            "land-rb".into(),
            Some(ChainDialerTarget::Node {
                node_id: "f-b".into(),
            }),
        )])
        .unwrap();
    // Refresh sub-z without FrontB and with preserve_broken=false.
    let land_rb_fresh = sample_vless_node("land-rb", "sub-z", "Land-Rebind", "lrb.example.invalid", 8443, "u-lrb", "/lrb");
    storage
        .replace_subscription_nodes_with_chain_policy("sub-z", &[front_a.clone(), land_rb_fresh], false)
        .unwrap();
    let after_drop = storage.get_node("land-rb").unwrap().unwrap();
    assert_eq!(after_drop.chain_dialer, None);
    assert_eq!(after_drop.legacy_raw_dialer_proxy(), None);
    assert!(!after_drop.has_effective_chain_dialer());

    // (c) User explicitly clears a Clash YAML chained node -> subsequent refresh carrying the
    // upstream dialer-proxy must respect the `'none'` cleared sentinel and stay direct.
    let yaml = r#"
proxies:
  - name: FrontHop-Keep
    type: vless
    server: 198.51.100.10
    port: 443
    uuid: 00000000-0000-4000-8000-000000000010
    tls: true
  - name: Land-UserCleared
    type: ss
    server: 203.0.113.30
    port: 8443
    cipher: aes-256-gcm
    password: secret
    dialer-proxy: FrontHop-Keep
"#;
    storage
        .upsert_subscription(&sample_sub("sub-clr", "ClearSub"))
        .unwrap();
    let parsed = crate::subscription::parser::parse_subscription_payload("sub-clr", yaml.as_bytes(), None)
        .expect("parse yaml");
    storage
        .replace_subscription_nodes_with_chain_policy("sub-clr", &parsed.nodes, true)
        .unwrap();
    let land_id = storage
        .list_nodes()
        .unwrap()
        .into_iter()
        .find(|n| n.name == "Land-UserCleared")
        .unwrap()
        .id;
    assert!(storage.get_node(&land_id).unwrap().unwrap().chain_dialer.is_some());

    let snapshots = storage
        .set_nodes_chain_dialer_batch_with_rollback(&[(land_id.clone(), None)])
        .unwrap();
    assert_eq!(snapshots.len(), 1);
    assert_eq!(storage.get_node(&land_id).unwrap().unwrap().chain_dialer, None);

    // Refresh via both replace_subscription_nodes_with_chain_policy and update_subscription_nodes_with_mode.
    storage
        .replace_subscription_nodes_with_chain_policy("sub-clr", &parsed.nodes, true)
        .unwrap();
    let after_refresh_1 = storage.get_node(&land_id).unwrap().unwrap();
    assert_eq!(after_refresh_1.chain_dialer, None);
    assert!(!after_refresh_1.has_effective_chain_dialer());

    storage
        .update_subscription_nodes_with_mode(
            "sub-clr",
            &parsed.nodes,
            super::SubscriptionUpdateMode::ReplaceLatest,
        )
        .unwrap();
    let after_refresh_2 = storage.get_node(&land_id).unwrap().unwrap();
    assert_eq!(after_refresh_2.chain_dialer, None);
    assert!(!after_refresh_2.has_effective_chain_dialer());

    // (d) Rollback snapshot restores original unbackfilled raw_json["dialer-proxy"] verbatim.
    let mut unbackfilled = sample_vless_node("land-unbf", "sub-z", "Land-Unbf", "lu.example.invalid", 8443, "u-lu", "/lu");
    unbackfilled.raw_config["dialer-proxy"] = serde_json::json!("MissingUpstream");
    storage.upsert_node(&unbackfilled).unwrap();
    assert_eq!(
        storage.get_node("land-unbf").unwrap().unwrap().legacy_raw_dialer_proxy(),
        Some("MissingUpstream")
    );
    let rb_snaps = storage
        .set_nodes_chain_dialer_batch_with_rollback(&[("land-unbf".into(), None)])
        .unwrap();
    assert_eq!(
        storage.get_node("land-unbf").unwrap().unwrap().legacy_raw_dialer_proxy(),
        None
    );
    storage
        .restore_nodes_chain_dialer_snapshots(&rb_snaps)
        .unwrap();
    let restored = storage.get_node("land-unbf").unwrap().unwrap();
    assert_eq!(restored.chain_dialer, None);
    assert_eq!(restored.legacy_raw_dialer_proxy(), Some("MissingUpstream"));

    // (e) Updating a cleared node via `upsert_node` (e.g. `set_nodes_preaccel_override`) must NOT
    // wipe the `'none'` sentinel; subsequent subscription refresh must stay direct.
    let mut cleared_node = storage.get_node(&land_id).unwrap().unwrap();
    cleared_node.preaccel_override = Some(true);
    storage.upsert_node(&cleared_node).unwrap();
    assert_eq!(
        storage.get_node(&land_id).unwrap().unwrap().preaccel_override,
        Some(true)
    );
    storage
        .update_subscription_nodes_with_mode(
            "sub-clr",
            &parsed.nodes,
            super::SubscriptionUpdateMode::ReplaceLatest,
        )
        .unwrap();
    let after_override_refresh = storage.get_node(&land_id).unwrap().unwrap();
    assert_eq!(after_override_refresh.chain_dialer, None);
    assert!(!after_override_refresh.has_effective_chain_dialer());
    assert_eq!(after_override_refresh.preaccel_override, Some(true));
    storage
        .replace_subscription_nodes_with_chain_policy("sub-clr", &parsed.nodes, true)
        .unwrap();
    let after_replace_refresh = storage.get_node(&land_id).unwrap().unwrap();
    assert_eq!(after_replace_refresh.chain_dialer, None);
    assert!(!after_replace_refresh.has_effective_chain_dialer());

    // (f) `ReplaceLatest` with a brand-new incoming node ID matching the fingerprint of a deleted
    // user-cleared node must inherit the `'none'` sentinel captured BEFORE `DELETE FROM nodes`.
    let mut replaced_nodes = parsed.nodes.clone();
    for n in &mut replaced_nodes {
        if n.name == "Land-UserCleared" {
            n.id = "land-brand-new-id".into();
        }
    }
    // Insert a duplicate-fingerprint node with a different ID so ReplaceLatest re-assigns IDs cleanly.
    storage
        .update_subscription_nodes_with_mode(
            "sub-clr",
            &replaced_nodes,
            super::SubscriptionUpdateMode::ReplaceLatest,
        )
        .unwrap();
    let refreshed_land = storage
        .list_nodes()
        .unwrap()
        .into_iter()
        .find(|n| n.name == "Land-UserCleared")
        .unwrap();
    assert_eq!(refreshed_land.chain_dialer, None);
    assert!(!refreshed_land.has_effective_chain_dialer());
}

#[test]
fn delayed_cross_sub_and_group_creation_backfill_and_preexisting_broken_chain_non_blocking() {
    let mut storage = Storage::open_in_memory().unwrap();
    storage
        .upsert_subscription(&sample_sub("sub-land", "LandSub"))
        .unwrap();
    storage
        .upsert_subscription(&sample_sub("sub-front", "FrontSub"))
        .unwrap();
    storage
        .upsert_subscription(&sample_sub("sub-bad", "BadLegacySub"))
        .unwrap();

    // Seed a pre-existing broken 2-node legacy cycle in an unrelated subscription.
    let mut bad_a = sample_vless_node("bad-a", "sub-bad", "BadA", "ba.example.invalid", 8443, "u-ba", "/ba");
    bad_a.raw_config["dialer-proxy"] = serde_json::json!("BadB");
    let mut bad_b = sample_vless_node("bad-b", "sub-bad", "BadB", "bb.example.invalid", 8443, "u-bb", "/bb");
    bad_b.raw_config["dialer-proxy"] = serde_json::json!("BadA");
    storage.upsert_node(&bad_a).unwrap();
    storage.upsert_node(&bad_b).unwrap();

    // (a) Import landing subscription BEFORE front subscription arrives -> initially unresolved + warning.
    let mut land_cross = sample_vless_node("land-cross", "sub-land", "Land-Cross", "lc.example.invalid", 8443, "u-lc", "/lc");
    land_cross.raw_config["dialer-proxy"] = serde_json::json!("DelayedFront");
    let mut land_group = sample_vless_node("land-gdelay", "sub-land", "Land-GDelay", "lgd.example.invalid", 8443, "u-lgd", "/lgd");
    land_group.raw_config["dialer-proxy"] = serde_json::json!("DelayedGroup");
    let report1 = storage
        .replace_subscription_nodes_with_chain_policy("sub-land", &[land_cross, land_group], true)
        .unwrap();
    assert_eq!(storage.get_node("land-cross").unwrap().unwrap().chain_dialer, None);
    assert!(
        !report1.backfill_warnings.is_empty(),
        "unresolved legacy targets should surface backfill warnings"
    );

    // Now import front subscription (also carrying a valid 2-hop C->B->A chain and an over-depth 3-hop D->C->B->A).
    let hop_a = sample_vless_node("hop-a", "sub-front", "HopA", "ha.example.invalid", 443, "u-ha", "/ha");
    let mut hop_b = sample_vless_node("hop-b", "sub-front", "HopB", "hb.example.invalid", 443, "u-hb", "/hb");
    hop_b.raw_config["dialer-proxy"] = serde_json::json!("HopA");
    let mut hop_c = sample_vless_node("hop-c", "sub-front", "HopC", "hc.example.invalid", 443, "u-hc", "/hc");
    hop_c.raw_config["dialer-proxy"] = serde_json::json!("HopB");
    let mut hop_d = sample_vless_node("hop-d", "sub-front", "HopD", "hd.example.invalid", 443, "u-hd", "/hd");
    hop_d.raw_config["dialer-proxy"] = serde_json::json!("HopC");
    let delayed_front = sample_vless_node("delayed-f", "sub-front", "DelayedFront", "df.example.invalid", 443, "u-df", "/df");

    storage
        .replace_subscription_nodes_with_chain_policy(
            "sub-front",
            &[hop_a, hop_b, hop_c, hop_d, delayed_front],
            true,
        )
        .unwrap();

    // Scoped backfill on `sub-front` refresh MUST NOT cross-mutate unselected `sub-land` nodes.
    assert_eq!(
        storage.get_node("land-cross").unwrap().unwrap().chain_dialer,
        None,
        "refreshing sub-front must not mutate legacy nodes in unrelated sub-land"
    );
    // Valid 2-hop chain C->B->A inside `sub-front` backfills cleanly; 3-hop D is rejected (stays None).
    assert_eq!(
        storage.get_node("hop-b").unwrap().unwrap().chain_dialer,
        Some(ChainDialerTarget::Node {
            node_id: "hop-a".into(),
        })
    );
    assert_eq!(
        storage.get_node("hop-c").unwrap().unwrap().chain_dialer,
        Some(ChainDialerTarget::Node {
            node_id: "hop-b".into(),
        })
    );
    assert_eq!(storage.get_node("hop-d").unwrap().unwrap().chain_dialer, None);

    // Explicit global backfill (or refreshing `sub-land` itself) now promotes `land-cross`
    // automatically despite the pre-existing BadA<->BadB cycle!
    storage.backfill_legacy_chain_dialers(None).unwrap();
    assert_eq!(
        storage.get_node("land-cross").unwrap().unwrap().chain_dialer,
        Some(ChainDialerTarget::Node {
            node_id: "delayed-f".into(),
        })
    );

    // (b) Creating `DelayedGroup` afterwards triggers transactional backfill for `land-gdelay`.
    let grp = MultiGroup {
        id: "g-delayed".into(),
        name: "DelayedGroup".into(),
        mode: MultiGroupMode::StickyBest,
        member_node_ids: vec!["delayed-f".into()],
        active_node_id: Some("delayed-f".into()),
        ..Default::default()
    };
    storage.upsert_multi_group(&grp).unwrap();
    assert_eq!(
        storage.get_node("land-gdelay").unwrap().unwrap().chain_dialer,
        Some(ChainDialerTarget::Group {
            group_id: "g-delayed".into(),
        })
    );

    // (c) Unrelated healthy manual chain edit succeeds even while BadA<->BadB remains in DB.
    let all_nodes = storage.list_nodes().unwrap();
    let all_groups = storage.list_multi_groups().unwrap();
    crate::models::validate_chain_dialer_bindings(
        &all_nodes,
        &all_groups,
        &["land-cross".to_string()],
        Some(&ChainDialerTarget::Node {
            node_id: "hop-a".to_string(),
        }),
    )
    .expect("unrelated healthy binding must NOT be blocked by pre-existing bad cycle");
}

#[test]
fn update_subscription_settings_upgrades_migrated_to_url_on_http_link_and_heals_legacy_rows() {
    let mut storage = Storage::open_in_memory().expect("open in-memory db");
    let migrated_sub = SubscriptionRecord {
        id: "migrated-sub-1".into(),
        name: "Migrated Airport".into(),
        kind: SubscriptionKind::Migrated,
        url_or_cmd: "C:\\legacy\\profile.yaml".into(),
        refresh_interval_sec: 0,
        traffic_used_bytes: 0,
        traffic_total_bytes: 0,
        expires_at: None,
        etag: Some("\"old-etag\"".into()),
        last_ok_at: None,
        last_error: Some("old err".into()),
        enabled: true,
        traffic_updated_at: None,
        traffic_error: Some("old traffic err".into()),
        nodes_locked: false,
    };
    storage.upsert_subscription(&migrated_sub).unwrap();
    let node = sample_node("n-mig-1", "migrated-sub-1", "TW", 1.0, "trojan", false, &[]);
    storage.upsert_nodes_batch(&[node]).unwrap();

    // 1. Updating a migrated sub with a local path keeps kind=migrated.
    let (still_mig, changed) = storage
        .update_subscription_settings(
            "migrated-sub-1",
            None,
            Some("C:\\legacy\\profile2.yaml"),
            None,
        )
        .unwrap();
    assert!(changed);
    assert_eq!(still_mig.kind, SubscriptionKind::Migrated);

    // 2. Providing a valid https:// URL upgrades kind=migrated -> url, clears stale errors,
    //    and preserves existing nodes.
    let (upgraded, changed_url) = storage
        .update_subscription_settings(
            "migrated-sub-1",
            None,
            Some("https://example.com/sub?token=abc"),
            None,
        )
        .unwrap();
    assert!(changed_url);
    assert_eq!(upgraded.kind, SubscriptionKind::Url);
    assert_eq!(upgraded.url_or_cmd, "https://example.com/sub?token=abc");
    assert!(upgraded.etag.is_none());
    assert!(upgraded.last_error.is_none());
    assert!(upgraded.traffic_error.is_none());
    assert_eq!(storage.list_nodes().unwrap().len(), 1);

    // 3. ProcessAdapter with http:// controller URL MUST NEVER be upgraded to kind=url.
    let proc_sub = SubscriptionRecord {
        id: "proc-adapter-1".into(),
        name: "External Mihomo".into(),
        kind: SubscriptionKind::ProcessAdapter,
        url_or_cmd: "http://127.0.0.1:9090".into(),
        ..migrated_sub.clone()
    };
    storage.upsert_subscription(&proc_sub).unwrap();
    let (proc_updated, proc_changed) = storage
        .update_subscription_settings(
            "proc-adapter-1",
            None,
            Some("http://127.0.0.1:9091"),
            None,
        )
        .unwrap();
    assert!(proc_changed);
    assert_eq!(proc_updated.kind, SubscriptionKind::ProcessAdapter);
    assert_eq!(proc_updated.url_or_cmd, "http://127.0.0.1:9091");

    // 4. Legacy dirty row (kind=migrated already holding https:// URL from an older CLI version):
    //    both `promote_migrated_subscription_to_url_if_http` and idempotent `update_subscription_settings`
    //    must heal it to kind=url.
    let legacy_dirty = SubscriptionRecord {
        id: "migrated-legacy-http".into(),
        name: "Legacy Dirty".into(),
        kind: SubscriptionKind::Migrated,
        url_or_cmd: "  https://example.org/legacy  ".into(),
        ..migrated_sub.clone()
    };
    storage.upsert_subscription(&legacy_dirty).unwrap();
    let healed = storage
        .promote_migrated_subscription_to_url_if_http("migrated-legacy-http")
        .unwrap()
        .expect("legacy migrated sub with https url must self-heal");
    assert_eq!(healed.kind, SubscriptionKind::Url);
    assert_eq!(healed.url_or_cmd, "https://example.org/legacy");

    let legacy_dirty2 = SubscriptionRecord {
        id: "migrated-legacy-http-2".into(),
        name: "Legacy Dirty 2".into(),
        kind: SubscriptionKind::Migrated,
        url_or_cmd: "https://example.org/legacy2".into(),
        ..migrated_sub.clone()
    };
    storage.upsert_subscription(&legacy_dirty2).unwrap();
    let (healed2, url_changed2) = storage
        .update_subscription_settings(
            "migrated-legacy-http-2",
            None,
            Some("https://example.org/legacy2"),
            None,
        )
        .unwrap();
    assert!(!url_changed2);
    assert_eq!(healed2.kind, SubscriptionKind::Url);

    // 5. Managed local-chain-clones subscription must reject URL tampering.
    storage.ensure_local_chain_clones_subscription().unwrap();
    assert!(
        storage
            .update_subscription_settings(
                crate::models::LOCAL_CHAIN_CLONES_SUB_ID,
                None,
                Some("https://example.com/hijack"),
                None,
            )
            .is_err()
    );
}

#[test]
fn unlock_host_affinity_and_clear_direct_verified_is_atomic_and_preserves_geoip_flags() {
    let mut storage = Storage::open_in_memory().unwrap();
    storage
        .upsert_subscription(&sample_sub("sub-unlock", "Unlock Sub"))
        .unwrap();

    // Target host has:
    // - n-direct: non-UDP with entry_is_cn = 2 (direct_verified) -> MUST clear to NULL
    // - n-cn:     non-UDP with entry_is_cn = 1 (GeoIP CN)        -> MUST stay 1
    // - n-os:     non-UDP with entry_is_cn = 0 (GeoIP overseas)  -> MUST stay 0
    // - n-udp:    hysteria2 with entry_is_cn = 2                 -> MUST stay 2 (UDP excluded)
    // Unrelated host has:
    // - n-other:  non-UDP with entry_is_cn = 2 on other host     -> MUST stay 2
    let mut n_direct = sample_node("n-direct", "sub-unlock", "HK", 1.0, "vless", false, &[]);
    n_direct.server = " [Unlock.Example.Test.] ".to_string();
    n_direct.port = 8443;

    let mut n_cn = sample_node("n-cn", "sub-unlock", "HK", 1.0, "trojan", true, &[]);
    n_cn.server = "unlock.example.test".to_string();
    n_cn.port = 443;
    n_cn.entry_is_cn = Some(true);

    let mut n_os = sample_node("n-os", "sub-unlock", "HK", 1.0, "vmess", true, &[]);
    n_os.server = "UNLOCK.EXAMPLE.TEST".to_string();
    n_os.port = 443;
    n_os.entry_is_cn = Some(false);

    let mut n_udp = sample_node("n-udp", "sub-unlock", "HK", 1.0, "hysteria2", true, &[]);
    n_udp.server = "unlock.example.test".to_string();
    n_udp.port = 443;

    let mut n_other = sample_node("n-other", "sub-unlock", "JP", 1.0, "vless", false, &[]);
    n_other.server = "other.example.test".to_string();
    n_other.port = 8443;

    storage
        .upsert_nodes_batch(&[n_direct, n_cn, n_os, n_udp, n_other])
        .unwrap();

    // Mark direct_verified (`entry_is_cn = 2`) for n-direct, n-other, and force raw SQL `2` on n-udp
    // while keeping n-cn = 1 and n-os = 0.
    storage
        .conn
        .execute(
            "UPDATE nodes SET entry_is_cn = 2 WHERE id IN ('n-direct', 'n-udp', 'n-other')",
            [],
        )
        .unwrap();
    storage
        .conn
        .execute("UPDATE nodes SET entry_is_cn = 1 WHERE id = 'n-cn'", [])
        .unwrap();
    storage
        .conn
        .execute("UPDATE nodes SET entry_is_cn = 0 WHERE id = 'n-os'", [])
        .unwrap();

    storage
        .upsert_host_relay_affinity(
            "unlock.example.test",
            &["relay-a".to_string()],
            &["192.0.2.10".to_string()],
        )
        .unwrap();
    storage
        .upsert_host_relay_affinity(
            "other.example.test",
            &["relay-a".to_string()],
            &["192.0.2.10".to_string()],
        )
        .unwrap();

    let (aff_deleted, cleared_count) = storage
        .unlock_host_affinity_and_clear_direct_verified("UNLOCK.EXAMPLE.TEST.")
        .unwrap();
    assert!(aff_deleted);
    assert_eq!(cleared_count, 1);
    assert!(
        storage
            .get_host_relay_affinity("unlock.example.test")
            .unwrap()
            .is_none()
    );
    assert!(
        storage
            .get_host_relay_affinity("other.example.test")
            .unwrap()
            .is_some()
    );

    let read_raw_entry_is_cn = |id: &str| -> Option<i64> {
        storage
            .conn
            .query_row(
                "SELECT entry_is_cn FROM nodes WHERE id = ?1",
                params![id],
                |row| row.get::<_, Option<i64>>(0),
            )
            .unwrap()
    };
    assert_eq!(read_raw_entry_is_cn("n-direct"), None);
    assert_eq!(read_raw_entry_is_cn("n-cn"), Some(1));
    assert_eq!(read_raw_entry_is_cn("n-os"), Some(0));
    assert_eq!(read_raw_entry_is_cn("n-udp"), Some(2));
    assert_eq!(read_raw_entry_is_cn("n-other"), Some(2));

    // Re-running on an already unlocked host is an idempotent no-op.
    assert_eq!(
        storage
            .unlock_host_affinity_and_clear_direct_verified("unlock.example.test")
            .unwrap(),
        (false, 0)
    );
}

#[test]
fn v13_migration_from_v12_and_skip_from_v11_preserves_data_and_defaults_fallback_members() {
    let dir = std::env::temp_dir().join(format!(
        "catcloud-v13-mig-{}",
        uuid::Uuid::new_v4()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");

    // 1. Historical v12 DDL (lacking `fallback_member_node_ids_json`) upgrades cleanly to v13
    //    and stays idempotent on reopen.
    let v12_path = dir.join("legacy_v12.sqlite");
    {
        let conn = rusqlite::Connection::open(&v12_path).expect("raw v12 conn");
        conn.execute_batch(
            "
            CREATE TABLE subscriptions (
                id TEXT PRIMARY KEY NOT NULL, name TEXT NOT NULL, kind TEXT NOT NULL,
                url_or_cmd TEXT NOT NULL, refresh_interval_sec INTEGER NOT NULL DEFAULT 3600,
                traffic_used INTEGER NOT NULL DEFAULT 0, traffic_total INTEGER NOT NULL DEFAULT 0,
                expires_at TEXT, etag TEXT, last_ok_at TEXT, last_error TEXT,
                enabled INTEGER NOT NULL DEFAULT 1, traffic_updated_at TEXT, traffic_error TEXT,
                nodes_locked INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
            );
            CREATE TABLE nodes (
                id TEXT PRIMARY KEY NOT NULL, sub_id TEXT NOT NULL, name TEXT NOT NULL,
                protocol TEXT NOT NULL, server TEXT NOT NULL, port INTEGER NOT NULL,
                raw_json TEXT NOT NULL, region_code TEXT NOT NULL DEFAULT 'UNK',
                multiplier REAL NOT NULL DEFAULT 1.0, is_443_native INTEGER NOT NULL DEFAULT 0,
                entry_is_cn INTEGER, preaccel_eligible INTEGER NOT NULL DEFAULT 1,
                preaccel_override INTEGER, chain_dialer_target TEXT,
                tags_json TEXT NOT NULL DEFAULT '[]', enabled INTEGER NOT NULL DEFAULT 1,
                updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
            );
            CREATE TABLE probe_definitions (
                id TEXT PRIMARY KEY NOT NULL, name TEXT NOT NULL, kind TEXT NOT NULL,
                target_url TEXT NOT NULL, method TEXT NOT NULL DEFAULT 'GET',
                expected_status INTEGER, body_regex TEXT, payload_bytes INTEGER,
                timeout_ms INTEGER NOT NULL DEFAULT 8000, builtin INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE probe_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT, node_id TEXT NOT NULL, probe_id TEXT NOT NULL,
                tested_at TEXT NOT NULL, ok INTEGER NOT NULL DEFAULT 0, latency_ms REAL,
                jitter_ms REAL, loss_pct REAL, up_mbps REAL, down_mbps REAL, cf_loc TEXT, yt_gl TEXT,
                google_clean INTEGER, keepalive_60s_ok INTEGER, unlocked_map_json TEXT NOT NULL DEFAULT '{}',
                detail TEXT, ip_clean INTEGER, ip_risk_level TEXT, ip_asn TEXT, ip_risk_flags TEXT
            );
            CREATE TABLE multi_groups (
                id TEXT PRIMARY KEY NOT NULL, name TEXT NOT NULL, mode TEXT NOT NULL,
                match_rules_json TEXT NOT NULL DEFAULT '[]',
                member_node_ids_json TEXT NOT NULL DEFAULT '[]',
                dynamic_filter_json TEXT, primary_probe_id TEXT,
                hard_gates_json TEXT NOT NULL DEFAULT '[]',
                trigger_rules_json TEXT NOT NULL DEFAULT '[]',
                formula_expr TEXT NOT NULL DEFAULT 'up_mbps',
                fallback_policy TEXT NOT NULL DEFAULT 'degrade_best_warn',
                fallback_pool_id TEXT, escalated_since TEXT,
                recover_probe_interval_sec INTEGER NOT NULL DEFAULT 120,
                switch_mode TEXT NOT NULL DEFAULT 'force_close_old',
                cooldown_sec INTEGER NOT NULL DEFAULT 60,
                hysteresis_pct REAL NOT NULL DEFAULT 20.0,
                active_node_id TEXT, state TEXT NOT NULL DEFAULT 'idle',
                independent_routing INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE preaccel_relays (
                id TEXT PRIMARY KEY NOT NULL, name TEXT NOT NULL, provider TEXT NOT NULL DEFAULT '',
                region TEXT NOT NULL DEFAULT '', server TEXT NOT NULL, port INTEGER NOT NULL DEFAULT 443,
                protocol TEXT NOT NULL, password TEXT NOT NULL DEFAULT '', sni TEXT,
                skip_cert_verify INTEGER NOT NULL DEFAULT 1, priority INTEGER NOT NULL DEFAULT 100,
                expires_at TEXT, enabled INTEGER NOT NULL DEFAULT 1, last_probe_ms REAL, last_mbps REAL,
                last_up_mbps REAL, last_down_mbps REAL, supports_ipv6 INTEGER NOT NULL DEFAULT 0,
                last_speed_ref_node TEXT, last_direct_up_mbps REAL, last_direct_down_mbps REAL
            );
            CREATE TABLE host_relay_affinity (
                host_key TEXT PRIMARY KEY NOT NULL, relay_ids_json TEXT NOT NULL DEFAULT '[]',
                tested_relay_hosts_json TEXT NOT NULL DEFAULT '[]',
                updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
            );
            CREATE TABLE node_instability_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT, node_id TEXT NOT NULL, event_kind TEXT NOT NULL,
                detail TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
            );
            INSERT INTO multi_groups (id, name, mode, member_node_ids_json, active_node_id)
            VALUES ('g-tw', 'Taiwan', 'sticky_best', '[\"n-tw\",\"n-jp\"]', 'n-tw');
            PRAGMA user_version = 12;
            ",
        )
        .expect("seed v12");
    }
    {
        let storage = Storage::open(&v12_path).expect("migrate v12 -> v13");
        assert_eq!(storage.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        let g = storage.get_multi_group("g-tw").unwrap().unwrap();
        assert_eq!(g.member_node_ids, vec!["n-tw", "n-jp"]);
        assert_eq!(g.active_node_id.as_deref(), Some("n-tw"));
        assert!(g.fallback_member_node_ids.is_empty());
    }
    {
        // Reopen is strictly idempotent.
        let storage = Storage::open(&v12_path).expect("reopen v13");
        assert_eq!(storage.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        let g = storage.get_multi_group("g-tw").unwrap().unwrap();
        assert!(g.fallback_member_node_ids.is_empty());
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn fallback_members_narrow_update_remap_conflict_rollback_and_backup_preserve_invariants() {
    let mut storage = Storage::open_in_memory().expect("open in-memory");
    let sub1 = SubscriptionRecord {
        id: "sub-1".into(),
        name: "Sub1".into(),
        url_or_cmd: "https://example.invalid/s1".into(),
        ..Default::default()
    };
    let sub2 = SubscriptionRecord {
        id: "sub-2".into(),
        name: "Sub2".into(),
        url_or_cmd: "https://example.invalid/s2".into(),
        ..Default::default()
    };
    storage.upsert_subscription(&sub1).unwrap();
    storage.upsert_subscription(&sub2).unwrap();

    let mk_node = |id: &str, sub: &str, name: &str, server: &str, port: u16| ProxyNode {
        id: id.into(),
        sub_id: sub.into(),
        name: name.into(),
        protocol: "trojan".into(),
        server: server.into(),
        port,
        raw_config: serde_json::json!({"name": name, "type": "trojan", "server": server, "port": port, "password": "pw"}),
        region_code: "TW".into(),
        enabled: true,
        ..Default::default()
    };
    let n_tw = mk_node("n-tw", "sub-1", "TW-1", "203.0.113.1", 443);
    let n_jp = mk_node("n-jp", "sub-1", "JP-FB", "203.0.113.2", 443);
    let n_sg = mk_node("n-sg", "sub-1", "SG-FB", "203.0.113.3", 443);
    // Node in sub-2 with identical fingerprint to n-tw to test many-to-one remap conflict.
    let n_tw_dup = mk_node("n-tw-dup", "sub-2", "TW-1-Dup", "203.0.113.1", 443);
    storage.upsert_node(&n_tw).unwrap();
    storage.upsert_node(&n_jp).unwrap();
    storage.upsert_node(&n_sg).unwrap();
    storage.upsert_node(&n_tw_dup).unwrap();

    let mut grp = MultiGroup {
        id: "g-main".into(),
        name: "Main".into(),
        member_node_ids: vec!["n-tw".into(), "n-jp".into(), "n-sg".into()],
        fallback_member_node_ids: vec!["n-jp".into(), "n-orphan".into(), "n-jp".into()],
        active_node_id: Some("n-tw".into()),
        state: MultiGroupState::Healthy,
        ..Default::default()
    };
    storage.upsert_multi_group(&grp).unwrap();
    let loaded = storage.get_multi_group("g-main").unwrap().unwrap();
    assert_eq!(loaded.fallback_member_node_ids, vec!["n-jp"]);

    // Narrow update changes ONLY fallback_member_node_ids without clobbering runtime active_node_id/state.
    storage
        .update_multi_group_runtime("g-main", Some("n-sg"), &MultiGroupState::DegradedWarn, None)
        .unwrap();
    let updated = storage
        .update_multi_group_fallback_members(
            "g-main",
            &["n-sg".into(), "n-not-member".into(), "n-jp".into()],
        )
        .unwrap()
        .unwrap();
    assert_eq!(updated.fallback_member_node_ids, vec!["n-sg", "n-jp"]);
    assert_eq!(updated.active_node_id.as_deref(), Some("n-sg"));
    assert_eq!(updated.state, MultiGroupState::DegradedWarn);

    // Backup snapshot & atomic restore preserve fallback_member_node_ids.
    let snap = storage.capture_backup_db_snapshot().unwrap();
    storage
        .update_multi_group_fallback_members("g-main", &[])
        .unwrap();
    assert!(
        storage
            .get_multi_group("g-main")
            .unwrap()
            .unwrap()
            .fallback_member_node_ids
            .is_empty()
    );
    storage
        .apply_backup_entities_atomic(&snap.groups, &snap.relays, &snap.probes, true)
        .unwrap();
    assert_eq!(
        storage
            .get_multi_group("g-main")
            .unwrap()
            .unwrap()
            .fallback_member_node_ids,
        vec!["n-sg", "n-jp"]
    );

    // Delete-rollback restores companion group's fallback_pool_id WITHOUT wiping its fallback_member_node_ids.
    let pool = MultiGroup {
        id: "g-pool".into(),
        name: "Pool".into(),
        member_node_ids: vec!["n-tw".into()],
        ..Default::default()
    };
    storage.upsert_multi_group(&pool).unwrap();
    grp.fallback_pool_id = Some("g-pool".into());
    grp.fallback_member_node_ids = vec!["n-jp".into()];
    storage.upsert_multi_group(&grp).unwrap();
    let (deleted, chain_snaps) = storage
        .delete_multi_group_with_rollback_snapshots("g-pool")
        .unwrap();
    assert!(deleted);
    storage
        .rollback_delete_multi_group_checked(
            "g-pool",
            Some(&pool),
            &chain_snaps,
            &["g-main".to_string()],
        )
        .unwrap();
    let restored_main = storage.get_multi_group("g-main").unwrap().unwrap();
    assert_eq!(restored_main.fallback_pool_id.as_deref(), Some("g-pool"));
    assert_eq!(restored_main.fallback_member_node_ids, vec!["n-jp"]);

    // Many-to-one remap conflict: n-tw (primary) + n-tw-dup (fallback) collide into n-tw
    // -> primary identity MUST win (n-tw must NOT be demoted into fallback).
    grp.member_node_ids = vec!["n-tw".into(), "n-tw-dup".into(), "n-jp".into()];
    grp.fallback_member_node_ids = vec!["n-tw-dup".into(), "n-jp".into()];
    storage.upsert_multi_group(&grp).unwrap();
    let merge_res = storage
        .merge_subscriptions("sub-2", "sub-1", None, true, false)
        .unwrap();
    assert_eq!(merge_res.id_remap.get("n-tw-dup").map(String::as_str), Some("n-tw"));
    let after_merge = storage.get_multi_group("g-main").unwrap().unwrap();
    assert_eq!(after_merge.member_node_ids, vec!["n-tw", "n-jp"]);
    assert_eq!(after_merge.fallback_member_node_ids, vec!["n-jp"]);

    // Removing a fallback member cleans fallback_member_node_ids automatically.
    storage.delete_node("n-jp").unwrap();
    let after_del = storage.get_multi_group("g-main").unwrap().unwrap();
    assert_eq!(after_del.member_node_ids, vec!["n-tw"]);
    assert!(after_del.fallback_member_node_ids.is_empty());
}
